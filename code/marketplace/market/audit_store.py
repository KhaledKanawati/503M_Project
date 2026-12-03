"""Collector-owned signed log chain. The application gets append access only through HTTPS."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import shutil
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from .http import Problem, decode_json
from .internal import InternalClient, service
from .local import private_write
from .secret_store import protect, unprotect


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def verify(directory, public_key):
    previous = "0" * 64
    sequence = 0
    key = Ed25519PublicKey.from_public_bytes(public_key)
    for path in sorted(directory.glob("events-*.jsonl")):
        with path.open("rb") as stream:
            while raw := stream.readline(8193):
                if len(raw) > 8192 or not raw.endswith(b"\n"):
                    raise ValueError("Malformed audit record")
                record = json.loads(raw)
                signature = base64.b64decode(record.pop("signature"), validate=True)
                key.verify(signature, canonical(record))
                if record["previous"] != previous or record["sequence"] != sequence + 1:
                    raise ValueError("Audit history was changed or removed")
                previous = hashlib.sha256(canonical(record) + signature).hexdigest()
                sequence += 1
    head_path = directory / "head.json"
    if head_path.exists():
        head = json.loads(head_path.read_bytes())
        signature = base64.b64decode(head.pop("signature"), validate=True)
        key.verify(signature, canonical(head))
        if head != {"sequence": sequence, "hash": previous}:
            raise ValueError("Audit tail does not match its signed checkpoint")
    elif sequence:
        raise ValueError("Missing audit checkpoint")
    return sequence, previous


class AuditStore:
    def __init__(self, directory, key_path, *, owner, segment_bytes=8 * 1024 * 1024, maximum_bytes=128 * 1024 * 1024,
                 key_codec=None):
        if not owner.strip():
            raise ValueError("Set an incident-response owner")
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.directory, self.owner = directory, owner
        self.segment_bytes, self.maximum_bytes = segment_bytes, maximum_bytes
        wrap, unwrap = key_codec or (protect, unprotect)
        if not key_path.exists():
            if any(directory.glob("events-*.jsonl")):
                raise RuntimeError("Restore the collector signing key before starting")
            key = Ed25519PrivateKey.generate()
            raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption())
            private_write(key_path, wrap(raw, "audit signing key"))
        self.key = Ed25519PrivateKey.from_private_bytes(unwrap(key_path.read_bytes()))
        public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        public_path = directory / "verification.pub"
        if public_path.exists() and public_path.read_bytes() != public:
            raise RuntimeError("Audit verification key does not match")
        if not public_path.exists():
            private_write(public_path, public)
        self.sequence, self.previous = verify(directory, public)
        self.lock = threading.Lock()
        self.denials = []
        self.last_alert = 0

    def signed(self, record):
        return {**record, "signature": base64.b64encode(self.key.sign(canonical(record))).decode("ascii")}

    def append(self, event):
        if (type(event) is not dict or type(event.get("event")) is not str or len(canonical(event)) > 4096
                or not set(event) <= {"time", "event", "request_id", "action", "subject", "outcome", "policy",
                                     "reason", "actor", "target", "product_id", "error_class", "enrollment", "recovery",
                                     "order_id", "charge_id", "decision", "amount_cents", "currency", "replay",
                                     "previous", "current", "kind", "max_uses", "delivery_id", "producer", "filtered"}
                or any(type(v) not in {str, int, bool, type(None)} for v in event.values())):
            raise ValueError("Invalid audit event")
        with self.lock:
            paths = sorted(self.directory.glob("events-*.jsonl"))
            used = sum(p.stat().st_size for p in paths)
            free = shutil.disk_usage(self.directory).free
            if used >= self.maximum_bytes or free < 64 * 1024 * 1024:
                self.alert("audit_capacity", "Archive verified logs before restarting write traffic.")
                raise RuntimeError("Audit capacity reached")
            record = {"sequence": self.sequence + 1, "previous": self.previous,
                      "observed": datetime.now(timezone.utc).isoformat(), "event": event}
            signed = self.signed(record)
            path = paths[-1] if paths else self.directory / "events-00000001.jsonl"
            if path.exists() and path.stat().st_size >= self.segment_bytes:
                path = self.directory / f"events-{self.sequence + 1:08d}.jsonl"
            # Flush events and checkpoint to disk before acknowledging receipt.
            with path.open("ab") as stream:
                stream.write(canonical(signed) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            self.sequence += 1
            self.previous = hashlib.sha256(canonical(record) + base64.b64decode(signed["signature"])).hexdigest()
            head = self.signed({"sequence": self.sequence, "hash": self.previous})
            temporary = self.directory / "head.new"
            with temporary.open("wb") as stream:
                stream.write(canonical(head))
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(self.directory / "head.json")
            now = time.time()
            self.denials = [t for t in self.denials if now - t <= 60]
            if event.get("outcome") == "deny":
                self.denials.append(now)
            if event.get("event") in {"internal_error", "rate_limit"} or event.get("reason") == "scanner_unavailable" or len(self.denials) >= 10:
                self.alert("security_activity", "Review signed audit events for repeated denials or a service failure.")
            return self.sequence

    def alert(self, category, message):
        now = time.time()
        if now - self.last_alert < 60:
            return
        self.last_alert = now
        # A single signed latest-alert file is bounded and does not send unauthorized messages.
        alert = self.signed({"time": datetime.now(timezone.utc).isoformat(), "owner": self.owner,
                             "category": category, "message": message, "sequence": self.sequence})
        temporary = self.directory / "alert.new"
        temporary.write_bytes(canonical(alert))
        temporary.replace(self.directory / "alert.json")


class AuditClient:
    def __init__(self, port, certificate, key, *, host="127.0.0.1", purpose="audit"):
        if purpose not in {"audit", "gateway-audit"}:
            raise ValueError("Invalid audit channel")
        self.client = InternalClient(port, certificate, key, purpose, maximum=1024, timeout=3, host=host)

    def append(self, event):
        try:
            status, body = self.client.post(canonical(event))
            if status != 200 or type(json.loads(body).get("sequence")) is not int:
                raise ValueError("No audit receipt")
        except (OSError, ValueError):
            raise Problem(503, "audit_unavailable", "Security logging is unavailable. Please try later.") from None


def create_collector(root, key, owner="Local operator", *, peers=None, hosts=None, signing_key=None, key_codec=None):
    store = AuditStore(root / "audit", signing_key or root / "collector-secrets" / "signing.dpapi", owner=owner,
                       key_codec=key_codec)
    def handle(raw):
        try:
            return {"sequence": store.append(decode_json(raw))}
        except (ValueError, RecursionError):
            raise Problem(400, "invalid_event", "Invalid audit event.") from None
    app = service(key, "audit", handle, 4096, peers=peers, hosts=hosts)
    app.config["AUDIT_STORE"] = store
    return app
