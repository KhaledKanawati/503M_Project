"""Offline key rotation. Retired material remains DPAPI-wrapped for operator recovery."""
from datetime import datetime, timezone
import json
import secrets

from .local import (load_secret, prepare_certificate, prepare_marketplace_certificate,
                    private_write)
from .secret_store import write_protected


def retire(root, name, value):
    folder = root / "retired-secrets"
    folder.mkdir(exist_ok=True, mode=0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    path = folder / f"{stamp}-{secrets.token_hex(4)}-{name[:12]}.dpapi"
    write_protected(path, value, "retired " + name)
    from .secret_store import unprotect
    index = folder / "index.dpapi"
    entries = json.loads(unprotect(index.read_bytes())) if index.exists() else {}
    entries[path.name] = {"name": name, "retired_utc": stamp}
    write_protected(index, json.dumps(entries).encode(), "retired key index")


def rotate_service_keys(root):
    names = [name for name in ("gateway_hmac", "audit_hmac", "upload_hmac")
             if (root / "secrets" / (name + ".dpapi")).exists() or (root / "secrets" / (name + ".key")).exists()]
    for name in names:
        retire(root, name, load_secret(root, name))
        write_protected(root / "secrets" / (name + ".dpapi"), secrets.token_bytes(32), name)
        legacy = root / "secrets" / (name + ".key")
        if legacy.exists():
            legacy.unlink()
    return len(names)


def rotate_tls(root):
    stage = root / ("rotation-" + secrets.token_hex(8))
    keys, certificates = stage / "secrets", stage / "certificates"
    keys.mkdir(parents=True, mode=0o700)
    certificates.mkdir(mode=0o700)
    prepare_marketplace_certificate(keys, certificates)
    services = [name for name in ("gateway", "decoder", "collector", "postgres")
                if (root / "certificates" / (name + ".pem")).exists()]
    for name in services:
        prepare_certificate(keys, certificates, name)
    for folder in ("secrets", "certificates"):
        for replacement in (stage / folder).iterdir():
            active = root / folder / replacement.name
            if active.exists():
                retire(root, folder + "-" + active.name, active.read_bytes())
            temporary = active.with_name(active.name + ".rotation")
            private_write(temporary, replacement.read_bytes())
            temporary.replace(active)
            replacement.unlink()
    keys.rmdir()
    certificates.rmdir()
    stage.rmdir()
    return 1 + len(services)
