import json
from pathlib import Path
import secrets
import subprocess
import sys
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
import pytest

from market import backups
from market.audit_store import AuditStore, verify
from market.crypto import encrypt, decrypt
from market.db import connect
from market.internal import Authentication, signature
from market.local import load_secret, prepare
from market.process_limits import ProcessJob
from market.secret_store import pii_keys, protect, unprotect
from seed import seed
from manage import rotate_pii


def test_dpapi_never_writes_raw_new_secrets_and_detects_tampering(tmp_path):
    prepare(tmp_path)
    for name in ("pii", "lookup", "gateway_hmac"):
        key = load_secret(tmp_path, name)
        assert len(key) == 32 and not (tmp_path / "secrets" / (name + ".key")).exists()
        wrapped = (tmp_path / "secrets" / (name + ".dpapi")).read_bytes()
        assert key not in wrapped
        broken = bytearray(wrapped)
        broken[-1] ^= 1
        with pytest.raises(Exception):
            unprotect(bytes(broken))


def test_versioned_keys_bind_version_field_and_record(app):
    with app.app_context():
        app.config.update(PII_KEYS={0: app.config["PII_KEY"], 1: secrets.token_bytes(32)}, PII_ACTIVE_VERSION=1)
        value = encrypt("secret", "abc", "email")
        assert value[:8] == b"MSQ1\0\0\0\1"
        assert decrypt(value, "abc", "email") == "secret"
        for row, field in (("other", "email"), ("abc", "phone")):
            with pytest.raises(InvalidTag):
                decrypt(value, row, field)
        changed = value[:7] + b"\0" + value[8:]
        with pytest.raises(InvalidTag):
            decrypt(changed, "abc", "email")


def test_rotation_reencrypts_existing_data_and_retains_recovery_keys(tmp_path):
    seed(tmp_path)
    db = connect(tmp_path / "data" / "marketplace.db")
    original = bytes(db.execute("SELECT email FROM users LIMIT 1").fetchone()[0])
    version = rotate_pii(tmp_path)
    changed = bytes(db.execute("SELECT email FROM users LIMIT 1").fetchone()[0])
    db.close()
    assert version == 1 and original != changed and changed[:8] == b"MSQ1\0\0\0\1"
    active, keys = pii_keys(tmp_path)
    assert active == 1 and set(keys) == {0, 1}
    assert rotate_pii(tmp_path) == 2


def test_encrypted_backup_is_portable_authenticated_and_never_overwrites(tmp_path):
    runtime = tmp_path / "source"
    seed(runtime)
    source_db = connect(runtime / "data" / "marketplace.db")
    expected_users = [tuple(row) for row in source_db.execute(
        "SELECT id,email,password_hash FROM users ORDER BY id").fetchall()]
    source_db.close()
    archive = tmp_path / "backup.msqb"
    password = "Separate offline backup passphrase!"
    manifest = backups.create(runtime, archive, password)
    assert manifest and b"buyer@market.example" not in archive.read_bytes()
    with pytest.raises(InvalidTag):
        backups.inspect(archive, "Wrong offline backup passphrase!")
    destination = tmp_path / "restored"
    assert backups.restore(archive, destination, password) == len(manifest)
    assert load_secret(destination, "pii") == load_secret(runtime, "pii")
    db = connect(destination / "data" / "marketplace.db")
    restored_users = [tuple(row) for row in db.execute(
        "SELECT id,email,password_hash FROM users ORDER BY id").fetchall()]
    assert restored_users == expected_users
    db.close()
    with pytest.raises(ValueError, match="empty"):
        backups.restore(archive, destination, password)
    changed = bytearray(archive.read_bytes())
    changed[-5] ^= 1
    archive.write_bytes(changed)
    with pytest.raises(InvalidTag):
        backups.inspect(archive, password)


@pytest.mark.parametrize("name", ["../escape", "data/../x.db", "C:/x.db", "data/a:stream", "data\\marketplace.db", "data/CON", "secrets/sub/key.key"])
def test_restore_path_allowlist(name):
    assert not backups.allowed(name)


def test_signed_audit_detects_edits_tail_truncation_and_restarts(tmp_path):
    logs, key = tmp_path / "audit", tmp_path / "keys" / "signing.dpapi"
    store = AuditStore(logs, key, owner="Local operator", segment_bytes=400)
    for _ in range(12):
        store.append({"event": "authorization", "outcome": "deny"})
    assert (logs / "alert.json").exists()
    assert json.loads((logs / "alert.json").read_bytes())["owner"] == "Local operator"
    public = (logs / "verification.pub").read_bytes()
    assert verify(logs, public)[0] == 12
    assert AuditStore(logs, key, owner="Local operator").sequence == 12
    path = sorted(logs.glob("events-*.jsonl"))[-1]
    saved = path.read_bytes()
    path.write_bytes(saved.replace(b'"deny"', b'"pass"'))
    with pytest.raises(InvalidSignature):
        verify(logs, public)
    path.write_bytes(saved)
    path.write_bytes(b"\n".join(saved.splitlines()[:-1]) + (b"\n" if len(saved.splitlines()) > 1 else b""))
    with pytest.raises(ValueError, match="checkpoint"):
        verify(logs, public)


def test_audit_rejects_secret_fields_and_enforces_capacity(tmp_path):
    logs = tmp_path / "audit"
    store = AuditStore(logs, tmp_path / "signing.dpapi", owner="Operator", maximum_bytes=1)
    with pytest.raises(ValueError):
        store.append({"event": "login", "password": "do not log"})
    store.append({"event": "login", "outcome": "deny"})
    with pytest.raises(RuntimeError):
        store.append({"event": "login"})


def test_internal_authentication_rejects_replay_body_changes_and_expiry():
    key = secrets.token_bytes(32)
    auth = Authentication(key, "decode")
    stamp, nonce, raw = str(int(time.time())), secrets.token_hex(16), b"data"
    headers = {"X-Internal-Time": stamp, "X-Internal-Nonce": nonce,
               "X-Internal-MAC": signature(key, "decode", stamp, nonce, raw)}
    auth.verify(headers, raw)
    for body in (raw, b"changed"):
        with pytest.raises(Exception):
            auth.verify(headers, body)
    other = Authentication(key, "audit")
    with pytest.raises(Exception):
        other.verify(headers, raw)


@pytest.mark.parametrize("attack", ["memory", "cpu", "child"])
def test_windows_job_enforces_limits_before_untrusted_work(attack):
    snippets = {"memory": "a=bytearray(512*1024*1024)", "cpu": "while True: pass",
                "child": "import subprocess; subprocess.run(['cmd.exe','/c','exit','0'],check=True)"}
    # The child waits for the parent to attach its job before starting the probe.
    code = "import sys;sys.stdin.readline();" + ("exec(" + repr(snippets[attack]) + ")")
    child = subprocess.Popen([sys._base_executable, "-I", "-c", code], stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    job = ProcessJob(child.pid, memory_mb=128, cpu_seconds=1)
    try:
        child.communicate(b"go\n", timeout=12)
        assert child.returncode != 0
    finally:
        job.close()
        if child.poll() is None:
            child.kill()
        child.wait()
