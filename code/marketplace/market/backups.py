"""Authenticated, portable backups. Restore never overwrites an existing runtime."""
from io import BytesIO
import json
from pathlib import PurePosixPath
import secrets
import sqlite3
import zipfile
import re

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .local import private_write
from .secret_store import protect, unprotect

MAGIC = b"MSQB1"
MAX_BACKUP = 512 * 1024 * 1024


def key(password, salt):
    if type(password) is not str or not 20 <= len(password) <= 256:
        raise ValueError("Use a separate backup passphrase of 20 to 256 characters.")
    return hash_secret_raw(password.encode("utf-8"), salt, time_cost=3, memory_cost=65536,
                           parallelism=1, hash_len=32, type=Type.ID)


def allowed(name):
    path = PurePosixPath(name)
    if (str(path) != name or len(path.parts) != 2 or path.parts[0] not in {"data", "secrets", "certificates", "collector-secrets", "operator-secrets", "audit", "retired-secrets"}
            or path.name in {".", ".."} or any(c in name for c in "\\:\0")):
        return False
    suffix = path.suffix
    if path.parts[0] == "retired-secrets":
        return path.name == "index.dpapi" or bool(re.fullmatch(r"[0-9]{8}T[0-9]{6}-[0-9a-f]{8}-[a-z0-9_.-]+\.dpapi", path.name))
    if path.parts[0] in {"collector-secrets", "operator-secrets"}:
        return path.name in {"signing.dpapi", "mfa-tickets.dpapi"}
    if path.parts[0] == "audit":
        return path.name in {"head.json", "verification.pub", "alert.json"} or bool(re.fullmatch(r"events-[0-9]{8}\.jsonl", path.name))
    if path.parts[0] == "data":
        return path.name in {"marketplace.db", "gateway.db", "marketplace.pgdump", "gateway.pgdump"}
    services = {"marketplace", "gateway", "decoder", "collector", "postgres"}
    if path.parts[0] == "secrets":
        names = {"pii", "lookup", "gateway_hmac", "audit_hmac", "upload_hmac", "marketplace_database", "gateway_database",
                 "catalog_database", "proxy_token", "pii-ring", "lookup-ring"}
        return (path.stem in names and suffix in {".key", ".dpapi"}) or (path.stem in services and suffix == ".pem")
    return path.name in {s + ".pem" for s in services} | {"marketplace-server.pem", "marketplace.cer"}


def create(root, destination, password):
    # Caller holds the stack lock so both databases describe the same stopped stack.
    output = BytesIO()
    total = 0
    manifest = {}
    postgres = (root / "secrets" / "marketplace_database.dpapi").exists()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        if postgres:
            from .pg_backup import dump
            from .local import load_secret
            for role in ("marketplace", "gateway"):
                value = dump(load_secret(root, role + "_database").decode(), MAX_BACKUP - total)
                name = "data/" + role + ".pgdump"
                archive.writestr(name, value)
                manifest[name] = len(value)
                total += len(value)
        for folder in ("data", "secrets", "certificates", "operator-secrets", "collector-secrets", "audit", "retired-secrets"):
            if not (root / folder).exists():
                continue
            for path in sorted((root / folder).iterdir()):
                name = folder + "/" + path.name
                if not allowed(name) or not path.is_file():
                    continue
                if postgres and folder == "data":
                    continue
                if path.is_symlink() or (getattr(path.stat(), "st_file_attributes", 0) & 0x400):
                    raise ValueError("Backup paths must not be links or reparse points.")
                total += path.stat().st_size
                if total > MAX_BACKUP:
                    raise ValueError("Backup exceeds the 512 MiB local limit.")
                if folder == "data":
                    source = sqlite3.connect(path)
                    snapshot = sqlite3.connect(":memory:")
                    try:
                        expected = source.execute("PRAGMA page_count").fetchone()[0] * source.execute("PRAGMA page_size").fetchone()[0]
                        if total - path.stat().st_size + expected > MAX_BACKUP:
                            raise ValueError("Database snapshot exceeds the backup limit.")
                        source.backup(snapshot)
                        if snapshot.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                            raise ValueError("Database backup integrity failed.")
                        value = bytearray(snapshot.serialize())
                        # SQLite deserialize requires rollback-journal header bytes for a WAL snapshot.
                        value[18:20] = b"\x01\x01"
                        value = bytes(value)
                    finally:
                        source.close()
                        snapshot.close()
                else:
                    value = path.read_bytes()
                    if path.suffix == ".dpapi":
                        # The outer AEAD protects portable key material, not a machine-bound blob.
                        value = unprotect(value)
                total += len(value) - path.stat().st_size
                if total > MAX_BACKUP:
                    raise ValueError("Backup exceeds the 512 MiB local limit.")
                archive.writestr(name, value)
                manifest[name] = len(value)
        archive.writestr("manifest.json", json.dumps({"version": 1, "files": manifest}))
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = MAGIC + salt + nonce
    sealed = header + AESGCM(key(password, salt)).encrypt(nonce, output.getvalue(), header)
    private_write(destination, sealed)
    # Authenticate and check every entry immediately; never report an unverified backup.
    inspect(destination, password)
    return manifest


def inspect(source, password):
    if source.stat().st_size > MAX_BACKUP + 1024 * 1024:
        raise ValueError("Backup is too large.")
    sealed = source.read_bytes()
    if not sealed.startswith(MAGIC) or len(sealed) < 49:
        raise ValueError("Invalid backup header.")
    salt, nonce = sealed[5:21], sealed[21:33]
    plain = AESGCM(key(password, salt)).decrypt(nonce, sealed[33:], sealed[:33])
    result = {}
    with zipfile.ZipFile(BytesIO(plain)) as archive:
        infos = archive.infolist()
        if len(infos) > 100 or sum(i.file_size for i in infos) > MAX_BACKUP:
            raise ValueError("Backup expands beyond its limits.")
        if len({i.filename for i in infos}) != len(infos):
            raise ValueError("Duplicate backup paths.")
        if archive.getinfo("manifest.json").file_size > 65536:
            raise ValueError("Backup manifest is too large.")
        manifest = json.loads(archive.read("manifest.json"))
        if manifest["version"] != 1:
            raise ValueError("Unsupported backup format.")
        for info in infos:
            if info.filename == "manifest.json":
                continue
            if not allowed(info.filename) or info.compress_type != zipfile.ZIP_STORED:
                raise ValueError("Unsafe backup path or compression.")
            value = archive.read(info)
            if manifest["files"].get(info.filename) != len(value):
                raise ValueError("Invalid backup manifest.")
            if info.filename.endswith(".pgdump") and not value.startswith(b"PGDMP"):
                raise ValueError("Invalid PostgreSQL backup header")
            if info.filename.startswith("data/") and info.filename.endswith(".db"):
                db = sqlite3.connect(":memory:")
                try:
                    db.deserialize(value)
                    # WAL snapshots need their journal mode changed for an in-memory restore.
                    db.execute("PRAGMA journal_mode=OFF")
                    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise ValueError("Database restore check failed.")
                finally:
                    db.close()
            result[info.filename] = value
        if set(result) != set(manifest["files"]):
            raise ValueError("Incomplete backup.")
    return result


def restore(source, destination, password):
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("Restore into a new, empty directory. Existing data will not be overwritten.")
    files = inspect(source, password)
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name, value in files.items():
        path = destination.joinpath(*PurePosixPath(name).parts)
        path.parent.mkdir(exist_ok=True, mode=0o700)
        if name == "data/marketplace.db":
            db = sqlite3.connect(":memory:")
            try:
                db.deserialize(value)
                existing = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                # A restore must not resurrect stolen sessions or previously consumed recovery codes.
                for table in ("mfa_sessions", "mfa_enrollment_grants", "mfa_pending", "sessions", "mfa_recovery", "mfa_enrollment_tickets"):
                    if table in existing:
                        db.execute(f"DELETE FROM {table}")
                db.commit()
                value = db.serialize()
            finally:
                db.close()
        if path.suffix == ".dpapi":
            value = protect(value, path.stem)
        private_write(path, value)
    if any(name.endswith(".pgdump") for name in files):
        private_write(destination / "POSTGRES_RESTORE_REQUIRED.txt",
                      b"Restore the PostgreSQL dumps into NEW databases, apply restricted grants and update protected connection strings before starting. Do not reconnect a restored runtime to the old live databases.\n")
    return len(files)
