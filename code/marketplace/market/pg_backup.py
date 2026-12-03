"""Bounded PostgreSQL dump/restore over pinned loopback TLS. Passwords never enter argv."""
import os
from pathlib import Path
import re
import subprocess
import threading
from urllib.parse import parse_qs, unquote, urlsplit


def environment(dsn):
    target = urlsplit(dsn)
    options = parse_qs(target.query)
    database = target.path.removeprefix("/")
    if (target.hostname != "127.0.0.1" or target.scheme != "postgresql" or not target.port
            or not target.username or target.password is None or not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", database)
            or options.get("sslmode") != ["verify-full"] or len(options.get("sslrootcert", [])) != 1):
        raise ValueError("Backups require fixed loopback PostgreSQL with verified TLS")
    ca = Path(options["sslrootcert"][0])
    if not ca.is_absolute() or not ca.is_file():
        raise ValueError("PostgreSQL backup trust certificate is unavailable")
    return {"SYSTEMROOT": os.environ["SYSTEMROOT"], "PGHOST": "127.0.0.1", "PGPORT": str(target.port),
            "PGDATABASE": database, "PGUSER": unquote(target.username), "PGPASSWORD": unquote(target.password),
            "PGSSLMODE": "verify-full", "PGSSLROOTCERT": str(ca), "PGCONNECT_TIMEOUT": "5"}


def binary(name):
    root = Path(__file__).resolve().parents[1]
    candidate = root / "tools" / "postgres" / "pgsql" / "bin" / (name + ".exe")
    if not candidate.is_file():
        raise ValueError("Install the verified PostgreSQL backup tools using setup-postgres.ps1")
    return str(candidate)


def dump(dsn, maximum):
    process = subprocess.Popen([binary("pg_dump"), "--format=custom", "--compress=0", "--no-owner", "--no-acl", "--no-password"],
                               env=environment(dsn), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    result = []
    def read():
        result.append(process.stdout.read(maximum + 1))
        if len(result[0]) > maximum:
            process.kill()
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        process.wait(timeout=120)
        reader.join(timeout=5)
        data = result[0] if result else b""
        if process.returncode or not data.startswith(b"PGDMP") or len(data) > maximum:
            raise ValueError("PostgreSQL backup failed or exceeded its limit")
        return data
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        reader.join(timeout=5)
        process.stdout.close()


def restore(dsn, dump_file, owner):
    import psycopg
    if owner not in {"market_owner", "gateway_owner"}:
        raise ValueError("Unexpected restore owner")
    with psycopg.connect(dsn) as db:
        if db.execute("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'").fetchone()[0]:
            raise ValueError("PostgreSQL restore requires a new, empty database")
    env = environment(dsn)
    result = subprocess.run([binary("pg_restore"), "--dbname=" + env["PGDATABASE"], "--single-transaction", "--exit-on-error", "--no-owner", "--no-acl",
                             "--clean", "--if-exists", "--no-password", "--role=" + owner, str(dump_file.resolve())],
                            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise ValueError("PostgreSQL restore failed. The new database transaction was rolled back.")
    if owner == "market_owner":
        with psycopg.connect(dsn) as db:
            for table in ("mfa_sessions", "mfa_enrollment_grants", "mfa_pending", "sessions", "mfa_recovery", "mfa_enrollment_tickets"):
                db.execute("DELETE FROM " + table)
