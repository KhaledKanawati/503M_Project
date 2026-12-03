"""Build a fresh, reviewable service layout. No Windows settings are changed here."""
import argparse
import json
from pathlib import Path
import secrets
import shutil
import sys
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from market.db import connect
from market.local import load_secret, prepare, prepare_hardening, private_write
from market.nginx import configuration
from market.secret_store import write_protected

ROLES = {
    "collector": {"service": "MarketSquareCollector", "read": ["audit_hmac"], "memory_mb": 256, "processes": 2, "in": [18004], "out": []},
    "decoder": {"service": "MarketSquareDecoder", "read": ["upload_hmac"], "memory_mb": 256, "processes": 4, "in": [18003], "out": [3310]},
    "gateway": {"service": "MarketSquareGateway", "read": ["gateway_hmac", "audit_hmac", "gateway_database"], "memory_mb": 256, "processes": 2, "in": [18002], "out": [18004, 5433]},
    "marketplace": {"service": "MarketSquareApp", "read": ["pii", "lookup", "gateway_hmac", "upload_hmac", "audit_hmac", "marketplace_database", "catalog_database"], "memory_mb": 1024, "processes": 2, "in": [18001], "out": [18002, 18003, 18004, 5433]},
    "nginx": {"service": "MarketSquareNginx", "read": [], "memory_mb": 256, "processes": 4, "in": [8080, 8443, 8444], "out": [18001]},
    "clamd": {"service": "MarketSquareClamd", "read": [], "memory_mb": 3072, "processes": 3, "in": [3310], "out": []},
    "freshclam": {"service": "MarketSquareFreshclam", "read": [], "memory_mb": 1024, "processes": 3, "in": [], "out": [53, 80, 443]},
}


def prepare_layout(source, destination, *, owner, clone_python=False):
    destination = destination.resolve()
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("Choose a new, empty service destination. Existing installations are never overwritten.")
    destination.mkdir(parents=True, exist_ok=True)
    code = destination / "code"
    code.mkdir()
    project = Path(__file__).resolve().parent
    shutil.copytree(project / "market", code / "market", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copytree(project / "nginx", code / "nginx")
    shutil.copytree(project / "demo-photos", code / "demo-photos")
    for name in ("service-host.py", "service-app.py", "manage.py", "seed.py", "openapi.json"):
        shutil.copyfile(project / name, code / name)
    python = destination / "python"
    if clone_python:
        # A self-contained copy avoids granting service accounts access to the user's profile.
        base = Path(sys.base_prefix)
        shutil.copytree(base, python, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "site-packages", "Scripts", "Doc", "tcl"))
        packages = python / "Lib" / "site-packages"
        # Install only the reviewed, hash-locked application wheels into the clean runtime.
        import subprocess
        subprocess.run([sys.executable, "-m", "pip", "install", "--no-index", "--find-links", str(project / "tools" / "wheels"),
                        "--require-hashes", "--target", str(packages), "-r", str(project / "requirements.lock"), "--disable-pip-version-check"], check=True,
                        stdout=subprocess.DEVNULL)
    binaries = destination / "bin"
    binaries.mkdir()
    shutil.copytree(project / "tools" / "nginx", binaries / "nginx")
    scanner = project / "tools" / "clamav" / "clamav-1.5.5.win.x64"
    if not scanner.exists():
        raise ValueError("Run setup-clamav.ps1 first")
    shutil.copytree(scanner, binaries / "clamav", ignore=shutil.ignore_patterns("*.pdb", "*.lib", "include", "UserManual"))
    signatures = destination / "signatures"
    signatures.mkdir()
    available = project / "tools" / "clamav" / "database"
    if available.exists():
        for path in available.iterdir():
            if path.suffix in {".cvd", ".cld"}:
                shutil.copyfile(path, signatures / path.name)
    state = destination / "state"
    state.mkdir()
    operator_source = source / "operator-secrets" / "mfa-tickets.dpapi"
    if operator_source.exists():
        operator_destination = destination / "operator-secrets"
        operator_destination.mkdir()
        private_write(operator_destination / operator_source.name, operator_source.read_bytes())
    proxy = secrets.token_urlsafe(48)
    for role, spec in ROLES.items():
        root = state / role
        for folder in (root, root / "secrets", root / "certificates", root / "data", root / "temp"):
            folder.mkdir(parents=True, exist_ok=True)
        for name in spec["read"]:
            try:
                value = load_secret(source, name)
            except FileNotFoundError:
                if name.endswith("_database"):
                    continue
                raise
            if name.endswith("_database"):
                parsed = urlsplit(value.decode())
                query = parse_qs(parsed.query)
                query["sslrootcert"] = [str(root / "certificates" / "postgres.pem")]
                value = urlunsplit(parsed._replace(query=urlencode(query, doseq=True))).encode()
            write_protected(root / "secrets" / (name + ".dpapi"), value, name)
        for cert in (source / "certificates").glob("*"):
            if cert.suffix in {".pem", ".cer"}:
                shutil.copyfile(cert, root / "certificates" / cert.name)
        if role in {"marketplace", "gateway", "decoder", "collector"}:
            shutil.copyfile(source / "secrets" / (role + ".pem"), root / "secrets" / (role + ".pem"))
        if role == "marketplace":
            for name in ("pii-ring.dpapi", "lookup-ring.dpapi"):
                ring = source / "secrets" / name
                if ring.exists():
                    shutil.copyfile(ring, root / "secrets" / ring.name)
            write_protected(root / "secrets" / "proxy_token.dpapi", proxy.encode(), "proxy token")
        if role in {"marketplace", "gateway"}:
            old = source / "data" / (role + ".db" if role == "marketplace" else "gateway.db")
            if old.exists():
                original = connect(old)
                target = connect(root / "data" / old.name)
                try:
                    original.backup(target)
                finally:
                    target.close()
                    original.close()
        extra = {"owner": owner, "nginx": str(binaries / "nginx" / "nginx.exe"),
                 "clamd": str(binaries / "clamav" / "clamd.exe"), "freshclam": str(binaries / "clamav" / "freshclam.exe")}
        (root / "service.json").write_text(json.dumps(extra, indent=2), encoding="utf-8")
        if role == "nginx":
            shutil.copyfile(source / "secrets" / "marketplace.pem", root / "secrets" / "marketplace.pem")
            configuration(root, 8443, 18001, proxy, 8080, 8444)
        if role in {"clamd", "freshclam"}:
            body = f'DatabaseDirectory "{signatures}"\n'
            if role == "clamd":
                body += (f'TemporaryDirectory "{root / "temp"}"\nTCPSocket 3310\nTCPAddr 127.0.0.1\n'
                         'StreamMaxLength 5M\nMaxThreads 2\nMaxQueue 4\nMaxConnectionQueueLength 4\n'
                         'ReadTimeout 5\nCommandReadTimeout 5\nSendBufTimeout 500\nMaxScanTime 4000\n'
                         'MaxScanSize 10M\nMaxFileSize 5M\nMaxRecursion 8\nMaxFiles 50\nAlertExceedsMax yes\n'
                         'AlertEncrypted yes\nAlertBrokenMedia yes\nBytecode no\nSelfCheck 60\nExitOnOOM yes\n')
            else:
                body += 'DatabaseMirror database.clamav.net\nChecks 12\nTestDatabases yes\nConnectTimeout 10\nReceiveTimeout 20\n'
            (root / (role + ".conf")).write_text(body, encoding="utf-8")
        config = {"command": [str(python / "python.exe"), "-I", str(code / "service-app.py"), role, str(root)],
                  "cwd": str(code), "runtime": str(python), "temp": str(root / "temp"),
                  "memory_mb": spec["memory_mb"], "processes": spec["processes"]}
        (destination / (role + ".json")).write_text(json.dumps(config, indent=2), encoding="utf-8")
    manifest = {"owner": owner, "destination": str(destination), "roles": ROLES,
                "activation": "not installed", "docker": "deferred", "bitlocker": "deferred"}
    (destination / "deployment-plan.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--runtime", type=Path, default=Path(__file__).parent / "runtime")
    parser.add_argument("--owner", required=True)
    parser.add_argument("--clone-python", action="store_true")
    args = parser.parse_args()
    from market.nginx import runtime_lock
    with runtime_lock(args.runtime):
        prepare(args.runtime)
        prepare_hardening(args.runtime)
        print(json.dumps(prepare_layout(args.runtime, args.destination, owner=args.owner, clone_python=args.clone_python), indent=2))


if __name__ == "__main__":
    main()
