"""Windows DPAPI wrapping. Deployment ACLs remain essential for machine-scope blobs."""
import base64
import json
import os


def protect(data, label):
    import win32crypt
    # Audit protection operations and prohibit interactive prompts in services.
    return win32crypt.CryptProtectData(data, "Market Square " + label, None, None, None, 0x15)


def unprotect(blob):
    import win32crypt
    return win32crypt.CryptUnprotectData(blob, None, None, None, 1)[1]


def write_protected(path, data, label):
    from .local import private_write
    temporary = path.with_name(path.name + ".new")
    if temporary.exists():
        raise RuntimeError("An unfinished secret-store update needs operator review.")
    private_write(temporary, protect(data, label))
    # Verify the wrapped value before replacing the active version.
    if unprotect(temporary.read_bytes()) != data:
        raise RuntimeError("Secret-store verification failed")
    temporary.replace(path)


def pii_keys(root):
    from .local import load_secret
    path = root / "secrets" / "pii-ring.dpapi"
    plain = path.with_suffix('.json')
    if not path.exists() and os.name == 'posix' and plain.exists():
        data = json.loads(plain.read_bytes())
    elif not path.exists():
        return 0, {0: load_secret(root, "pii")}
    else:
        data = json.loads(unprotect(path.read_bytes()))
    keys = {int(version): base64.b64decode(value, validate=True) for version, value in data["keys"].items()}
    active = data["active"]
    if type(active) is not int or active not in keys or any(len(k) != 32 for k in keys.values()):
        raise RuntimeError("Invalid encryption keyring")
    return active, keys


def save_pii_keys(root, active, keys):
    body = {"active": active, "keys": {str(v): base64.b64encode(k).decode("ascii") for v, k in keys.items()}}
    save_ring(root / "secrets" / "pii-ring", body, "PII keyring")


def lookup_keys(root):
    from .local import load_secret
    path = root / "secrets" / "lookup-ring.dpapi"
    plain = path.with_suffix('.json')
    if not path.exists() and os.name == 'posix' and plain.exists():
        data = json.loads(plain.read_bytes())
    elif not path.exists():
        return {0: load_secret(root, "lookup")}
    else:
        data = json.loads(unprotect(path.read_bytes()))
    keys = {int(v): base64.b64decode(k, validate=True) for v, k in data.items()}
    if any(len(k) != 32 for k in keys.values()):
        raise RuntimeError("Invalid lookup keyring")
    return keys


def save_lookup_keys(root, keys):
    body = {str(v): base64.b64encode(k).decode("ascii") for v, k in keys.items()}
    save_ring(root / "secrets" / "lookup-ring", body, "Lookup keyring")


def save_ring(path, body, label):
    raw = json.dumps(body).encode()
    if os.name == 'nt':
        write_protected(path.with_suffix('.dpapi'), raw, label)
    else:
        # Linux volume permissions and read-only role mounts protect this keyring.
        # This is deliberately labelled JSON, never misrepresented as a DPAPI blob.
        from .local import private_write
        target = path.with_suffix('.json'); temporary = path.with_suffix('.new')
        private_write(temporary, raw)
        temporary.replace(target)
