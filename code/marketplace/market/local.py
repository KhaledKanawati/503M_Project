import ipaddress
import os
import secrets
import ssl
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOST = "127.0.0.1"
MARKET_PORT = 8443
SECRETS = ("pii", "lookup", "gateway_hmac")


def directory(directory_path):
    directory_path.mkdir(mode=0o700, parents=True, exist_ok=True)


def private_write(path, content):
    # Create keys exclusively and request owner-only permissions where supported.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
    if os.name == "nt":
        import win32api
        import win32con
        import win32security
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            owner = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        finally:
            token.Close()
        acl = win32security.ACL()
        for sid in (owner, win32security.CreateWellKnownSid(win32security.WinLocalSystemSid),
                    win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)):
            acl.AddAccessAllowedAce(win32security.ACL_REVISION, 0x1F01FF, sid)
        win32security.SetNamedSecurityInfo(str(path), win32security.SE_FILE_OBJECT,
                                          win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                                          None, None, acl, None)


def load_secret(root, name):
    wrapped = root / "secrets" / (name + ".dpapi")
    if wrapped.exists():
        from .secret_store import unprotect
        return unprotect(wrapped.read_bytes())
    return (root / "secrets" / (name + ".key")).read_bytes()


def prepare(root):
    data = root / "data"
    keys = root / "secrets"
    public = root / "certificates"
    for target in (root, data, keys, public):
        directory(target)
    # Generate local secrets outside the source tree's web assets.
    for name in SECRETS:
        path = keys / (name + ".key")
        if not path.exists() and not path.with_suffix(".dpapi").exists():
            if (data / "marketplace.db").exists() or (data / "gateway.db").exists():
                raise RuntimeError(f"Restore the missing local key {name} before starting with existing data.")
            if os.name == "nt":
                from .secret_store import write_protected
                write_protected(path.with_suffix(".dpapi"), secrets.token_bytes(32), name)
            else:
                private_write(path, secrets.token_bytes(32))
    prepare_marketplace_certificate(keys, public)
    prepare_certificate(keys, public, "gateway")


def prepare_hardening(root):
    from .secret_store import write_protected
    for name in ("audit_hmac", "upload_hmac"):
        path = root / "secrets" / (name + ".dpapi")
        if not path.exists():
            write_protected(path, secrets.token_bytes(32), name)
    for service in ("collector", "decoder"):
        prepare_certificate(root / "secrets", root / "certificates", service)


def service_key(keys, service):
    key_path = keys / (service + ".pem")
    if key_path.exists():
        return serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    private_write(key_path, key.private_bytes(serialization.Encoding.PEM,
                                             serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
    return key


def save_certificate(path, data):
    replacement = path.with_name(path.name + ".tmp")
    replacement.write_bytes(data)
    replacement.replace(path)


def prepare_marketplace_certificate(keys, public):
    # The browser can trust this local root. Its signing key is never written to disk.
    root_path = public / "marketplace.pem"
    leaf_path = public / "marketplace-server.pem"
    windows_path = public / "marketplace.cer"
    key = service_key(keys, "marketplace")
    now = datetime.now(timezone.utc)
    if root_path.is_file() and leaf_path.is_file():
        root = x509.load_pem_x509_certificate(root_path.read_bytes())
        leaf = x509.load_pem_x509_certificate(leaf_path.read_bytes())
        try:
            leaf.verify_directly_issued_by(root)
        except (ValueError, InvalidSignature):
            leaf = None
        if (leaf is not None and leaf.public_key() == key.public_key()
                and leaf.not_valid_after_utc > now + timedelta(days=1)):
            encoded = root.public_bytes(serialization.Encoding.DER)
            if not windows_path.exists() or windows_path.read_bytes() != encoded:
                save_certificate(windows_path, encoded)
            return

    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Market Square Local Demo CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Market Square localhost")])
    first, last = now - timedelta(minutes=5), now + timedelta(days=365)
    root = (
        x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name).public_key(root_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(first).not_valid_after(last)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .add_extension(x509.NameConstraints([x509.DNSName("localhost"),
                                              x509.IPAddress(ipaddress.ip_network(HOST + "/32"))], None),
                       critical=True)
        .sign(root_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder().subject_name(leaf_name).issuer_name(root_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(first).not_valid_after(last)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST)),
                                                     x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    save_certificate(root_path, root.public_bytes(serialization.Encoding.PEM))
    save_certificate(leaf_path, leaf.public_bytes(serialization.Encoding.PEM))
    save_certificate(windows_path, root.public_bytes(serialization.Encoding.DER))


def prepare_certificate(keys, public, service):
    key_path, cert_path = keys / (service + ".pem"), public / (service + ".pem")
    if key_path.is_file() and cert_path.is_file():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        if cert.not_valid_after_utc > datetime.now(timezone.utc) + timedelta(days=1):
            return
    key = service_key(keys, service)
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Marketplace local {service}")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST)),
                                                       x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, algorithm=hashes.SHA256()))
    save_certificate(cert_path, cert.public_bytes(serialization.Encoding.PEM))


def server_tls(root, service):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    cert_name = "marketplace-server.pem" if service == "marketplace" else service + ".pem"
    context.load_cert_chain(str(root / "certificates" / cert_name),
                            str(root / "secrets" / (service + ".pem")))
    return context

