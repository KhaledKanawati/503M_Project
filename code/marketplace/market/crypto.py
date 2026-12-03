import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app
from werkzeug.security import check_password_hash
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1,
                                 hash_len=32, salt_len=24, type=Type.ID)


def password_hash(password):
    # Use memory-hard Argon2id with a fresh salt for each password.
    return PASSWORD_HASHER.hash(password)


def password_matches(stored, candidate):
    try:
        if stored.startswith("$argon2id$"):
            return PASSWORD_HASHER.verify(stored, candidate)
        # Existing accounts retain access while their hashes migrate at login.
        if stored.startswith(("scrypt:", "pbkdf2:")):
            return check_password_hash(stored, candidate)
    except (InvalidHashError, VerificationError, ValueError, TypeError):
        pass
    return False


def password_needs_rehash(stored):
    return not stored.startswith("$argon2id$") or PASSWORD_HASHER.check_needs_rehash(stored)


def email_key(email):
    # Index the encrypted email using a separately keyed digest.
    return hmac.new(current_app.config["LOOKUP_KEY"], email.encode("utf-8"), "sha256").hexdigest()


def encrypt(value, record, field):
    # Use a fresh nonce and bind the ciphertext to its record and field.
    nonce = secrets.token_bytes(12)
    version = current_app.config.get("PII_ACTIVE_VERSION", 0)
    keys = current_app.config.get("PII_KEYS", {0: current_app.config["PII_KEY"]})
    header = b"MSQ1" + version.to_bytes(4, "big")
    aad = header + f"{field}/{record}".encode("ascii")
    return header + nonce + AESGCM(keys[version]).encrypt(nonce, value.encode("utf-8"), aad)


def decrypt(blob, record, field):
    blob = bytes(blob)
    aad = f"{field}/{record}".encode("ascii")
    keys = current_app.config.get("PII_KEYS", {0: current_app.config["PII_KEY"]})
    if blob.startswith(b"MSQ1"):
        header, blob = blob[:8], blob[8:]
        version = int.from_bytes(header[4:], "big")
        aad = header + aad
    else:
        version = 0  # Read legacy ciphertext while it migrates transactionally.
    return AESGCM(keys[version]).decrypt(blob[:12], blob[12:], aad).decode("utf-8")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

