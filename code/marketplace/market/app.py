from pathlib import Path
import secrets

from flask import Flask

from . import accounts, catalog, checkout, coupons, orders, photos, web, mfa, media
from .crypto import password_hash
from .db import initialize
from .http import install_http
from .policy import load_policy


def create_app(database, *, pii_key, lookup_key, payment_client=None, policy_path=None, proxy_token=None,
               photo_processor=None, media_origin=None, media_key=None, pii_keyring=None, lookup_keyring=None,
               proxy_peers=None):
    # Use separate keys for encryption and lookup digests.
    for key in (pii_key, lookup_key):
        if type(key) is not bytes or len(key) != 32:
            raise ValueError("Marketplace keys must contain 32 random bytes.")
    if pii_key == lookup_key:
        raise ValueError("Marketplace keys must be distinct.")
    app = Flask("marketplace", static_folder=None)
    location = str(database) if str(database).startswith(("postgresql://", "postgres://")) else str(Path(database))
    app.config.update(DATABASE=location, PII_KEY=pii_key, LOOKUP_KEY=lookup_key,
                      PAYMENT_CLIENT=payment_client, POLICIES=load_policy(policy_path),
                      DUMMY_PASSWORD_HASH=password_hash(secrets.token_urlsafe(32)),
                      TRUSTED_HOSTS=["127.0.0.1", "localhost"])
    initialize(database, "market.sql")
    from .db import connect
    db = connect(location)
    try:
        version = db.execute("SELECT version FROM key_state WHERE name='lookup'").fetchone()[0]
    finally:
        db.close()
    if lookup_keyring is not None:
        if version not in lookup_keyring or any(type(k) is not bytes or len(k) != 32 for k in lookup_keyring.values()):
            raise RuntimeError("Lookup key version unavailable")
        app.config["LOOKUP_KEY"] = lookup_keyring[version]
    elif version:
        raise RuntimeError("Supply the versioned lookup keyring for this database")
    from .upload_security import decode
    app.config["PHOTO_PROCESSOR"] = photo_processor or decode
    if media_origin is not None:
        from urllib.parse import urlsplit
        target = urlsplit(media_origin)
        if (target.scheme != "https" or target.hostname != "localhost" or target.port is None
                or target.username or target.password or target.path or target.query or target.fragment):
            raise ValueError("Media must use a dedicated HTTPS localhost origin.")
    app.config.update(MEDIA_ORIGIN=media_origin, MEDIA_KEY=media_key or secrets.token_bytes(32))
    if pii_keyring:
        active, keys = pii_keyring
        if active not in keys or any(type(k) is not bytes or len(k) != 32 for k in keys.values()):
            raise ValueError("Invalid PII keyring")
        app.config.update(PII_KEYS=keys, PII_ACTIVE_VERSION=active)
    install_http(app)
    app.register_blueprint(accounts.bp)
    app.register_blueprint(mfa.bp)
    app.register_blueprint(media.bp)
    app.register_blueprint(catalog.bp)
    app.register_blueprint(photos.bp)
    app.register_blueprint(checkout.bp)
    app.register_blueprint(coupons.bp)
    app.register_blueprint(orders.bp)
    app.register_blueprint(web.bp)
    # Refuse to start if a marketplace route lacks a policy binding.
    for rule in app.url_map.iter_rules():
        action = getattr(app.view_functions[rule.endpoint], "policy_action", None)
        if action not in app.config["POLICIES"]:
            raise RuntimeError(f"No policy binding for {rule.endpoint}")
    if proxy_token is not None:
        from .proxy import NginxOnly
        app.wsgi_app = NginxOnly(app.wsgi_app, proxy_token, peers=proxy_peers)
    return app

