import hmac
import re
import secrets
import sqlite3
import time
import uuid
from pathlib import Path

from flask import Blueprint, g, make_response, request, current_app

from .crypto import decrypt, digest, email_key, encrypt, password_hash, password_matches, password_needs_rehash
from .db import get_db
from .http import (Problem, TOKEN, audit, audit_on_commit, identifier, invalid, page, paginated, payload,
                   query_fields, rate_limits, text)
from .policy import event, guard, roles

bp = Blueprint("accounts", __name__)
COOKIE = "__Host-market_session"
ANONYMOUS_TTL = 900
SESSION_TTL = 3600
EMAIL = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+")
PHONE = re.compile(r"\+?[0-9][0-9 ()-]{5,24}[0-9]")
COMMON_PASSWORDS = {"password123456", "password12345678", "qwerty12345678", "12345678901234",
                    "abcdefghijklmn", "letmeinletmein", "11111111111111", "123456789012345"}
_BLOCKLIST = None


def blocklist():
    # 29,974 normalized entries from zxcvbn's top 30,000 leaked passwords, loaded once.
    global _BLOCKLIST
    if _BLOCKLIST is None:
        lines = Path(__file__).with_name("common-passwords.txt").read_text(encoding="utf-8").splitlines()
        _BLOCKLIST = frozenset(line for line in lines if line and not line.startswith("#"))
    return _BLOCKLIST


def weak_password(value):
    """Reject passphrases that are a leaked password padded, repeated or decorated to reach 14 characters."""
    folded = value.casefold()
    if folded in COMMON_PASSWORDS:
        return True
    normal = re.sub(r"[^0-9a-z]", "", folded)
    core = normal.strip("0123456789")
    if len(set(normal)) <= 3 or not core:
        return True
    common = blocklist()
    if normal in common or core in common:
        return True
    # A short unit repeated, such as "dragondragon" or "abcabcabc".
    return any(len(core) % size == 0 and core == core[:size] * (len(core) // size)
               and (size <= 3 or core[:size] in common) for size in range(1, len(core) // 2 + 1))


def normalize_email(value):
    value = text(value, 5, 254, "email").lower()
    local, _, domain = value.partition("@")
    if (not EMAIL.fullmatch(value) or len(local) > 64 or local.startswith(".") or local.endswith(".")
            or ".." in local or any(len(label) > 63 or label.startswith("-") or label.endswith("-")
                                    for label in domain.split("."))):
        invalid("Invalid email.")
    return value


def password_value(value, new=False):
    # Bound password hashing work and reject common passwords during setup.
    minimum = 14 if new else 1
    if type(value) is not str or not minimum <= len(value) <= 128:
        invalid("Use a password of 14 to 128 characters." if new else "Invalid credentials format.")
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        invalid("Invalid password.")
    if new and (not value.strip() or weak_password(value)):
        invalid("Choose a longer, less common passphrase.")
    return value


def phone_value(value):
    value = text(value, 7, 26, "phone number")
    if not PHONE.fullmatch(value) or not 7 <= sum(c.isdigit() for c in value) <= 15:
        invalid("Invalid phone number.")
    return value


def insert_user(db, email, full_name, phone, password, base_role="buyer", seller_state=None,
                store_name=None, bootstrap=False):
    user_id = uuid.uuid4().hex
    db.execute(
        "INSERT INTO users(id,email_key,email,full_name,phone,password_hash,base_role,"
        "seller_state,store_name,bootstrap) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (user_id, email_key(email), encrypt(email, user_id, "email"), encrypt(full_name, user_id, "full_name"),
         encrypt(phone, user_id, "phone"), password_hash(password), base_role, seller_state, store_name, int(bootstrap)),
    )
    return user_id


def load_identity():
    # Resolve the opaque cookie through an unexpired server-side session.
    g.user = g.session = None
    g.mfa_verified = False
    token = request.cookies.get(COOKIE, "")
    if not TOKEN.fullmatch(token):
        return
    db = get_db()
    session = db.execute("SELECT * FROM sessions WHERE token_hash=? AND expires>?",
                         (digest(token), int(time.time()))).fetchone()
    if session is None:
        return
    if session["user_id"] is not None:
        # Look up suspension on every request so an old cookie cannot grant access.
        user = db.execute("SELECT * FROM users WHERE id=? AND suspended=0",
                          (session["user_id"],)).fetchone()
        if user is None:
            return
        # Reject older password-only staff cookies after MFA is deployed.
        g.mfa_verified = db.execute("SELECT 1 FROM mfa_sessions WHERE session_hash=?", (session["token_hash"],)).fetchone() is not None
        if user["base_role"] in {"admin", "finance"} and not g.mfa_verified:
            return
        g.user = user
    g.session = session


def verify_csrf(action):
    # Bind writes to the session token and check the browser's origin signals.
    origin = request.headers.get("Origin")
    fetch_site = request.headers.get("Sec-Fetch-Site")
    token = request.headers.get("X-CSRF-Token", "")
    if (g.session is None or not TOKEN.fullmatch(token)
            or not hmac.compare_digest(g.session["csrf"], token)
            or (origin is not None and origin != request.host_url.rstrip("/"))
            or fetch_site in {"cross-site", "same-site"}):
        event(action, "deny", "CSRF")
        if action == "login":
            audit("login", outcome="deny", reason="csrf")
        raise Problem(403, "csrf_rejected", "Request verification failed. Refresh and try again.")


def new_session(user_id=None, *, mfa_verified=False):
    db = get_db()
    # Rotate the session ID and CSRF token to prevent session fixation.
    if g.session is not None:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (g.session["token_hash"],))
    now = int(time.time())
    db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    ttl = SESSION_TTL if user_id else ANONYMOUS_TTL
    db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (digest(token), user_id, csrf, now + ttl))
    if mfa_verified or (user_id and g.user is not None and g.user["id"] == user_id
                        and getattr(g, "mfa_verified", False)):
        db.execute("INSERT INTO mfa_sessions VALUES (?)", (digest(token),))
    response = make_response({"csrf_token": csrf, "expires_in": ttl})
    # Keep the session cookie host-only and out of reach of browser scripts.
    response.set_cookie(COOKIE, token, max_age=ttl, secure=True, httponly=True, samesite="Lax", path="/")
    return response


def ip():
    # Use the connection address so forged forwarding headers cannot reset limits.
    return request.remote_addr or "unknown"


def auth_limit():
    return rate_limits([("auth_ip", ip(), 20, 300)])


def login_limit():
    # Read one bounded JSON object. Count the IP even when the email is missing or malformed.
    limited = auth_limit()
    if limited is not None:
        audit("login", outcome="deny", reason="rate_limit")
        return limited
    try:
        email = normalize_email(payload(("email", "password"))["email"])
    except Problem:
        audit("login", outcome="deny", reason="invalid_input")
        raise
    # Limit guesses against the same account across different client addresses.
    limited = rate_limits([("auth_email", email_key(email), 8, 300)])
    if limited is not None:
        audit("login", outcome="deny", reason="rate_limit")
    return limited


def csrf_limit():
    if g.session is None:
        return rate_limits([("csrf_ip", ip(), 60, 300)])
    return None


@bp.get("/api/v1/auth/csrf")
@guard("csrf", write=True, rate=csrf_limit)
def csrf():
    if g.session is None:
        return new_session()
    return {"csrf_token": g.session["csrf"], "expires_in": max(0, g.session["expires"] - int(time.time()))}


@bp.post("/api/v1/auth/register")
@guard("register", write=True, rate=auth_limit)
def register():
    data = payload(("email", "full_name", "phone", "password"))
    email = normalize_email(data["email"])
    name = text(data["full_name"], 2, 100, "full name")
    phone = phone_value(data["phone"])
    password = password_value(data["password"], new=True)
    try:
        insert_user(get_db(), email, name, phone, password)
    except sqlite3.IntegrityError:
        if get_db().execute("SELECT 1 FROM users WHERE email_key=?", (email_key(email),)).fetchone() is None:
            raise
    # Existing email gets the same response and password hashing work.
    return {"message": "Registration received. You can now try signing in."}, 202


@bp.post("/api/v1/auth/login")
@guard("login", write=True, rate=login_limit)
def login():
    data = payload(("email", "password"))
    email = normalize_email(data["email"])
    try:
        candidate = password_value(data["password"])
    except Problem:
        audit("login", outcome="deny", reason="invalid_input")
        raise
    user = get_db().execute("SELECT * FROM users WHERE email_key=?", (email_key(email),)).fetchone()
    # Run password verification even for an unknown email to reduce timing leaks.
    stored = user["password_hash"] if user else current_app.config["DUMMY_PASSWORD_HASH"]
    valid = password_matches(stored, candidate)
    if not valid or user is None or user["suspended"]:
        audit("login", outcome="deny", reason="credentials_or_account")
        raise Problem(401, "invalid_credentials", "Invalid email or password.")
    if password_needs_rehash(stored):
        get_db().execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash(candidate), user["id"]))
        audit_on_commit("password_hash_upgraded", subject=user["id"])
    if user["base_role"] in {"admin", "finance"} or get_db().execute(
            "SELECT 1 FROM mfa_credentials WHERE user_id=?", (user["id"],)).fetchone():
        from .mfa import start
        return start(user)
    response = new_session(user["id"])
    audit_on_commit("login", outcome="allow", subject=user["id"])
    return response


@bp.post("/api/v1/auth/logout")
@guard("logout", write=True)
def logout():
    payload(())
    get_db().execute("DELETE FROM sessions WHERE token_hash=?", (g.session["token_hash"],))
    response = make_response("", 204)
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="Lax", path="/")
    return response


@bp.get("/api/v1/auth/me")
@guard("me")
def me():
    user = g.user
    return {"id": user["id"], "email": decrypt(user["email"], user["id"], "email"),
            "full_name": decrypt(user["full_name"], user["id"], "full_name"),
            "roles": sorted(roles(user)), "seller_state": user["seller_state"],
            "store_name": user["store_name"], "bootstrap_required": bool(user["bootstrap"])}


def check_password_change(data):
    # Require the current password before allowing a credential change.
    old = password_value(data["current_password"])
    new = password_value(data["new_password"], new=True)
    if not password_matches(g.user["password_hash"], old):
        audit("reauthentication", subject=g.user["id"], outcome="deny")
        raise Problem(403, "invalid_credentials", "Current password is incorrect.")
    if new == old:
        invalid("Choose a different password.")
    return password_hash(new)


def revoke_user(user_id):
    # Invalidate every outstanding session after rotation or suspension.
    db = get_db()
    db.execute("DELETE FROM sessions WHERE token_hash IN (SELECT session_hash FROM mfa_pending WHERE user_id=?)", (user_id,))
    db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


@bp.post("/api/v1/auth/password")
@guard("password", write=True, rate=auth_limit)
def change_password():
    data = payload(("current_password", "new_password"))
    stored = check_password_change(data)
    get_db().execute("UPDATE users SET password_hash=? WHERE id=?", (stored, g.user["id"]))
    revoke_user(g.user["id"])
    audit_on_commit("password_change", subject=g.user["id"], outcome="allow")
    return new_session(g.user["id"])


@bp.post("/api/v1/admin/bootstrap")
@guard("bootstrap", write=True, rate=auth_limit)
def bootstrap():
    if not g.user["bootstrap"]:
        raise Problem(409, "already_configured", "The administrator is already configured.")
    data = payload(("current_password", "new_email", "new_password"))
    email = normalize_email(data["new_email"])
    key = email_key(email)
    stored = check_password_change(data)
    if hmac.compare_digest(key, g.user["email_key"]):
        invalid("Choose a different email.")
    db, user_id = get_db(), g.user["id"]
    if db.execute("SELECT 1 FROM users WHERE email_key=?", (key,)).fetchone():
        raise Problem(409, "email_unavailable", "The requested email is unavailable.")
    db.execute("UPDATE users SET email_key=?, email=?, password_hash=?, bootstrap=0 WHERE id=?",
               (key, encrypt(email, user_id, "email"), stored, user_id))
    revoke_user(user_id)
    audit_on_commit("admin_operation", action="bootstrap", actor=user_id, target=user_id)
    return new_session(user_id)


@bp.post("/api/v1/seller/application")
@guard("seller_apply", write=True)
def apply():
    data = payload(("store_name",))
    store = text(data["store_name"], 2, 80, "store name")
    # A seller application always starts unverified.
    result = get_db().execute("UPDATE users SET seller_state='unverified',store_name=? "
                              "WHERE id=? AND seller_state IS NULL", (store, g.user["id"]))
    if result.rowcount != 1:
        raise Problem(409, "already_applied", "A seller application already exists.")
    audit_on_commit("seller_application", subject=g.user["id"])
    return {"seller_state": "unverified", "store_name": store}, 201


def admin_target(account_id):
    row = get_db().execute("SELECT id,base_role,seller_state,suspended FROM users WHERE id=?",
                           (identifier(account_id),)).fetchone()
    if row is None:
        raise Problem(404, "not_found", "Resource not found.")
    return row


@bp.get("/api/v1/admin/accounts")
@guard("admin_accounts")
def list_accounts():
    # Admin needs the email to identify an account to verify or suspend; phone and name stay private.
    query_fields("page", "email")
    index = page()
    columns = "SELECT id, email, base_role, seller_state, store_name, suspended, bootstrap FROM users"
    if "email" in request.args:
        rows = get_db().execute(columns + " WHERE email_key=?",
                                (email_key(normalize_email(request.args["email"])),)).fetchall()
    else:
        rows = get_db().execute(columns + " ORDER BY id LIMIT 26 OFFSET ?", ((index - 1) * 25,)).fetchall()
    audit("admin_operation", action="list_accounts", actor=g.user["id"], filtered="email" in request.args)

    def account(row):
        item = dict(row)
        item["email"] = decrypt(row["email"], row["id"], "email")
        return item
    return paginated(rows, index, account)


@bp.post("/api/v1/admin/accounts/<account_id>/verify")
@guard("verify_seller", write=True)
def verify_seller(account_id):
    payload(())
    target = admin_target(account_id)
    if target["base_role"] != "buyer" or target["seller_state"] != "unverified" or target["suspended"]:
        raise Problem(409, "not_verifiable", "Only an active, unverified seller can be verified.")
    get_db().execute("UPDATE users SET seller_state='verified' WHERE id=?", (target["id"],))
    audit_on_commit("admin_operation", action="verify_seller", actor=g.user["id"], target=target["id"])
    return {"id": target["id"], "seller_state": "verified"}


@bp.patch("/api/v1/admin/accounts/<account_id>/status")
@guard("account_status", admin_target, write=True)
def account_status(account_id):
    # The central SoD policy has already denied an Admin targeting its own account.
    data = payload(("suspended",))
    if type(data["suspended"]) is not bool:
        invalid("Invalid suspension status.")
    target = g.resource
    get_db().execute("UPDATE users SET suspended=? WHERE id=?", (int(data["suspended"]), target["id"]))
    if data["suspended"]:
        revoke_user(target["id"])
    audit_on_commit("admin_operation", action="suspend" if data["suspended"] else "reactivate",
                    actor=g.user["id"], target=target["id"])
    return {"id": target["id"], "suspended": data["suspended"]}

