"""Staff second factors. Pending password proof never grants an authenticated session."""
import hmac
import json
import re
import secrets
import time

import pyotp
from flask import Blueprint, g

from .crypto import decrypt, digest, encrypt
from .db import get_db
from .http import Problem, audit_on_commit, payload, rate_limits
from .policy import guard

bp = Blueprint("mfa", __name__, url_prefix="/api/v1/auth/mfa")


def start(user):
    from .accounts import new_session
    db = get_db()
    enrolled = db.execute("SELECT 1 FROM mfa_credentials WHERE user_id=?", (user["id"],)).fetchone()
    response = new_session()
    # The anonymous cookie identifies the challenge, never the privileged user.
    cookie = response.headers["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
    secret = None if enrolled else pyotp.random_base32()
    db.execute("DELETE FROM mfa_pending WHERE expires<=?", (int(time.time()),))
    db.execute("INSERT INTO mfa_pending VALUES (?,?,?,?,?)",
               (digest(cookie), user["id"], encrypt(secret, user["id"], "mfa_pending") if secret else None,
                int(time.time()) + 300, 0))
    body = response.get_json()
    body.update(mfa_required=True, enrollment_required=not bool(enrolled))
    response.set_data(json.dumps(body))
    response.status_code = 202
    audit_on_commit("mfa_challenge", subject=user["id"], enrollment=not bool(enrolled))
    return response


def limit():
    from .accounts import ip
    return rate_limits([("mfa_ip", ip(), 15, 300)])


def issue_ticket(db, user_id):
    # Called by the local operator/seed only. There is no HTTP endpoint that issues tickets.
    ticket = secrets.token_urlsafe(32)
    db.execute("INSERT INTO mfa_enrollment_tickets VALUES (?,?,?) ON CONFLICT(user_id) DO UPDATE "
               "SET ticket_hash=excluded.ticket_hash,expires=excluded.expires",
               (user_id, digest(ticket), int(time.time()) + 86400))
    return ticket


@bp.post("/enroll")
@guard("mfa_verify", write=True, rate=limit)
def enroll():
    from .http import TOKEN
    data = payload(("enrollment_ticket",))
    ticket = data["enrollment_ticket"]
    db = get_db()
    pending = db.execute("SELECT * FROM mfa_pending WHERE session_hash=? AND expires>?",
                         (g.session["token_hash"], int(time.time()))).fetchone() if g.session else None
    if pending is None or pending["attempts"] >= 5 or pending["secret"] is None:
        raise Problem(401, "mfa_expired", "Sign in again to enroll your authenticator.")
    saved = db.execute("SELECT * FROM mfa_enrollment_tickets WHERE user_id=? AND expires>?",
                       (pending["user_id"], int(time.time()))).fetchone()
    if (type(ticket) is not str or not TOKEN.fullmatch(ticket) or saved is None
            or not hmac.compare_digest(saved["ticket_hash"], digest(ticket))):
        db.execute("UPDATE mfa_pending SET attempts=attempts+1 WHERE session_hash=?", (pending["session_hash"],))
        audit_on_commit("mfa_enrollment", outcome="deny", subject=pending["user_id"])
        return {"error": "enrollment_rejected", "message": "Use the enrollment ticket provided by the local operator."}, 401
    db.execute("DELETE FROM mfa_enrollment_tickets WHERE user_id=?", (pending["user_id"],))
    db.execute("INSERT INTO mfa_enrollment_grants VALUES (?,?)", (pending["session_hash"], pending["expires"]))
    audit_on_commit("mfa_enrollment", outcome="allow", subject=pending["user_id"])
    return {"enrollment_secret": decrypt(pending["secret"], pending["user_id"], "mfa_pending")}


@bp.post("/verify")
@guard("mfa_verify", write=True, rate=limit)
def verify():
    data = payload(("code",))
    code = data["code"]
    if type(code) is not str or not re.fullmatch(r"(?:[0-9]{6}|[a-f0-9]{24})", code):
        raise Problem(401, "mfa_rejected", "Code not accepted. Try a current authenticator or recovery code.")
    db = get_db()
    pending = db.execute("SELECT * FROM mfa_pending WHERE session_hash=? AND expires>?",
                         (g.session["token_hash"], int(time.time()))).fetchone() if g.session else None
    if pending is None or pending["attempts"] >= 5:
        raise Problem(401, "mfa_expired", "Sign in again to get a new verification challenge.")
    user = db.execute("SELECT * FROM users WHERE id=? AND suspended=0", (pending["user_id"],)).fetchone()
    if user is None:
        raise Problem(401, "mfa_expired", "Sign in again.")
    credential = db.execute("SELECT * FROM mfa_credentials WHERE user_id=?", (user["id"],)).fetchone()
    enrollment = credential is None
    if enrollment and db.execute("SELECT 1 FROM mfa_enrollment_grants WHERE session_hash=? AND expires>?",
                                 (pending["session_hash"], int(time.time()))).fetchone() is None:
        raise Problem(401, "enrollment_required", "Redeem a local operator enrollment ticket first.")
    secret = decrypt(pending["secret"] if enrollment else credential["secret"], user["id"],
                     "mfa_pending" if enrollment else "mfa")
    now_step = int(time.time()) // 30
    matched = None
    if len(code) == 6:
        for step in range(now_step - 1, now_step + 2):
            if hmac.compare_digest(pyotp.TOTP(secret).at(step * 30), code):
                if enrollment or step > credential["last_step"]:
                    matched = step
    elif not enrollment:
        deleted = db.execute("DELETE FROM mfa_recovery WHERE user_id=? AND code_hash=?",
                             (user["id"], digest(code))).rowcount
        if deleted == 1:
            matched = credential["last_step"]
    if matched is None:
        # Return a denial so the failed-attempt counter commits instead of rolling back.
        db.execute("UPDATE mfa_pending SET attempts=attempts+1 WHERE session_hash=?", (pending["session_hash"],))
        audit_on_commit("mfa", outcome="deny", subject=user["id"])
        return {"error": "mfa_rejected", "message": "Code not accepted. Check your authenticator."}, 401
    recovery = []
    if enrollment:
        db.execute("INSERT INTO mfa_credentials VALUES (?,?,?)",
                   (user["id"], encrypt(secret, user["id"], "mfa"), matched))
        recovery = [secrets.token_hex(12) for _ in range(10)]
        db.executemany("INSERT INTO mfa_recovery VALUES (?,?)", [(user["id"], digest(c)) for c in recovery])
    else:
        db.execute("UPDATE mfa_credentials SET last_step=? WHERE user_id=?", (matched, user["id"]))
    # Consume every outstanding password challenge for this account after successful proof.
    db.execute("DELETE FROM mfa_pending WHERE user_id=?", (user["id"],))
    from .accounts import new_session
    response = new_session(user["id"], mfa_verified=True)
    if recovery:
        body = response.get_json()
        body["recovery_codes"] = recovery
        response.set_data(json.dumps(body))
    audit_on_commit("mfa", outcome="allow", subject=user["id"], recovery=len(code) == 24)
    audit_on_commit("login", outcome="allow", subject=user["id"])
    return response
