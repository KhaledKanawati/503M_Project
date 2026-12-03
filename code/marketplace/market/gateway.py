import hmac
from pathlib import Path
import uuid

from flask import Flask, Response, request

from .db import get_db, initialize, transaction
from .http import Problem, audit, decode_json, install_http, invalid
from .payment import CHARGE_PATH, signed_headers, validate_charge, wire_digest, wire_json
from .policy import guard_gateway


def create_gateway(database, *, key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("The gateway key must contain 32 random bytes.")
    app = Flask("payment_gateway", static_folder=None)
    location = str(database) if str(database).startswith(("postgresql://", "postgres://")) else str(Path(database))
    app.config.update(DATABASE=location, TRUSTED_HOSTS=["127.0.0.1", "localhost"])
    initialize(database, "gateway.sql")
    install_http(app)

    @app.post(CHARGE_PATH)
    @guard_gateway(key)
    def charge(raw):
        if request.mimetype != "application/json":
            raise Problem(415, "unsupported_media_type", "Expected application/json.")
        if request.query_string:
            invalid()
        try:
            data = decode_json(raw)
        except (ValueError, RecursionError):
            invalid()
        if not validate_charge(data):
            invalid()

        db, request_hash = get_db(), wire_digest(raw)
        idem = data["idempotency_key"]
        # Serialize creation so an exact retry gets the existing charge ID.
        with transaction(db, write=True):
            row = db.execute("SELECT * FROM charges WHERE idempotency_key=?", (idem,)).fetchone()
            if row is None:
                outcome = "Approved" if data["card_label"] == "TEST-APPROVE" else "Declined"
                db.execute("INSERT INTO charges VALUES (?,?,?,?,?,?)",
                           (idem, request_hash, uuid.uuid4().hex, data["amount_cents"], data["currency"], outcome))
                row = db.execute("SELECT * FROM charges WHERE idempotency_key=?", (idem,)).fetchone()
                replay = False
            elif not hmac.compare_digest(row["request_digest"], request_hash):
                audit("gateway_conflict", action="charge", outcome="deny")
                raise Problem(409, "idempotency_conflict", "That charge key was already used for a different request.")
            else:
                replay = True
            result = dict(row)
            details = {"charge_id": result["charge_id"], "decision": result["decision"],
                       "amount_cents": result["amount_cents"], "replay": replay}
            from .audit_outbox import persist, deliver
            persist([("gateway_charge", details)])
        if app.config.get("AUDIT_SINK") is not None:
            deliver()
        else:
            audit("gateway_charge", **details)
        body = wire_json(result)
        return Response(body, headers=signed_headers(body, key, "response"))

    return app

