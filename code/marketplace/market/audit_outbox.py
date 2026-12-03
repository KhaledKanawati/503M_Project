"""Commit business changes and their audit event together, then deliver with a stable ID."""
import json
import time
import uuid

from flask import current_app, g

from .db import get_db
from .http import Problem, audit


def persist(events):
    if current_app.config.get("AUDIT_SINK") is None:
        return []
    db = get_db()
    # Bound durable backlog. Collector outages must not turn into unlimited database growth.
    if db.execute("SELECT count(*) FROM audit_outbox").fetchone()[0] + len(events) > 1000:
        raise Problem(503, "audit_unavailable", "Security logging needs operator attention.")
    ids = []
    for name, fields in events:
        key = uuid.uuid4().hex
        value = {"event": name, "request_id": getattr(g, "request_id", None), "delivery_id": key, **fields}
        db.execute("INSERT INTO audit_outbox VALUES (?,?,?)", (key, json.dumps(value, separators=(",", ":")), int(time.time())))
        ids.append(key)
    return ids


def deliver():
    if current_app.config.get("AUDIT_SINK") is None:
        return
    db = get_db()
    rows = db.execute("SELECT id,event FROM audit_outbox ORDER BY created,id LIMIT 50").fetchall()
    for row in rows:
        data = json.loads(row["event"])
        name = data.pop("event")
        audit(name, **data)
        # A crash after the receipt can produce a duplicate with the same delivery_id.
        db.execute("DELETE FROM audit_outbox WHERE id=?", (row["id"],))
