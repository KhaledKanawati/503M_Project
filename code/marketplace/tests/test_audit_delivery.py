import json

from conftest import get_csrf, http, sign_in
from market.db import connect
from market.http import Problem
from market.audit_outbox import deliver


class Sink:
    def __init__(self):
        self.events = []
        self.reject = None

    def append(self, event):
        if event["event"] == self.reject:
            raise Problem(503, "audit_unavailable", "Unavailable")
        self.events.append(event)


def test_committed_event_survives_delivery_outage_and_replays_with_stable_id(app):
    sink = Sink()
    app.config["AUDIT_SINK"] = sink
    client = app.test_client()
    token = sign_in(client, "buyer")
    sink.reject = "seller_application"
    reply = http(client, "POST", "/api/v1/seller/application", {"store_name": "Audited store"}, token)
    assert reply.status_code == 503
    db = connect(app.config["DATABASE"])
    assert db.execute("SELECT seller_state FROM users WHERE id=?", (app.config["IDS"]["buyer"],)).fetchone()[0] == "unverified"
    saved = db.execute("SELECT * FROM audit_outbox").fetchone()
    assert json.loads(saved["event"])["delivery_id"] == saved["id"]
    sink.reject = None
    with app.app_context():
        deliver()
    assert db.execute("SELECT count(*) FROM audit_outbox").fetchone()[0] == 0
    delivered = next(e for e in sink.events if e["event"] == "seller_application")
    assert delivered["delivery_id"] == saved["id"]
    db.close()


def test_audit_unavailable_before_authorization_prevents_mutation(app):
    client = app.test_client()
    token = sign_in(client, "buyer")
    sink = Sink()
    sink.reject = "authorization"
    app.config["AUDIT_SINK"] = sink
    assert http(client, "POST", "/api/v1/seller/application", {"store_name": "Denied"}, token).status_code == 503
    db = connect(app.config["DATABASE"])
    assert db.execute("SELECT seller_state FROM users WHERE id=?", (app.config["IDS"]["buyer"],)).fetchone()[0] is None
    db.close()
