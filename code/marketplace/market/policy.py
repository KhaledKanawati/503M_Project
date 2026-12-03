import json
from functools import wraps
from pathlib import Path

from flask import current_app, g, request
from werkzeug.exceptions import HTTPException

from .db import get_db, transaction
from .http import Problem, SAFE_METHODS, audit

PRODUCT_ACTIONS = {"create_product", "seller_products", "read_product", "edit_product",
                   "publish_product", "unpublish_product"}
BUYER_ACTIONS = {"buyer_orders", "buyer_order", "deliver"}
SELLER_ORDER_ACTIONS = {"seller_orders", "seller_order", "ship"}
ORDER_STATES = {"Paid", "Failed", "Shipped", "Delivered"}


def load_policy(path=None):
    path = Path(path) if path else Path(__file__).with_name("policy.json")
    return json.loads(path.read_text(encoding="utf-8"))


def roles(user):
    # Derive privileges from stored account attributes.
    if user is None:
        return {"guest"}
    result = {user["base_role"]}
    if user["seller_state"] is not None:
        result.add("seller")
    return result


def event(action, outcome, policy, **fields):
    user = getattr(g, "user", None)
    audit("authorization", action=action, subject=user["id"] if user is not None else None,
          outcome=outcome, policy=policy, **fields)


def rbac(action):
    user = g.user
    # Deny missing or malformed policy bindings.
    try:
        config = current_app.config["POLICIES"]
        if action not in config:
            event(action, "deny", "default_deny")
            raise Problem(401 if user is None else 403, "access_denied", "Access denied.")
        current = config[action]
        allowed = current["roles"]
        if (type(allowed) is not list
                or not all(role in {"guest", "buyer", "seller", "finance", "admin"} for role in allowed)
                or type(current.get("bootstrap", False)) is not bool):
            raise ValueError("Invalid role binding")
        matched = roles(user).intersection(allowed)
    except Problem:
        raise
    except Exception:
        event(action, "deny", "policy_error")
        raise Problem(403, "access_denied", "Access denied.") from None
    if not matched:
        event(action, "deny", "RBAC")
        raise Problem(401 if user is None else 403, "access_denied", "Access denied.")
    # Gate privileged actions until the seeded admin rotates both credentials.
    if user is not None and user["bootstrap"] and not current.get("bootstrap", False):
        event(action, "deny", "admin_bootstrap")
        raise Problem(403, "bootstrap_required", "Change the default admin email and password first.")
    return current


def guard_gateway(key):
    """Authenticate the separate service principal before processing a charge."""
    from .payment import verify

    def decorate(view):
        @wraps(view)
        def wrapped():
            raw = request.get_data()
            peers = current_app.config.get("GATEWAY_PEERS")
            if peers is not None and request.remote_addr not in peers:
                event("charge", "deny", "gateway_peer")
                raise Problem(403, "access_denied", "Access denied.")
            try:
                allowed = verify(raw, request.headers, key, "request")
            except Exception:
                event("charge", "deny", "policy_error")
                raise Problem(403, "access_denied", "Access denied.") from None
            event("charge", "allow" if allowed else "deny", "gateway_hmac")
            if not allowed:
                raise Problem(401, "invalid_signature", "Charge request authentication failed.")
            return view(raw)
        wrapped.policy_action = "gateway_hmac"
        return wrapped
    return decorate


def ownership(action, user, resource):
    # P1 checks ownership even when the caller knows the record ID.
    if action in PRODUCT_ACTIONS or action in SELLER_ORDER_ACTIONS:
        return resource["seller_id"] == user["id"]
    if action in BUYER_ACTIONS:
        return resource["buyer_id"] == user["id"]
    return False


def verification(_action, user, _resource):
    # P2 reserves publishing for verified sellers.
    return user["seller_state"] == "verified"


def no_self_dealing(_action, user, resource):
    # P3 keeps sellers from buying their own listings.
    return all(product["seller_id"] != user["id"] for product in resource)


def order_state(action, _user, resource):
    # P4 blocks skipping or repeating fulfillment steps.
    state = resource["status"]
    if action == "ship":
        return state == "Paid"
    if action == "deliver":
        return state == "Shipped"
    return state in ORDER_STATES


def not_self(_action, user, resource):
    # SoD: an Admin never changes the status of its own account (no self-suspension lock-out).
    return resource["id"] != user["id"]


CHECKS = {"P1": ownership, "P2": verification, "P3": no_self_dealing, "P4": order_state, "SoD": not_self}


def decide(action, rule, resource=None):
    # Record only the opaque resource ID, never its private fields.
    context = {"target": resource["id"]} if hasattr(resource, "keys") and "id" in resource.keys() else {}
    if "policies" not in rule:
        event(action, "allow", "RBAC", **context)
        return
    try:
        checks = rule["policies"]
        if type(checks) is not list or not checks or not all(name in CHECKS for name in checks):
            raise ValueError("Invalid ABAC policy binding")
        if resource is None:
            event(action, "deny", "resource_missing", **context)
            raise Problem(404, "not_found", "Resource not found.")
        failures = [name for name in checks if not CHECKS[name](action, g.user, resource)]
    except Problem:
        raise
    except Exception:
        event(action, "deny", "policy_error", **context)
        raise Problem(403, "access_denied", "Access denied.") from None
    # Any failed object policy denies the action.
    if failures:
        event(action, "deny", "+".join(failures), **context)
        if "P1" in failures:
            raise Problem(404, "not_found", "Resource not found.")
        if "P4" in failures:
            raise Problem(409, "invalid_transition", "The order cannot change to that state.")
        if "P3" in failures:
            raise Problem(403, "self_dealing", "You cannot buy your own products.")
        if "SoD" in failures:
            raise Problem(403, "self_status", "Admins cannot change the status of their own account.")
        raise Problem(403, "access_denied", "Access denied.")
    event(action, "allow", "+".join(checks), **context)


def guard(action, resource=None, *, write=False, rate=None, collection=False):
    """All marketplace handlers go through this wrapper, including public routes."""
    def decorate(view):
        @wraps(view)
        def wrapped(**kwargs):
            from .accounts import load_identity, verify_csrf
            db = get_db()
            load_identity()
            rbac(action)
            if rate:
                limited = rate()
                if limited is not None:
                    event(action, "deny", "rate_limit")
                    return limited
            with transaction(db, write=write):
                # Re-read the subject in the same transaction as the resource and write.
                load_identity()
                rule = rbac(action)
                if request.method not in SAFE_METHODS:
                    verify_csrf(action)
                try:
                    target = resource(**kwargs) if resource else None
                except (Problem, HTTPException):
                    event(action, "deny", "resource_input")
                    raise
                except Exception:
                    event(action, "deny", "policy_error")
                    raise Problem(403, "access_denied", "Access denied.") from None
                if collection:
                    if (type(target) is not list or type(rule.get("policies")) is not list
                            or not rule["policies"] or not all(isinstance(name, str) and name in CHECKS
                                                               for name in rule["policies"])):
                        event(action, "deny", "policy_error")
                        raise Problem(403, "access_denied", "Access denied.")
                    for item in target:
                        decide(action, rule, item)
                    if not target:
                        event(action, "allow", "RBAC:empty_scoped_collection")
                else:
                    decide(action, rule, target)
                g.resource = target
                g.audit_events = []
                result = view(**kwargs)
                from .audit_outbox import persist, deliver
                persist(g.audit_events)
            if current_app.config.get("AUDIT_SINK") is not None:
                deliver()
            else:
                for name, data in g.audit_events:
                    audit(name, **data)
            return result
        wrapped.policy_action = action
        return wrapped
    return decorate

