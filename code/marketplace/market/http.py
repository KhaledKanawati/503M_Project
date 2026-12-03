import hashlib
import json
import logging
import re
import time
import uuid
from decimal import Decimal
from datetime import datetime, timezone

from flask import current_app, g, request
from werkzeug.exceptions import HTTPException

from .db import close_db, get_db, transaction

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
HEX_ID = re.compile(r"[0-9a-f]{32}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
LOG = logging.getLogger("market.audit")


class Problem(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.code = code
        self.message = message


def audit(event, **fields):
    # Serialize chosen fields as JSON to keep each event on one line.
    record = {"time": datetime.now(timezone.utc).isoformat(), "event": event,
              "request_id": getattr(g, "request_id", None), **fields}
    sink = current_app.config.get("AUDIT_SINK")
    if sink is not None:
        sink.append(record)
    LOG.info(json.dumps(record, separators=(",", ":")))


def audit_on_commit(event, **fields):
    # Record successful writes only after their transaction commits.
    g.audit_events.append((event, fields))


def install_http(app):
    # Bound request size and keep debug pages and automatic OPTIONS disabled.
    app.config.update(MAX_CONTENT_LENGTH=16384, MAX_FORM_MEMORY_SIZE=16384,
                      MAX_FORM_PARTS=20, DEBUG=False, PROVIDE_AUTOMATIC_OPTIONS=False)
    app.teardown_appcontext(close_db)

    @app.before_request
    def transport():
        g.request_id = uuid.uuid4().hex
        # Only the authenticated photo route accepts larger binary bodies.
        if request.endpoint == "photos.upload_photo":
            request.max_content_length = 5 * 1024 * 1024
        # Read host through Flask/Werkzeug, which applies TRUSTED_HOSTS.
        request.host
        # Keep session cookies and private data on HTTPS.
        if not request.is_secure:
            raise Problem(400, "https_required", "Use HTTPS.")

    @app.after_request
    def headers(response):
        # Limit script sources, framing, MIME sniffing and caching of private responses.
        response.headers.update({
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                                       "connect-src 'self'; img-src 'self'; base-uri 'none'; "
                                       "frame-ancestors 'none'; form-action 'self'",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Request-ID": getattr(g, "request_id", ""),
        })
        origin = app.config.get("MEDIA_ORIGIN")
        if origin:
            response.headers["Content-Security-Policy"] = response.headers["Content-Security-Policy"].replace(
                "img-src 'self'", "img-src 'self' " + origin)
        if request.endpoint == "media.image":
            response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox; frame-ancestors 'none'"
            response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
            response.headers.pop("Set-Cookie", None)
        return response

    @app.errorhandler(Problem)
    def problem(error):
        return {"error": error.code, "message": error.message}, error.status

    @app.errorhandler(HTTPException)
    def http_error(error):
        # Return a generic error while preserving the HTTP status and headers.
        if request.url_rule is None:
            audit("authorization", action="unmatched", outcome="deny", policy="default_deny")
        messages = {400: "Invalid request.", 404: "Resource not found.", 405: "Method not allowed.",
                    413: "Request body is too large.", 415: "Expected application/json."}
        response = error.get_response()
        response.set_data(app.json.dumps({"error": f"http_{error.code}",
                                         "message": messages.get(error.code, "Request rejected.")}))
        response.content_type = "application/json"
        return response

    @app.errorhandler(Exception)
    def unexpected(error):
        # Exception text and request data can carry secrets. Log the class and correlation ID.
        try:
            audit("internal_error", error_class=type(error).__name__)
        except Problem:
            return {"error": "audit_unavailable", "message": "Security logging is unavailable. Please try later."}, 503
        return {"error": "internal_error", "message": "The request could not be completed."}, 500


def invalid(message="Invalid request fields."):
    raise Problem(400, "validation_error", message)


def reject_duplicates(pairs):
    # Reject ambiguous JSON, such as two different quantities in the same object.
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def no_constant(_value):
    raise ValueError("Invalid JSON number")


def decode_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates, parse_constant=no_constant)


def payload(required, optional=()):
    # Use a strict JSON decoder for API request bodies.
    if request.mimetype != "application/json":
        raise Problem(415, "unsupported_media_type", "Expected application/json.")
    try:
        data = decode_json(request.get_data())
    except (ValueError, RecursionError):
        invalid("Malformed JSON.")
    fields(data, required, optional)
    return data


def fields(data, required, optional=()):
    # Reject extra fields that could overwrite server-managed values.
    if type(data) is not dict or not set(required) <= data.keys() or data.keys() - set(required) - set(optional):
        invalid()


def text(value, minimum, maximum, label):
    if type(value) is not str:
        invalid(f"Invalid {label}.")
    value = value.strip()
    if not minimum <= len(value) <= maximum or any(
        ord(char) < 32 or 127 <= ord(char) < 160 or 0xD800 <= ord(char) <= 0xDFFF for char in value
    ):
        invalid(f"Invalid {label}.")
    return value


def integer(value, minimum, maximum, label):
    # Require a true integer so booleans and fractional quantities fail validation.
    if type(value) is not int or not minimum <= value <= maximum:
        invalid(f"Invalid {label}.")
    return value


def cents(value, maximum, label, minimum=1):
    # Convert decimal text to integer cents without floating-point rounding.
    if type(value) is not str or not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,2})?", value):
        invalid(f"Enter {label} as a decimal string with at most two decimal places.")
    return integer(int(Decimal(value) * 100), minimum, maximum, label)


def identifier(value):
    if type(value) is not str or not HEX_ID.fullmatch(value):
        raise Problem(404, "not_found", "Resource not found.")
    return value


def query_fields(*allowed):
    # Reject repeated and unexpected query parameters.
    if set(request.args) - set(allowed) or any(len(v) != 1 for _, v in request.args.lists()):
        invalid("Invalid query parameters.")


def page():
    raw = request.args.get("page", "1")
    if not re.fullmatch(r"[0-9]{1,4}", raw):
        invalid("Invalid page.")
    return integer(int(raw), 1, 1000, "page")


def paginated(rows, index, serializer=dict):
    # Cap the response at 25 records.
    return {"items": [serializer(row) for row in rows[:25]], "page": index,
            "has_more": len(rows) > 25 and index < 1000}


def rate_limits(buckets):
    """Record attempts before the business transaction so denials cannot roll them back."""
    now = int(time.time())
    exceeded = False
    db = get_db()
    with transaction(db, write=True):
        db.execute("DELETE FROM rate_limits WHERE expires <= ?", (now,))
        for name, principal, limit, seconds in buckets:
            bucket = hashlib.sha256(f"{name}:{principal}".encode("utf-8")).hexdigest()
            row = db.execute(
                "INSERT INTO rate_limits(bucket,hits,expires) VALUES (?,1,?) "
                "ON CONFLICT(bucket) DO UPDATE SET hits = min(hits + 1, ?) RETURNING hits",
                (bucket, now + seconds, limit + 1),
            ).fetchone()
            exceeded |= row["hits"] > limit
    if exceeded:
        audit("rate_limit", action=request.endpoint, outcome="deny")
        retry = max(seconds for _, _, _, seconds in buckets)
        return {"error": "rate_limited", "message": "Too many requests. Try again later."}, 429, {
            "Retry-After": str(retry)
        }
    return None

