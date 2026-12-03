import hashlib
import hmac
from http.client import HTTPSConnection, HTTPException
import json
import re
import ssl
import time

from .http import decode_json
from .service_network import destination

CARDS = {"TEST-APPROVE", "TEST-DECLINE"}
CURRENCY = "USD"
MAX_AMOUNT = 10**14
FRESHNESS = 120
HMAC_HEX = re.compile(r"[0-9a-f]{64}")
CHARGE_ID = re.compile(r"[0-9a-f]{32}")
CHARGE_PATH = "/charge"
MAX_REPLY = 2048


class PaymentError(Exception):
    pass


def wire_json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def wire_digest(raw):
    return hashlib.sha256(raw).hexdigest()


def signature(raw, key, purpose, timestamp):
    # Sign the exact body and give requests and responses distinct tags.
    envelope = f"marketplace-charge-{purpose}-v1\nPOST\n{CHARGE_PATH}\n{timestamp}\n".encode("ascii")
    return hmac.new(key, envelope + raw, "sha256").hexdigest()


def signed_headers(raw, key, purpose, now=None):
    timestamp = str(int(time.time()) if now is None else now)
    return {
        "Content-Type": "application/json",
        "X-Signature-Timestamp": timestamp,
        "X-Signature": signature(raw, key, purpose, timestamp),
    }


def verify(raw, headers, key, purpose):
    # Reject stale signatures and compare the MAC in constant time.
    timestamp = headers.get("X-Signature-Timestamp", "")
    supplied = headers.get("X-Signature", "")
    return (bool(re.fullmatch(r"[0-9]{10}", timestamp))
            and abs(int(time.time()) - int(timestamp)) <= FRESHNESS
            and bool(HMAC_HEX.fullmatch(supplied))
            and hmac.compare_digest(supplied, signature(raw, key, purpose, timestamp)))


def validate_charge(data):
    return (type(data) is dict and set(data) == {"card_label", "amount_cents", "currency",
                                               "idempotency_key", "checkout_digest"}
            and type(data["card_label"]) is str and data["card_label"] in CARDS
            and type(data["amount_cents"]) is int and 0 <= data["amount_cents"] <= MAX_AMOUNT
            and data["currency"] == CURRENCY
            and all(type(data[key]) is str and HMAC_HEX.fullmatch(data[key])
                    for key in ("idempotency_key", "checkout_digest")))


def verify_reply(raw, headers, key, original, request_raw):
    if len(raw) > MAX_REPLY or not verify(raw, headers, key, "response"):
        raise PaymentError("Gateway response authentication failed")
    try:
        result = decode_json(raw)
    except (ValueError, RecursionError) as error:
        raise PaymentError("Invalid gateway response") from error
    # Match the authenticated reply to this exact request, amount and currency.
    if (type(result) is not dict or set(result) != {"decision", "charge_id", "amount_cents", "currency",
                                                    "idempotency_key", "request_digest"}
            or type(result["decision"]) is not str or result["decision"] not in {"Approved", "Declined"}
            or type(result["charge_id"]) is not str or not CHARGE_ID.fullmatch(result["charge_id"])
            or type(result["amount_cents"]) is not int or result["amount_cents"] != original["amount_cents"]
            or result["currency"] != original["currency"]
            or result["idempotency_key"] != original["idempotency_key"]
            or result["request_digest"] != wire_digest(request_raw)):
        raise PaymentError("Gateway response does not match the request")
    return result


class PaymentClient:
    def __init__(self, port, ca_file, key, *, host="127.0.0.1"):
        self.port = port
        self.host = destination(host, "gateway")
        self.key = key
        # Verify the gateway against its local certificate and require TLS 1.2 or newer.
        self.ssl_context = ssl.create_default_context(cafile=str(ca_file))
        self.ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2

    def exchange(self, raw, headers):
        # The IP, method and path are fixed. No DNS lookup, redirects, or proxy environment variables.
        connection = HTTPSConnection(self.host, self.port, context=self.ssl_context, timeout=5)
        try:
            connection.request("POST", CHARGE_PATH, body=raw, headers=headers)
            response = connection.getresponse()
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise PaymentError("Gateway rejected the charge request")
            # Bound the response read before validating its contents.
            return response.read(MAX_REPLY + 1), response.headers
        except (OSError, HTTPException) as error:
            raise PaymentError("Gateway connection failed") from error
        finally:
            connection.close()

    def charge(self, data):
        raw = wire_json(data)
        result, headers = self.exchange(raw, signed_headers(raw, self.key, "request"))
        return verify_reply(result, headers, self.key, data, raw)

