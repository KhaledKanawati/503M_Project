import json
from pathlib import Path
import re
from urllib.parse import urlencode

from market.gateway import create_gateway
from conftest import BASE, get_csrf, http, sign_in
from test_catalog import PUBLIC, SELLER, create


def test_complete_openapi_inventory_and_policy_bindings(app, tmp_path):
    gateway = create_gateway(tmp_path / "gateway.db", key=b"g" * 32)
    root = Path(__file__).resolve().parents[1]
    spec = json.loads((root / "openapi.json").read_text(encoding="utf-8"))
    expected = {
        (re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", route.rule), method.lower())
        for service in (app, gateway)
        for route in service.url_map.iter_rules()
        for method in route.methods
    }
    actual = {(path, method) for path, ops in spec["paths"].items() for method in ops}
    assert actual == expected
    assert spec["paths"]["/charge"]["post"]["security"] == [{"GatewayMAC": [], "GatewayTime": []}]
    for rule in app.url_map.iter_rules():
        action = app.view_functions[rule.endpoint].policy_action
        assert action in app.config["POLICIES"]
    assert all(gateway.view_functions[rule.endpoint].policy_action == "gateway_hmac"
               for rule in gateway.url_map.iter_rules())
    assert http(app.test_client(), "GET", "/openapi.json").status_code == 401
    buyer = app.test_client()
    sign_in(buyer, "buyer")
    assert http(buyer, "GET", "/openapi.json").status_code == 403
    finance = app.test_client()
    sign_in(finance, "finance")
    assert http(finance, "GET", "/openapi.json").json == spec
    for action in spec["paths"]["/openapi.json"].values():
        assert action["security"] == [{"SessionCookie": []}]


def test_malformed_role_configuration_fails_closed(app, monkeypatch, caplog):
    client = app.test_client()
    caplog.set_level("INFO", logger="market.audit")
    for invalid in (None, {"roles": None}, {"roles": ["guest", "invalid"]}, {"roles": ["guest"], "bootstrap": "yes"}):
        monkeypatch.setitem(app.config["POLICIES"], "browse", invalid)
        reply = http(client, "GET", "/api/v1/products")
        assert reply.status_code == 403
        assert reply.json["error"] == "access_denied"
    assert '"policy":"policy_error"' in caplog.text


def test_secure_headers_and_host_validation(app):
    client = app.test_client()
    response = http(client, "GET", "/")
    policy = response.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in policy and "script-src 'self'" in policy and "unsafe-inline" not in policy
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Server" not in response.headers
    for host in ("attacker.invalid", "127.0.0.1.attacker.invalid"):
        assert http(client, "GET", "/", headers={"Host": host, "X-Forwarded-Host": "127.0.0.1"}).status_code == 400
    assert client.get("/", base_url=BASE.replace("https:", "http:"),
                      headers={"X-Forwarded-Proto": "https"}).json["error"] == "https_required"


def test_static_allowlist_denies_traversal_device_names_and_unintended_inventory(app):
    client = app.test_client()
    for path in (
        "/assets/../market.sql", "/assets/%2e%2e%5cmarket.sql", "/assets/%252e%252e/market.sql",
        "/assets/CON", "/assets/index.html:secret", "/assets/.git/config", "/.env", "/runtime/data/marketplace.db",
        "/runtime/secrets/gateway_hmac.key", "/upload", "/loadImage", "/files/home", "/debug",
        "/api/v0/products", "/api/v2/checkout", "/api/v1/payment/confirm", "/api/v1/auth/reset",
        "/api/v1/oauth/callback", "/api/v1/webhooks", "/api/v1/graphql", "/charge",
    ):
        result = http(client, "GET", path)
        assert result.status_code == 404, (path, result.status_code)
        assert result.json["error"] == "http_404"
    for file in ("/assets/app.js", "/assets/styles.css"):
        assert http(client, "GET", file).status_code == 200


def test_xss_remains_json_text_and_client_has_safe_dom_sinks(app):
    seller, guest = app.test_client(), app.test_client()
    token = sign_in(seller, "seller")
    name = '<img src=x onerror="globalThis.demo=1">'
    content = '<scr' + 'ipt>alert(1)</scr' + 'ipt><svg onload=alert(1)>'
    product = create(seller, token, name=name, description=content)
    assert http(seller, "POST", f"{SELLER}/{product}/publish", {}, token).status_code == 200
    result = http(guest, "GET", f"{PUBLIC}/{product}")
    assert result.content_type == "application/json"
    assert result.json["description"] == content and result.json["name"] == name
    assert "nosniff" in result.headers["X-Content-Type-Options"]
    reflected = http(guest, "GET", PUBLIC + "?" + urlencode({"q": "<img src=x onerror=alert(9)>"}))
    assert reflected.json["items"] == [] and b"onerror" not in reflected.data
    shell = http(guest, "GET", "/?q=%3Cimg%20onerror%3Dx%3E").get_data(as_text=True)
    assert "<img onerror=x>" not in shell
    script = http(guest, "GET", "/assets/app.js").get_data(as_text=True)
    for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write(", "eval(", "new Function(", "location.hash"):
        assert unsafe not in script
    assert ".textContent" in script


def test_ssrf_redirect_and_command_payloads_have_no_execution_sink(app, monkeypatch):
    from market.payment import PaymentClient

    def unexpected(*_args, **_kwargs):
        raise AssertionError("An outbound payment connection was attempted")

    monkeypatch.setattr(PaymentClient, "exchange", unexpected)
    seller, guest = app.test_client(), app.test_client()
    token = sign_in(seller, "seller")
    search_probes = (
        "http://127.0.0.1:9443/charge", "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/admin", "http://2130706433/", "http://127.0.0.1.attacker.invalid/",
        "file:///etc/passwd", "gopher://localhost", "http://example.invalid/redirect",
        "127.0.0.1 && echo safe-test", "x|echo safe-test", "x||echo safe-test",
        "x&echo safe-test", "x;echo safe-test", "x$(echo safe-test)", "x`echo safe-test`",
        "x && sleep 2", "x > marker.txt", "x && nslookup check.invalid",
    )
    for probe in search_probes:
        response = http(guest, "GET", PUBLIC + "?" + urlencode({"q": probe}),
                        headers={"Referer": probe})
        assert response.status_code == 200 and response.json["items"] == []
    value = search_probes[6]
    product = create(seller, token, description=value)
    assert http(seller, "GET", f"{SELLER}/{product}").json["description"] == value
    assert http(seller, "POST", SELLER, {"name": "test", "description": "test", "price": "1",
                                       "stock": 1, "image_url": value}, token).status_code == 400
    result = http(guest, "GET", "/?next=https://external.invalid")
    assert result.status_code == 200 and "Location" not in result.headers


def test_xml_multipart_cross_site_and_unauthorized_verbs_are_rejected(app):
    client = app.test_client()
    token = get_csrf(client)
    login = "/api/v1/auth/login"
    for mime in ("application/xml", "text/xml", "multipart/form-data", "application/x-www-form-urlencoded", "text/plain"):
        response = http(client, "POST", login, token=token, content_type=mime,
                        data='<!DOCTYPE file [<!ENTITY in SYSTEM "file:///etc/passwd">]><file>&in;</file>')
        assert response.status_code == 415
    assert http(client, "OPTIONS", login, headers={"Origin": "https://evil.invalid",
                "Access-Control-Request-Method": "POST"}).status_code == 405
    assert http(client, "GET", PUBLIC, headers={"Origin": "https://evil.invalid"}).headers.get(
        "Access-Control-Allow-Origin") is None

