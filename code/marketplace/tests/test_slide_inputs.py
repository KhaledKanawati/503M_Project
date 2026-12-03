"""Course payloads for the marketplace input and file boundaries."""

from io import BytesIO
import os
import shutil
import socket
import subprocess
from urllib.parse import urlencode

import pytest

from conftest import http, sign_in
from market.app import create_app
from market.db import connect, transaction
from test_catalog import create

API = "/api/v1"
PUBLIC = API + "/products"
SELLER = API + "/seller/products"

SQL_PROBES = [
    ("hidden_rows", "' OR '1'='1' --"),
    ("numeric_where", "0 OR 1=1"),
    ("comment_truncation", "'--"),
    ("union_null_columns", "' UNION SELECT NULL,NULL,NULL,NULL,NULL,NULL --"),
    ("union_metadata", "' UNION SELECT name,sql,NULL,NULL,NULL,NULL FROM sqlite_master --"),
    ("union_other_table", "' UNION SELECT email,password_hash,NULL,NULL,NULL,NULL FROM users --"),
    ("order_by_column_count", "' ORDER BY 99 --"),
    ("boolean_true", "' AND SUBSTR('secret',1,1)='s' --"),
    ("boolean_false", "' AND SUBSTR('secret',1,1)='x' --"),
    ("error_based", "' AND abs(-9223372036854775808) --"),
    ("time_based", "' AND CASE WHEN 1=1 THEN randomblob(4096) ELSE NULL END --"),
    ("out_of_band_dns", "'; EXEC master..xp_dirtree '\\\\probe.invalid\\proof'; --"),
    ("stacked_query", "'; UPDATE products SET stock=0; --"),
]

SHELL_PROBES = [
    ("semicolon", "x;echo safe_marker"), ("and", "x&&echo safe_marker"),
    ("or", "x||echo safe_marker"), ("pipe", "x|echo safe_marker"),
    ("background", "x&echo safe_marker"), ("newline", "x\necho safe_marker"),
    ("substitution", "x$(echo safe_marker)"), ("backticks", "x`echo safe_marker`"),
    ("blind_delay", "x && sleep 1"), ("blind_redirect", "x > safe_marker.txt"),
    ("blind_dns", "x && nslookup probe.invalid"),
    ("blind_http", "x && curl https://probe.invalid/marker"),
    ("windows_separator", "x & echo safe_marker"),
    ("argument_injection", "--output=safe_marker.txt"),
]

SSRF_PROBES = [
    ("loopback", "http://127.0.0.1:9443/charge"),
    ("localhost", "http://localhost:8443/api/v1/admin/accounts"),
    ("private", "http://192.168.1.1/"),
    ("metadata", "http://169.254.169.254/latest/meta-data/"),
    ("ipv6", "http://[::1]:9443/charge"),
    ("ipv4_mapped", "http://[::ffff:127.0.0.1]/"),
    ("integer_ip", "http://2130706433/"),
    ("hex_ip", "http://0x7f000001/"),
    ("short_ip", "http://127.1/"),
    ("userinfo", "https://public.invalid@127.0.0.1/"),
    ("suffix_bypass", "https://public.invalid.attacker.invalid/"),
    ("encoded_ip", "http://%31%32%37.0.0.1/"),
    ("dns_rebinding", "http://rebind.probe.invalid/"),
    ("redirect_chain", "https://public.invalid/redirect?to=http://127.0.0.1/"),
    ("blind_callback", "https://oast.probe.invalid/"),
    ("file_scheme", "file:///etc/passwd"),
    ("gopher_scheme", "gopher://localhost:9443/_charge"),
    ("dict_scheme", "dict://localhost:6379/info"),
    ("data_scheme", "data:text/html,ssrf-probe"),
]

XSS_PROBES = [
    ("script", "<script>globalThis.slideXss=1</script>"),
    ("event", '<img src=x onerror="globalThis.slideXss=1">'),
    ("svg", '<svg onload="globalThis.slideXss=1">'),
    ("attribute_break", '" autofocus onfocus="globalThis.slideXss=1'),
    ("javascript_url", "javascript:globalThis.slideXss=1"),
    ("context_break", "</script><script>globalThis.slideXss=1</script>"),
    ("case_mix", "<ScRiPt>globalThis.slideXss=1</ScRiPt>"),
]

FILE_PROBES = [
    ("relative", "/assets/../market.sql"),
    ("absolute", "/assets/%2Fetc%2Fpasswd"),
    ("windows", "/assets/..%5cruntime%5csecrets%5cgateway_hmac.key"),
    ("double_encoded", "/assets/%252e%252e%252fmarket.sql"),
    ("null_extension", "/assets/app.js%00.txt"),
    ("windows_device", "/assets/CON"),
    ("alternate_stream", "/assets/app.js:secret"),
    ("private_database", "/runtime/data/marketplace.db"),
    ("private_key", "/runtime/secrets/gateway_hmac.key"),
    ("internal_alias", "/internal/market.sql"),
    ("repository", "/.git/config"),
    ("php_path_info", "/assets/probe.php/index.js"),
    ("download_id", "/files/1?filename=../../market.sql"),
]

UPLOAD_PROBES = [
    ("php", "probe.php", b"<?php echo 'slide-probe'; ?>", "image/png"),
    ("php_disguised_as_png", "probe.png", b"<?php echo 'slide-probe'; ?>", "image/png"),
    ("double_extension", "probe.jpg.php", b"safe-marker", "image/jpeg"),
    ("case_extension", "probe.pHp", b"safe-marker", "image/png"),
    ("filename_traversal", "../../assets/app.js", b"safe-marker", "application/javascript"),
    ("encoded_filename", "%2e%2e%2fassets%2fapp.js", b"safe-marker", "text/plain"),
    ("windows_filename", r"..\..\assets\app.js", b"safe-marker", "application/javascript"),
    ("active_svg", "probe.svg", b'<svg onload="window.probe=1"></svg>', "image/svg+xml"),
    ("gif_polyglot", "probe.gif", b"GIF89a<?php echo 'slide-probe'; ?>", "image/gif"),
    ("mime_mismatch", "probe.png", b"<html>probe</html>", "image/png"),
    ("malware_marker", "probe.exe", b"INERT-MALWARE-SIMULATION", "application/octet-stream"),
    ("oversized_image_dimensions", "probe.gif", b"GIF89a\xff\xff\xff\xff\x00\x00\x00;", "image/gif"),
]


@pytest.fixture(scope="module")
def read_only_app(tmp_path_factory, seeded_database):
    """Reuse one disposable guest-only app for immutable probes."""
    template, keys, ids = seeded_database
    path = tmp_path_factory.mktemp("slide-reads") / "market.db"
    shutil.copyfile(template, path)
    database = connect(path)
    try:
        with transaction(database, write=True):
            database.executemany(
                "INSERT INTO products(id,seller_id,name,description,price_cents,stock,status) "
                "VALUES (?,?,?,?,100,5,?)",
                [("1" * 32, ids["seller"], "Visible probe", "Control", "Published"),
                 ("2" * 32, ids["seller"], "Hidden probe", "Private", "Draft")],
            )
    finally:
        database.close()
    app = create_app(path, **keys)
    results = http(app.test_client(), "GET", PUBLIC).json["items"]
    assert [row["name"] for row in results] == ["Visible probe"]
    return app


@pytest.mark.parametrize("probe", [pytest.param(code, id=name) for name, code in SQL_PROBES])
def test_slide_sql_payload_remains_search_text(read_only_app, probe):
    client = read_only_app.test_client()
    response = http(client, "GET", PUBLIC + "?" + urlencode({"q": probe}))
    assert response.status_code == 200
    assert response.json["items"] == []
    assert b"password_hash" not in response.data
    assert b"sqlite_master" not in response.data


def test_slide_sql_stored_payload_stays_literal_on_reuse(app):
    seller = app.test_client()
    token = sign_in(seller, "seller")
    marker = "slide-item'); UPDATE products SET stock=0; --"
    ident = create(seller, token, name=marker, stock=7)
    path = f"{SELLER}/{ident}"
    assert http(seller, "POST", path + "/publish", {}, token).status_code == 200
    guest = app.test_client()
    rows = http(guest, "GET", PUBLIC + "?" + urlencode({"q": marker})).json["items"]
    assert [(row["id"], row["stock"]) for row in rows] == [(ident, 7)]
    assert http(seller, "GET", path).json["name"] == marker


@pytest.fixture
def no_external_effects(monkeypatch):
    touched = []

    def trap(*_args, **_kwargs):
        touched.append(True)
        raise AssertionError("The probe attempted an outbound connection or shell process")

    for target, method in (
        (socket.socket, "connect"), (socket.socket, "connect_ex"),
        (socket, "getaddrinfo"), (socket, "gethostbyname"),
        (subprocess, "Popen"), (os, "system"),
    ):
        monkeypatch.setattr(target, method, trap)
    yield
    assert touched == []


@pytest.mark.parametrize("probe", [pytest.param(code, id=name) for name, code in SHELL_PROBES])
def test_slide_command_payload_cannot_spawn_process(read_only_app, no_external_effects, probe):
    response = http(read_only_app.test_client(), "GET", PUBLIC + "?" + urlencode({"q": probe}))
    assert response.status_code == (400 if "\n" in probe else 200)
    if response.status_code == 200:
        assert response.json["items"] == []


@pytest.mark.parametrize("url", [pytest.param(code, id=name) for name, code in SSRF_PROBES])
def test_slide_ssrf_payload_cannot_trigger_dns_or_egress(read_only_app, no_external_effects, url):
    result = http(read_only_app.test_client(), "GET", PUBLIC + "?" + urlencode({"q": url}),
                  headers={"Referer": url, "X-Callback-URL": url})
    assert result.status_code == 200 and result.json["items"] == []
    assert "Location" not in result.headers


def test_slide_xss_payloads_are_stored_as_text(app):
    seller, guest = app.test_client(), app.test_client()
    token = sign_in(seller, "seller")
    for name, content in XSS_PROBES:
        ident = create(seller, token, name="Slide " + name, description=content)
        assert http(seller, "POST", f"{SELLER}/{ident}/publish", {}, token).status_code == 200
        reply = http(guest, "GET", f"{PUBLIC}/{ident}")
        assert reply.is_json and reply.json["description"] == content
        assert reply.headers["X-Content-Type-Options"] == "nosniff"
        reflected = http(guest, "GET", "/?" + urlencode({"q": content}))
        assert content.encode() not in reflected.data
    headers = http(guest, "GET", "/").headers
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert "'unsafe-inline'" not in headers["Content-Security-Policy"]


@pytest.mark.parametrize("path", [pytest.param(path, id=name) for name, path in FILE_PROBES])
def test_slide_file_traversal_and_disclosure_probes(read_only_app, path):
    response = http(read_only_app.test_client(), "GET", path)
    assert response.status_code == 404
    assert "X-Accel-Redirect" not in response.headers
    assert response.json["error"] == "http_404"


@pytest.mark.parametrize(
    "filename,content,media",
    [pytest.param(filename, content, media, id=name) for name, filename, content, media in UPLOAD_PROBES],
)
def test_slide_upload_probe_cannot_write_to_assets(read_only_app, filename, content, media):
    client = read_only_app.test_client()
    baseline = http(client, "GET", "/assets/app.js").data
    result = http(client, "POST", "/upload",
                  data={"file": (BytesIO(content), filename, media)}, content_type="multipart/form-data")
    assert result.status_code == 404
    assert http(client, "GET", "/assets/app.js").data == baseline
    assert http(client, "GET", "/assets/probe.php").status_code == 404


def test_slide_xxe_and_client_selected_destination_are_rejected(app):
    buyer = app.test_client()
    token = sign_in(buyer, "buyer")
    xxe = b'<!DOCTYPE p [<!ENTITY e SYSTEM "http://169.254.169.254/">]><p>&e;</p>'
    with pytest.MonkeyPatch.context() as patch:
        def denied(*_args, **_kwargs):
            pytest.fail("A network call escaped the validation boundary")

        patch.setattr(socket, "getaddrinfo", denied)
        patch.setattr(socket.socket, "connect", denied)
        reply = http(buyer, "POST", API + "/checkout", token=token, data=xxe, content_type="application/xml")
        assert reply.status_code == 415
        reply = http(buyer, "POST", API + "/checkout", {
            "items": [{"product_id": "f"*32, "quantity": 1}], "shipping_address": "Demo address",
            "card_label": "TEST-APPROVE", "idempotency_key": "slide-probe-key-001",
            "callback_url": "http://127.0.0.1:9443/charge",
        }, token)
        assert reply.status_code == 400


@pytest.mark.parametrize("path,field", [
    pytest.param("/api/v1/profile/avatar", "image_url", id="profile_image"),
    pytest.param("/api/v1/webhooks", "target_url", id="webhook"),
    pytest.param("/api/v1/files/import", "source_url", id="remote_file"),
    pytest.param("/api/v1/receipts/pdf", "html", id="html_to_pdf"),
])
def test_slide_missing_ssrf_fetchers_do_not_connect(read_only_app, no_external_effects, path, field):
    address = "http://169.254.169.254/latest/meta-data/"
    value = f'<img src="{address}">' if field == "html" else address
    result = http(read_only_app.test_client(), "POST", path, {field: value})
    assert result.status_code == 404
    assert "Location" not in result.headers

