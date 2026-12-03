from contextlib import contextmanager
from io import BytesIO
import os
from pathlib import Path
import secrets
import socket
import ssl
from threading import Thread
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

from PIL import Image
import pytest

from market.app import create_app
from market.gateway import create_gateway
from market.local import load_secret
from market import nginx
from market.payment import PaymentClient
from market.server import https_server
from seed import seed
from test_live import NetworkClient
from test_slide_inputs import SQL_PROBES, SHELL_PROBES, SSRF_PROBES, UPLOAD_PROBES

pytestmark = pytest.mark.live


@contextmanager
def nginx_environment(root, wrong_ca=False):
    binary = nginx.executable(root)
    seed(root)
    key = load_secret(root, "gateway_hmac")
    gateway_cert = root / "certificates" / "gateway.pem"
    ca = root / "certificates" / "marketplace.pem"
    gateway = https_server(create_gateway(root / "data" / "gateway.db", key=key), root, "gateway")
    gateway.prepare()
    gateway_port = gateway.bind_addr[1]
    token = secrets.token_urlsafe(48)
    app = create_app(root / "data" / "marketplace.db", pii_key=load_secret(root, "pii"),
                     lookup_key=load_secret(root, "lookup"),
                     payment_client=PaymentClient(gateway_port, gateway_cert, key), proxy_token=token)
    backend = https_server(app, root, "marketplace")
    backend.prepare()
    servers = (gateway, backend)
    threads = [Thread(target=server.serve, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        http_port = listener.getsockname()[1]
    config = nginx.configuration(root, port, backend.bind_addr[1], token, http_port)
    (root / "http-port.txt").write_text(str(http_port))
    if wrong_ca:
        original = config.read_text()
        config.write_text(original.replace('proxy_ssl_trusted_certificate "' + ca.as_posix(),
                                           'proxy_ssl_trusted_certificate "' + gateway_cert.as_posix()))
    process = nginx.launch(binary, config)
    try:
        client = NetworkClient(port, ca)
        for _ in range(50):
            try:
                assert client.call("GET", "/api/v1/products")[0] == (502 if wrong_ca else 200)
                break
            except (URLError, ConnectionError):
                if process.poll() is not None:
                    raise RuntimeError("Nginx exited during test startup")
                time.sleep(.1)
        else:
            pytest.fail("Nginx did not become ready")
        yield root, port, ca, backend.bind_addr[1], gateway_port, gateway_cert, key
    finally:
        nginx.stop(binary, config, process)
        for server in reversed(servers):
            server.stop()
        for thread in threads:
            thread.join(timeout=10)


@pytest.fixture(scope="module")
def nginx_stack(tmp_path_factory):
    with nginx_environment(tmp_path_factory.mktemp("nginx")) as stack:
        yield stack


def request(client, method, path, data=None, headers=None):
    req = Request(client.base + path, data=data, method=method, headers=headers or {})
    try:
        return client.opener.open(req, timeout=10)
    except HTTPError as error:
        return error


def test_nginx_private_backends_reject_bypass_and_spoofed_proxy_headers(nginx_stack):
    _, front, ca, backend, gateway, gateway_ca, _ = nginx_stack
    direct = NetworkClient(backend, ca)
    for headers in ({}, {"X-Market-Proxy": "forged", "X-Market-Client-IP": "127.0.0.1"},
                    {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"}):
        assert direct.call("GET", "/api/v1/products", headers=headers)[0] == 403
    assert NetworkClient(gateway, gateway_ca).call("POST", "/charge", {})[0] == 401
    client = NetworkClient(front, ca)
    assert client.call("GET", "/api/v1/products", headers={"X-Market-Proxy": "forged",
                       "X-Market-Client-IP": "evil", "X-Forwarded-Host": "evil.invalid"})[0] == 200
    assert request(client, "GET", "/", headers={"Host": "evil.invalid"}).code == 400


def test_nginx_headers_limits_private_paths_and_log_privacy(nginx_stack):
    root, port, ca, *_ = nginx_stack
    client = NetworkClient(port, ca)
    for path in ("/", "/runtime/secrets/pii.key", "/files/a.php", "/uploads/evil.svg", "/charge"):
        reply = request(client, "GET", path)
        assert reply.code == (200 if path == "/" else 404)
        assert reply.headers["X-Content-Type-Options"] == "nosniff"
        assert "script-src 'self'" in reply.headers["Content-Security-Policy"]
        assert reply.headers["Strict-Transport-Security"] == "max-age=31536000"
        assert reply.headers["Server"] == "nginx"
        reply.close()
    marker = "DO_NOT_LOG_PRIVATE_INPUT"
    oversized = request(client, "POST", "/api/v1/auth/login", b"x" * 16385,
                        {"Content-Type": "application/json"})
    assert oversized.code == 413
    oversized.close()
    assert client.call("GET", "/api/v1/products?" + urlencode({"q": marker}))[0] == 200
    log = (root / "nginx" / "logs" / "access.log").read_text()
    assert marker not in log and "Cookie" not in log and "X-Market-Proxy" not in log
    assert "status=413" in log


def test_nginx_malformed_uri_returns_400_json_instead_of_named_location_500(nginx_stack):
    _,port,ca,*_=nginx_stack
    client=NetworkClient(port,ca)
    for path in ('/assets/app.js%00.txt','/%','/%zz','/api/v1/products/%00'):
        status,body,headers=client.call('GET',path)
        assert status==400 and body=={'error':'http_400','message':'Invalid request.'}
        assert headers['X-Content-Type-Options']=='nosniff'
    assert client.call('GET','/api/v1/products')[0]==200


@pytest.mark.parametrize("name,probe", SQL_PROBES + SHELL_PROBES + SSRF_PROBES,
                         ids=[p[0] for p in SQL_PROBES + SHELL_PROBES + SSRF_PROBES])
def test_nginx_injection_search_payloads(nginx_stack, name, probe):
    _, port, ca, *_ = nginx_stack
    status, body, _ = NetworkClient(port, ca).call("GET", "/api/v1/products?" + urlencode({"q": probe}))
    assert status in {200, 400}
    if status == 200:
        assert body["items"] == []


def test_nginx_photo_upload_csrf_and_body_limits(nginx_stack):
    _, port, ca, *_ = nginx_stack
    seller = NetworkClient(port, ca)
    seller.login("seller@market.example", "Workshop Seller 2026!")
    status, product, _ = seller.call("POST", "/api/v1/seller/products",
                                  {"name": "Nginx photo", "description": "Upload boundary", "price": "1.00", "stock": 1})
    assert status == 201
    path = "/api/v1/seller/products/" + product["id"] + "/photo"
    output = BytesIO()
    Image.frombytes("RGB", (400, 400), os.urandom(400 * 400 * 3)).save(output, "JPEG")
    raw = output.getvalue()
    assert len(raw) > 16384
    assert request(seller, "PUT", path, raw, {"Content-Type": "image/jpeg"}).code == 403
    reply = request(seller, "PUT", path, raw, {"Content-Type": "image/jpeg", "X-CSRF-Token": seller.csrf})
    assert reply.code == 200
    reply.close()
    ctx = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname="localhost") as channel:
            channel.sendall((f"PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5242881\r\n\r\n").encode())
            assert b" 413 " in channel.recv(4096)
    for name, filename, content, media in UPLOAD_PROBES:
        reply = request(seller, "PUT", path, content,
                        {"Content-Type": media, "X-CSRF-Token": seller.csrf})
        assert reply.code in {200, 400, 413, 415}, name
        reply.close()


def test_nginx_tls_versions_and_slow_request_timeout(nginx_stack):
    _, port, ca, *_ = nginx_stack
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        ctx = ssl.create_default_context(cafile=str(ca))
        ctx.minimum_version = ctx.maximum_version = version
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname="localhost") as channel:
                assert channel.version() in {"TLSv1.2", "TLSv1.3"}
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.check_hostname = False
    old.verify_mode = ssl.CERT_NONE
    old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
    old.set_ciphers("ALL:@SECLEVEL=0")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with pytest.raises(ssl.SSLError):
            old.wrap_socket(sock, server_hostname="localhost")
    ctx = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname="localhost") as channel:
            channel.settimeout(20)
            channel.sendall(b"POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx")
            refusal = channel.recv(4096)
            assert refusal == b"" or b" 408 " in refusal


@pytest.mark.parametrize("scenario", ["access", "checkout", "race"])
def test_nginx_live_access_checkout_race_and_input_showcase(tmp_path, scenario):
    from test_showcase import test_access_attack_transcript, test_checkout_attack_transcript, test_race_and_input_attack_transcript
    cases = {"access": test_access_attack_transcript, "checkout": test_checkout_attack_transcript,
             "race": test_race_and_input_attack_transcript}
    with nginx_environment(tmp_path) as stack:
        _, port, ca, _, gateway, gateway_ca, key = stack
        cases[scenario]((port, ca, gateway, gateway_ca, key))


def test_nginx_rejects_untrusted_upstream_certificate(tmp_path):
    with nginx_environment(tmp_path, wrong_ca=True) as stack:
        _, port, ca, *_ = stack
        status, body, _ = NetworkClient(port, ca).call("GET", "/api/v1/products")
        assert status == 502 and body["error"] == "http_502"


def test_nginx_http_redirect_has_fixed_https_destination(nginx_stack):
    root, port, *_ = nginx_stack
    http_port = int((root / "http-port.txt").read_text())

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = build_opener(ProxyHandler({}), NoRedirect())
    with pytest.raises(HTTPError) as caught:
        opener.open(Request(f"http://127.0.0.1:{http_port}/?q=notebook", headers={"Host": "evil.invalid"}))
    assert caught.value.code == 301
    assert caught.value.headers["Location"] == f"https://127.0.0.1:{port}/?q=notebook"
