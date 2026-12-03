import secrets

import pytest
from werkzeug.test import Client
from werkzeug.wrappers import Response

from market.proxy import NginxOnly
from market.nginx import runtime_lock


@pytest.mark.parametrize("token", ["", "short", None, "é" * 64])
def test_proxy_rejects_invalid_configuration(token):
    with pytest.raises(ValueError):
        NginxOnly(lambda env, start: [], token)


def test_proxy_rejects_unicode_secrets_and_untrusted_peers_and_strips_forwarding():
    token = secrets.token_urlsafe(48)
    seen = {}

    def application(environ, start_response):
        seen.update(environ)
        return Response("ok")(environ, start_response)

    client = Client(NginxOnly(application, token), Response)
    headers = {"X-Market-Proxy": token, "X-Market-Client-IP": "198.51.100.7",
               "X-Forwarded-For": "evil", "Forwarded": "for=evil"}
    assert client.get("/", headers=headers, environ_overrides={"REMOTE_ADDR": "10.0.0.1"}).status_code == 403
    assert client.get("/", headers={**headers, "X-Market-Proxy": "é"},
                      environ_overrides={"REMOTE_ADDR": "127.0.0.1"}).status_code == 403
    assert client.get("/", headers={**headers, "X-Market-Client-IP": "evil"},
                      environ_overrides={"REMOTE_ADDR": "127.0.0.1"}).status_code == 400
    assert client.get("/", headers=headers, environ_overrides={"REMOTE_ADDR": "127.0.0.1"}).status_code == 200
    assert seen["REMOTE_ADDR"] == "198.51.100.7"
    assert "HTTP_X_FORWARDED_FOR" not in seen and "HTTP_FORWARDED" not in seen
    assert "HTTP_X_MARKET_PROXY" not in seen


def test_second_launcher_cannot_overwrite_live_runtime(tmp_path):
    with runtime_lock(tmp_path):
        with pytest.raises(RuntimeError, match="already running"):
            with runtime_lock(tmp_path):
                pytest.fail("Concurrent launcher acquired the runtime")
    with runtime_lock(tmp_path):
        pass
