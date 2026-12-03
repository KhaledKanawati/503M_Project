from datetime import datetime, timezone, timedelta
import struct

import pytest

from market.http import Problem
from market.upload_security import ClamAV


class Connection:
    def __init__(self, reply):
        self.reply, self.sent = reply, bytearray()
    def __enter__(self): return self
    def __exit__(self, *_): pass
    def settimeout(self, value): assert 0 < value <= 5
    def sendall(self, data): self.sent.extend(data)
    def recv(self, maximum):
        result, self.reply = self.reply[:maximum], self.reply[maximum:]
        return result


def test_scanner_stream_is_bounded_and_only_exact_clean_reply_is_accepted(monkeypatch):
    scanner = ClamAV(13310)
    monkeypatch.setattr(scanner, "healthy", lambda: None)
    connection = Connection(b"stream: OK\0")
    monkeypatch.setattr(scanner, "connection", lambda: connection)
    raw = b"x" * 100000
    scanner.scan(raw)
    assert connection.sent[:10] == b"zINSTREAM\0"
    assert struct.unpack("!I", connection.sent[10:14])[0] == 65536
    assert connection.sent[-4:] == b"\0\0\0\0"
    for reply in (b"stream: OK", b"OK\0", b"stream: OK\0extra", b"stream: ERROR\0", b"x" * 1024):
        monkeypatch.setattr(scanner, "connection", lambda: Connection(reply))
        with pytest.raises(Problem) as error:
            scanner.scan(raw)
        assert error.value.code == "scanner_unavailable"
    monkeypatch.setattr(scanner, "connection", lambda: Connection(b"stream: Test-Signature FOUND\0"))
    with pytest.raises(Problem) as error:
        scanner.scan(raw)
    assert error.value.code == "unsafe_image"


def test_stale_and_missing_definitions_fail_closed(monkeypatch):
    scanner = ClamAV(13310)
    old = datetime.now(timezone.utc) - timedelta(days=4)
    reply = ("ClamAV 1.5.5/12345/" + old.strftime("%a %b %d %H:%M:%S %Y")).encode() + b"\0"
    monkeypatch.setattr(scanner, "connection", lambda: Connection(reply))
    with pytest.raises(Problem) as error:
        scanner.scan(b"image")
    assert error.value.code == "scanner_unavailable"
    monkeypatch.setattr(scanner, "connection", lambda: Connection(b"ClamAV unavailable\0"))
    with pytest.raises(Problem):
        scanner.healthy()
