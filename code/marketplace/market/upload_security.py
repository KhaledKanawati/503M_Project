"""Bounded ClamAV protocol and killable image decoding."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import sysconfig
import threading
import time

from .http import Problem
from .process_limits import ProcessJob
from .service_network import destination

MAX_UPLOAD = 5 * 1024 * 1024
SLOTS = threading.BoundedSemaphore(2)


class ClamAV:
    def __init__(self, port=3310, *, expected_service=None, host="127.0.0.1"):
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ValueError("Invalid local scanner port")
        self.port = port
        self.host = destination(host, "scanner")
        self.expected_service = expected_service
        self.healthy_until = 0
        self.health_lock = threading.Lock()

    def connection(self):
        conn = socket.create_connection((self.host, self.port), timeout=3)
        try:
            if self.expected_service:
                from .peer_identity import require_service_peer
                require_service_peer(conn, self.expected_service)
            return conn
        except Exception:
            conn.close()
            raise OSError("Scanner peer authentication failed") from None

    def healthy(self):
        from datetime import datetime, timezone
        with self.health_lock:
            if time.monotonic() < self.healthy_until:
                return
            try:
                with self.connection() as conn:
                    conn.settimeout(3)
                    conn.sendall(b"zVERSION\0")
                    reply = bytearray()
                    deadline = time.monotonic() + 3
                    while b"\0" not in reply and len(reply) < 256:
                        conn.settimeout(max(0.01, deadline - time.monotonic()))
                        block = conn.recv(256 - len(reply))
                        if not block:
                            break
                        reply.extend(block)
                version = bytes(reply).removesuffix(b"\0").decode("ascii").split("/", 2)
                built = datetime.strptime(version[2], "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
                age = (datetime.now(timezone.utc) - built).total_seconds()
                if not version[0].startswith("ClamAV ") or not version[1].isdigit() or not -7200 <= age <= 72 * 3600:
                    raise ValueError("Stale scanner signatures")
            except (OSError, ValueError, IndexError, UnicodeError):
                raise Problem(503, "scanner_unavailable", "Photo scanner signatures are unavailable or stale.") from None
            self.healthy_until = time.monotonic() + 60

    def scan(self, raw):
        if not 0 < len(raw) <= MAX_UPLOAD:
            raise Problem(413, "image_size", "Choose a photo up to 5 MiB.")
        try:
            self.healthy()
            # A fixed loopback destination avoids user-selected URLs, proxies and redirects.
            with self.connection() as conn:
                deadline = time.monotonic() + 5
                conn.settimeout(5)
                conn.sendall(b"zINSTREAM\0")
                for offset in range(0, len(raw), 65536):
                    conn.settimeout(max(0.01, deadline - time.monotonic()))
                    chunk = raw[offset:offset + 65536]
                    conn.sendall(struct.pack("!I", len(chunk)) + chunk)
                conn.sendall(b"\0\0\0\0")
                reply = bytearray()
                while b"\0" not in reply and len(reply) < 1024:
                    conn.settimeout(max(0.01, deadline - time.monotonic()))
                    block = conn.recv(min(256, 1024 - len(reply)))
                    if not block:
                        break
                    reply.extend(block)
            if bytes(reply) == b"stream: OK\0":
                return
            if reply.endswith(b" FOUND\0") and reply.startswith(b"stream: "):
                raise Problem(400, "unsafe_image", "The photo was rejected by the malware scanner.")
        except OSError:
            pass
        # Scanner outages and malformed or truncated responses never mean clean.
        raise Problem(503, "scanner_unavailable", "Photo scanning is unavailable. Please try later.")


def decode(raw, mimetype):
    if mimetype not in {"image/jpeg", "image/png"}:
        raise Problem(415, "image_type", "Choose a JPEG or PNG photo.")
    if not 0 < len(raw) <= MAX_UPLOAD:
        raise Problem(413, "image_size", "Choose a photo up to 5 MiB.")
    if not SLOTS.acquire(blocking=False):
        raise Problem(503, "decoder_busy", "Photo processing is busy. Please try later.")
    process = None
    job = None
    try:
        # No shell, inherited environment secrets, filenames or user arguments reach the decoder.
        environment = {k: v for k, v in os.environ.items() if k in {"SystemRoot", "WINDIR", "PATH"}}
        process = subprocess.Popen([sys._base_executable, "-I", str(Path(__file__).with_name("decoder_worker.py")),
                                    sysconfig.get_paths()["purelib"]],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   close_fds=True, env=environment,
                                   creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        # Assign hard limits before sending any attacker-controlled input.
        job = ProcessJob(process.pid)
        result_buffer = []
        def write_input():
            try:
                process.stdin.write(mimetype.encode("ascii") + b"\n" + raw)
                process.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        def read_output():
            result_buffer.append(process.stdout.read(MAX_UPLOAD + 7))
            if len(result_buffer[0]) == MAX_UPLOAD + 7:
                process.kill()
        writer = threading.Thread(target=write_input, daemon=True)
        reader = threading.Thread(target=read_output, daemon=True)
        writer.start()
        reader.start()
        try:
            process.wait(timeout=6)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            writer.join(timeout=2)
            reader.join(timeout=2)
        output = result_buffer[0] if result_buffer else b""
        if process.returncode or not output.startswith(b"READY\n") or len(output) > MAX_UPLOAD + 6:
            raise Problem(400, "validation_error", "The file is not a valid JPEG or PNG photo.")
        result = output[6:]
        if not result.startswith(b"\xff\xd8\xff") or not result.endswith(b"\xff\xd9"):
            raise Problem(400, "validation_error", "The file is not a valid JPEG or PNG photo.")
        return result
    except (OSError, subprocess.TimeoutExpired):
        raise Problem(503, "decoder_unavailable", "Photo processing did not complete. Please try later.") from None
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait()
            for stream in (process.stdin, process.stdout):
                if stream and not stream.closed:
                    stream.close()
        if job is not None:
            job.close()
        SLOTS.release()


class SecurePhotos:
    def __init__(self, scanner):
        self.scanner = scanner

    def __call__(self, raw, mimetype):
        if mimetype not in {"image/jpeg", "image/png"}:
            raise Problem(415, "image_type", "Choose a JPEG or PNG photo.")
        # Raw bytes remain quarantined in bounded memory, never a published filesystem path.
        self.scanner.scan(raw)
        clean = decode(raw, mimetype)
        self.scanner.scan(clean)
        return clean
