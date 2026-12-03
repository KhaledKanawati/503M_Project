import os
from pathlib import Path
import shutil
from string import Template
import subprocess
from contextlib import contextmanager

from .local import directory, private_write


@contextmanager
def runtime_lock(root):
    # A second launcher must not overwrite the live proxy's private configuration.
    directory(root)
    with (root / "stack.lock").open("a+b") as stream:
        if stream.tell() == 0:
            stream.write(b"1")
            stream.flush()
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError("This runtime is already running. Stop it or choose another --runtime directory.") from None
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def executable(root, override=None):
    candidate = override or os.environ.get("MARKET_NGINX") or shutil.which("nginx")
    if candidate:
        return str(Path(candidate).resolve())
    bundled = Path(__file__).resolve().parent.parent / "tools" / "nginx" / "nginx.exe"
    if bundled.is_file():
        return str(bundled.resolve())
    raise RuntimeError("Install Nginx with setup-nginx.ps1, or set MARKET_NGINX to its executable.")


def configuration(root, public_port, backend_port, token, http_port=None, media_port=None):
    prefix = root / "nginx"
    for path in (prefix, prefix / "body", prefix / "proxy", prefix / "logs", prefix / "temp"):
        directory(path)
    errors = {400: "Invalid request.", 401: "Authentication required.", 403: "Access denied.",
              404: "Resource not found.", 405: "Method not allowed.", 408: "Request timed out.", 413: "Request body is too large.",
              414: "Request target is too long.", 429: "Too many requests. Try again later.",
              500: "The request could not be completed.", 502: "Service unavailable.", 503: "Service unavailable.", 504: "Service timed out."}
    # Invalid request lines can have no parsed URI. Nginx cannot send those to a named location.
    def error_target(code):return '/__edge_error/400' if code == 400 else f'@edge_{code}'
    edge_errors = "\n".join(
        f'        error_page {code} = {error_target(code)};\n'
        f'        location {"= " if code == 400 else ""}{error_target(code)} {{ {"internal; " if code == 400 else ""}default_type application/json; '
        f'return {code} \'{{"error":"http_{code}","message":"{message}"}}\'; }}'
        for code, message in errors.items()
    )
    values = {
        "PREFIX": prefix.resolve().as_posix(), "PUBLIC_PORT": str(public_port),
        "BACKEND_PORT": str(backend_port), "PROXY_TOKEN": token,
        "CERTIFICATE": (root / "certificates" / "marketplace-server.pem").resolve().as_posix(),
        "PRIVATE_KEY": (root / "secrets" / "marketplace.pem").resolve().as_posix(),
        "TRUSTED_CA": (root / "certificates" / "marketplace.pem").resolve().as_posix(),
        "EDGE_ERRORS": edge_errors,
        "MEDIA_ORIGIN": f" https://localhost:{media_port}" if media_port else "",
        "CANONICAL_HOST": (f'set $$canonical_host $$host;\n'
                           f'        if ($$uri = /__edge_error/400) {{ set $$canonical_host ""; }}\n'
                           f'        if ($$canonical_host = localhost) {{ return 301 https://127.0.0.1:{public_port}$$request_uri; }}'
                           .replace("$$", "$") if media_port else ""),
        "HTTP_REDIRECT": (f'    server {{ listen 127.0.0.1:{http_port}; '
                          f'server_name localhost 127.0.0.1; '
                          f'return 301 https://127.0.0.1:{public_port}$request_uri; }}'
                          if http_port is not None else ""),
    }
    source = Path(__file__).resolve().parent.parent / "nginx" / "nginx.conf.template"
    values["MEDIA_SERVER"] = ""
    if media_port:
        media_source = source.with_name("media.conf.template")
        values["MEDIA_PORT"] = str(media_port)
        values["MEDIA_SERVER"] = Template(media_source.read_text(encoding="utf-8")).substitute(values)
    config = prefix / "nginx.conf"
    # The proxy credential stays in the private runtime and is regenerated on each launch.
    temporary = config.with_suffix(".tmp")
    temporary.unlink(missing_ok=True)
    private_write(temporary, Template(source.read_text(encoding="utf-8")).substitute(values).encode())
    temporary.replace(config)
    return config


def command(binary, config, *arguments):
    return [binary, "-p", config.parent.as_posix() + "/", "-c", config.as_posix(), *arguments]


def launch(binary, config):
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    result = subprocess.run(command(binary, config, "-t"), capture_output=True, timeout=15,
                            creationflags=flags)
    if result.returncode:
        raise RuntimeError("Nginx rejected its configuration. Inspect runtime/nginx/logs/error.log.")
    return subprocess.Popen(command(binary, config, "-g", "daemon off;"),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)


def stop(binary, config, process):
    if process.poll() is None:
        subprocess.run(command(binary, config, "-s", "quit"), capture_output=True, timeout=10,
                       creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=5)
