"""
WSGI adapter for VentaFlow POS v20 (PythonAnywhere, Gunicorn, uWSGI, etc.).
Bridges standard WSGI environ/start_response directly into server.SaaSHandler
in-process with zero extra dependencies.
"""
import io
import os
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
os.chdir(BASE_DIR)

import server  # noqa: E402

_INIT_LOCK = threading.Lock()
_INITIALIZED = False


def _ensure_init():
    global _INITIALIZED
    if not _INITIALIZED:
        with _INIT_LOCK:
            if not _INITIALIZED:
                server.init_db()
                _INITIALIZED = True


class _DummyServer:
    server_name = "ventaflow-pos"
    server_port = 80


class _FakeSocket:
    def __init__(self, raw_request: bytes):
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode="r", buffering=-1, **kwargs):
        if "w" in mode:
            return self._wfile
        return self._rfile

    def sendall(self, data: bytes):
        self._wfile.write(data)

    def send(self, data: bytes):
        self._wfile.write(data)
        return len(data)

    def close(self):
        pass

    def get_response_bytes(self) -> bytes:
        return self._wfile.getvalue()


def _build_raw_http_request(environ) -> bytes:
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/") or "/"
    qs = environ.get("QUERY_STRING", "")
    target = f"{path}?{qs}" if qs else path

    body = b""
    try:
        cl = int(environ.get("CONTENT_LENGTH") or 0)
    except (ValueError, TypeError):
        cl = 0
    wsgi_input = environ.get("wsgi.input")
    if wsgi_input is not None and cl > 0:
        body = wsgi_input.read(cl)

    lines = [f"{method} {target} HTTP/1.1"]
    host = environ.get("HTTP_HOST") or environ.get("SERVER_NAME", "localhost")
    lines.append(f"Host: {host}")

    if environ.get("CONTENT_TYPE"):
        lines.append(f"Content-Type: {environ['CONTENT_TYPE']}")
    if body or cl > 0:
        lines.append(f"Content-Length: {len(body)}")

    for k, v in environ.items():
        if k.startswith("HTTP_") and k != "HTTP_HOST":
            hdr_name = k[5:].replace("_", "-").title()
            lines.append(f"{hdr_name}: {v}")

    header_block = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return header_block + body


def _parse_http_response(raw: bytes):
    sep = b"\r\n\r\n"
    idx = raw.find(sep)
    if idx == -1:
        return "500 Internal Server Error", [("Content-Type", "text/plain")], b"Empty response"

    head = raw[:idx].decode("latin-1", "replace")
    body = raw[idx + 4:]
    head_lines = head.split("\r\n")
    status_line = head_lines[0] if head_lines else "HTTP/1.1 200 OK"
    parts = status_line.split(" ", 2)
    status = f"{parts[1]} {parts[2]}" if len(parts) >= 3 else "200 OK"

    headers = []
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            # Hop-by-hop headers are forbidden by WSGI
            if kl in ("connection", "keep-alive", "transfer-encoding", "proxy-authenticate", "proxy-authorization", "te", "trailers", "upgrade"):
                continue
            headers.append((k.strip(), v.strip()))

    return status, headers, body


def application(environ, start_response):
    _ensure_init()
    raw_req = _build_raw_http_request(environ)
    fake_sock = _FakeSocket(raw_req)
    client_ip = environ.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip() or environ.get("REMOTE_ADDR", "127.0.0.1")
    try:
        server.SaaSHandler(fake_sock, (client_ip, 0), _DummyServer())
    except Exception:
        pass
    raw_resp = fake_sock.get_response_bytes()
    status, headers, body = _parse_http_response(raw_resp)
    start_response(status, headers)
    return [body]
