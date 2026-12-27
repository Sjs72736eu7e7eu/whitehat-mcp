from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class TestServer:
    def __init__(self, handler_cls):
        self.handler_cls = handler_cls
        self.httpd = None
        self.thread = None
        self.port = 0

    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.handler_cls)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"


DEFAULT_NOT_FOUND = (404, [], b"not found")


def make_handler(routes=None, *, default=None, options_allow=None, wildcard=None, server_banner="test-server"):
    routes = dict(routes or {})
    default_value = default or DEFAULT_NOT_FOUND

    def resolve(entry, path):
        if callable(entry):
            return entry(path)
        return entry

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self):
            return server_banner

        def log_message(self, fmt, *args):
            pass

        def _send(self, status, headers, body):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(status)
            names = {key.lower() for key, _ in headers}
            if "content-type" not in names:
                self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _handle(self):
            if self.command == "OPTIONS" and options_allow is not None:
                self._send(200, [("Allow", options_allow)], b"")
                return
            if self.path in routes:
                entry = routes[self.path]
            elif wildcard is not None:
                entry = wildcard
            else:
                entry = default_value
            status, headers, body = resolve(entry, self.path)
            self._send(status, headers, body)

        do_GET = _handle
        do_HEAD = _handle
        do_OPTIONS = _handle

    return Handler
