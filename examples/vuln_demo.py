"""A deliberately vulnerable web server used to demo and test WebLens.

Start it:

    python examples/vuln_demo.py --port 8080

Then scan it in another terminal:

    python -m weblens scan http://127.0.0.1:8080

Every value in this file is fake and exists only to exercise the checks.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GIT_CONFIG = b"""[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
[remote "origin"]
	url = https://deploy:not-a-real-password@github.com/example/vulnerable-app.git
"""

ENV_FILE = b"""APP_ENV=production
APP_KEY=base64:DEMO_ONLY_NOT_A_REAL_KEY
DATABASE_URL=postgres://admin:demo-password@db.internal:5432/app
"""

HOME_PAGE = b"""<!doctype html>
<html>
  <head><title>Vulnerable demo app</title></head>
  <body>
    <h1>Login</h1>
    <form method="post">
      <input name="user"><input name="password" type="password">
    </form>
  </body>
</html>
"""

FILES_INDEX = b"""<!doctype html>
<html><head><title>Index of /files</title></head>
<body><h1>Index of /files</h1>
<a href="report.txt">report.txt</a>
</body></html>
"""

ROBOTS = b"""User-agent: *
Disallow: /admin/
Disallow: /backup/
"""


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "DemoServer/1.2.3"
    protocol_version = "HTTP/1.1"

    routes = {
        "/": (200, "text/html; charset=utf-8", HOME_PAGE),
        "/.git/config": (200, "text/plain; charset=utf-8", GIT_CONFIG),
        "/.env": (200, "text/plain; charset=utf-8", ENV_FILE),
        "/files/": (200, "text/html; charset=utf-8", FILES_INDEX),
        "/robots.txt": (200, "text/plain; charset=utf-8", ROBOTS),
    }

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body=b"", content_type="text/plain; charset=utf-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle(self):
        origin = self.headers.get("Origin") or "https://demo.local"
        headers = [
            ("Access-Control-Allow-Origin", origin),
            ("Access-Control-Allow-Credentials", "true"),
        ]
        if self.command == "OPTIONS":
            self._send(200, headers=headers + [("Allow", "GET, POST, OPTIONS, TRACE, PUT")])
            return
        route = self.routes.get(self.path)
        if route is None:
            self._send(404, b"Not found", headers=headers)
            return
        status, content_type, body = route
        if self.path == "/":
            headers.append(("Set-Cookie", "sessionid=demo-session-token; Path=/"))
        self._send(status, body, content_type=content_type, headers=headers)

    do_GET = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle
    do_TRACE = _handle


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), DemoHandler)
    print(f"Vulnerable demo server listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
