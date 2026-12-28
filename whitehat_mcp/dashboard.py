"""Read-only local dashboard for managed scan jobs (standard library only)."""

from __future__ import annotations

import argparse
import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from . import __version__


def scan_dir_default() -> Path:
    return Path(os.environ.get("WHITEHAT_SCAN_DIR", "~/.config/whitehat-mcp/scans")).expanduser()


def load_jobs(scan_dir: Path) -> list[dict]:
    jobs: list[dict] = []
    for path in scan_dir.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            jobs.append(data)
    jobs.sort(key=lambda job: str(job.get("created_at", "")), reverse=True)
    return jobs


def render_dashboard(jobs: list[dict]) -> str:
    rows = []
    for job in jobs:
        counts = job.get("counts") or {}
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(job.get('id', '')))}</td>"
            f"<td>{html.escape(str(job.get('target', '')))}</td>"
            f"<td>{html.escape(str(job.get('status', '')))}</td>"
            f"<td>{html.escape(str(job.get('score', '')))}</td>"
            f"<td>{html.escape(str(job.get('grade', '')))}</td>"
            f"<td>{html.escape(str(counts.get('critical', 0)))} / {html.escape(str(counts.get('high', 0)))}</td>"
            f"<td>{html.escape(str(job.get('created_at', '')))}</td>"
            f"<td>{html.escape(str(job.get('error', ''))[:120])}</td>"
            "</tr>"
        )
    body = "".join(rows) or "<tr><td colspan='8'>No scan jobs yet.</td></tr>"
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>whitehat-mcp dashboard</title>
<style>
 body {{ font-family: system-ui, sans-serif; margin: 2rem; }}
 table {{ border-collapse: collapse; width: 100%; }}
 th, td {{ border: 1px solid #8885; padding: .4rem .6rem; text-align: left; font-size: .9rem; }}
</style></head>
<body>
<h1>whitehat-mcp dashboard</h1>
<p>Version {html.escape(__version__)} — {len(jobs)} job(s)</p>
<table>
<thead><tr><th>Job</th><th>Target</th><th>Status</th><th>Score</th><th>Grade</th><th>Crit / High</th><th>Created</th><th>Error</th></tr></thead>
<tbody>{body}</tbody>
</table>
</body></html>
"""


def make_handler(scan_dir: Path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urlparse(self.path).path
            jobs = load_jobs(scan_dir)
            if path == "/health":
                self._send(200, b'{"ok": true}', "application/json")
            elif path == "/api/jobs":
                self._send(200, json.dumps(jobs).encode("utf-8"), "application/json")
            elif path in ("/", "/index.html"):
                self._send(200, render_dashboard(jobs).encode("utf-8"), "text/html; charset=utf-8")
            else:
                self._send(404, b"not found", "text/plain")

    return Handler


def serve(port: int = 8765, scan_dir: str | Path | None = None, bind: str = "127.0.0.1") -> ThreadingHTTPServer:
    directory = Path(scan_dir) if scan_dir else scan_dir_default()
    directory.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((bind, port), make_handler(directory))
    server.serve_forever()
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="whitehat-mcp read-only dashboard")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--scan-dir", default=None)
    args = parser.parse_args()
    print(f"whitehat-mcp dashboard on http://{args.bind}:{args.port}")
    serve(port=args.port, scan_dir=args.scan_dir, bind=args.bind)


if __name__ == "__main__":
    main()
