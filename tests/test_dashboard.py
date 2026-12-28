import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from whitehat_mcp.dashboard import load_jobs, make_handler, render_dashboard


class DashboardTests(unittest.TestCase):
    def _write_job(self, directory: Path, job: dict) -> None:
        (directory / f"{job['id']}.json").write_text(json.dumps(job), encoding="utf-8")

    def test_load_jobs_sorts_newest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self._write_job(directory, {"id": "a", "created_at": "2026-01-01T00:00:00Z"})
            self._write_job(directory, {"id": "b", "created_at": "2026-02-01T00:00:00Z"})
            (directory / "broken.json").write_text("not json", encoding="utf-8")
            jobs = load_jobs(directory)
        self.assertEqual([job["id"] for job in jobs], ["b", "a"])

    def test_render_dashboard_escapes_html(self):
        html = render_dashboard([{"id": "x", "target": "<script>alert(1)</script>", "status": "completed"}])
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_http_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self._write_job(directory, {"id": "j1", "target": "http://t/", "status": "completed", "created_at": "2026-01-01T00:00:00Z"})
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(directory))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_address[1]}"
                with urllib.request.urlopen(base + "/health", timeout=5) as response:
                    self.assertEqual(json.loads(response.read()), {"ok": True})
                with urllib.request.urlopen(base + "/api/jobs", timeout=5) as response:
                    jobs = json.loads(response.read())
                    self.assertEqual(jobs[0]["id"], "j1")
                    self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
                with urllib.request.urlopen(base + "/", timeout=5) as response:
                    body = response.read().decode("utf-8")
                    self.assertIn("whitehat-mcp dashboard", body)
                    self.assertIn("j1", body)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(base + "/missing", timeout=5)
                self.assertEqual(ctx.exception.code, 404)
            finally:
                server.shutdown()
                server.server_close()
