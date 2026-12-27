import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from whitehat_mcp.scan_manager import ScanManager


class ScanManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.manager = ScanManager(max_concurrent=2, scan_dir=self.tmp.name, max_jobs=10)

    def tearDown(self):
        self.manager.shutdown(wait=False)
        self.tmp.cleanup()

    def test_job_runs_to_completion_and_persists(self):
        def runner(cancel_event):
            return {"score": 80, "grade": "B", "counts": {"high": 1}, "findings": []}

        job = self.manager.submit("http://example.com", runner, options={"deep": False})
        status = self.manager.wait(job.id, timeout=5)
        self.assertEqual(status["status"], "completed")
        self.assertEqual(self.manager.result(job.id)["score"], 80)
        saved = Path(self.tmp.name) / f"{job.id}.json"
        self.assertTrue(saved.exists())
        self.assertEqual(json.loads(saved.read_text())["status"], "completed")

    def test_failure_is_recorded(self):
        def runner(cancel_event):
            raise RuntimeError("boom")

        job = self.manager.submit("http://example.com", runner)
        status = self.manager.wait(job.id, timeout=5)
        self.assertEqual(status["status"], "failed")
        self.assertIn("RuntimeError: boom", status["error"])

    def test_cancel_running_job(self):
        started = threading.Event()

        def runner(cancel_event):
            started.set()
            for _ in range(200):
                if cancel_event.is_set():
                    break
                time.sleep(0.01)
            return {"score": 100, "grade": "A", "counts": {}, "findings": []}

        job = self.manager.submit("http://example.com", runner)
        started.wait(timeout=5)
        self.assertTrue(self.manager.cancel(job.id))
        status = self.manager.wait(job.id, timeout=5)
        self.assertEqual(status["status"], "cancelled")

    def test_cancel_unknown_job_returns_false(self):
        self.assertFalse(self.manager.cancel("nope"))

    def test_list_jobs_and_status(self):
        job = self.manager.submit(
            "http://example.com",
            lambda cancel: {"score": 100, "grade": "A", "counts": {}, "findings": []},
        )
        self.manager.wait(job.id, timeout=5)
        jobs = self.manager.list_jobs()
        self.assertIn(job.id, [entry["id"] for entry in jobs])
        self.assertEqual(self.manager.status(job.id)["status"], "completed")
        self.assertIsNone(self.manager.status("missing"))

    def test_recovery_marks_interrupted_jobs_failed(self):
        path = Path(self.tmp.name) / "interrupted123.json"
        path.write_text(json.dumps({"id": "interrupted123", "target": "http://x", "status": "running"}))
        manager2 = ScanManager(scan_dir=self.tmp.name)
        try:
            status = manager2.status("interrupted123")
            self.assertEqual(status["status"], "failed")
            self.assertIn("interrupted", status["error"])
        finally:
            manager2.shutdown(wait=False)
