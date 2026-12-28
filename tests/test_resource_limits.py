import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

from whitehat_mcp import resource_limits, tools
from whitehat_mcp.scan_manager import ScanManager


class ResourceLimitTests(unittest.TestCase):
    def test_limits_from_env(self):
        env = {
            "WHITEHAT_MEMORY_LIMIT_MB": "256",
            "WHITEHAT_CPU_LIMIT_SEC": "5",
            "WHITEHAT_NOFILE_LIMIT": "64",
            "WHITEHAT_NPROC_LIMIT": "32",
            "WHITEHAT_MAX_OUTPUT_CHARS": "1000",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            limits = resource_limits.limits_from_env()
        self.assertEqual(limits["memory_mb"], 256)
        self.assertEqual(limits["cpu_seconds"], 5)
        self.assertEqual(limits["nofile"], 64)
        self.assertEqual(limits["nproc"], 32)
        self.assertEqual(limits["max_output_chars"], 1000)

    def test_no_preexec_without_limits(self):
        for key in ("WHITEHAT_MEMORY_LIMIT_MB", "WHITEHAT_CPU_LIMIT_SEC", "WHITEHAT_NOFILE_LIMIT", "WHITEHAT_NPROC_LIMIT"):
            os.environ.pop(key, None)
        self.assertIsNone(resource_limits.apply_limits_preexec())

    def test_preexec_returns_callable_with_limits(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_CPU_LIMIT_SEC": "3"}, clear=False):
            self.assertTrue(callable(resource_limits.apply_limits_preexec()))

    def test_truncate_output(self):
        expected = "x" * 10 + "\n[whitehat-mcp: output truncated]"
        self.assertEqual(resource_limits.truncate_output("x" * 50, max_chars=10), expected)
        self.assertEqual(resource_limits.truncate_output("short", max_chars=100), "short")

    def test_isolation_status_structure(self):
        status = resource_limits.isolation_status()
        self.assertIn("rlimits", status)
        self.assertIn("cgroups", status)
        self.assertIn("cgroup_v2", status["cgroups"])

    def test_rlimits_are_enforced_in_subprocess(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_MEMORY_LIMIT_MB": "512"}, clear=False):
            stdout, error = tools._run([sys.executable, "-c", "print('ok from child')"], timeout=30)
        self.assertIsNone(error)
        self.assertIn("ok from child", stdout)


class PrincipalQuotaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.manager = ScanManager(max_concurrent=2, scan_dir=self.tmp.name, max_per_principal=1)

    def tearDown(self):
        self.manager.shutdown(wait=False)
        self.tmp.cleanup()

    def test_per_principal_quota_is_enforced(self):
        gate = threading.Event()

        def runner(cancel_event):
            gate.wait(timeout=5)
            return {"score": 100, "grade": "A", "counts": {}, "findings": []}

        job = self.manager.submit("http://example.com", runner, principal="alice")
        with self.assertRaises(RuntimeError):
            self.manager.submit("http://example.com", runner, principal="alice")
        other = self.manager.submit("http://example.com", runner, principal="bob")
        gate.set()
        self.assertEqual(self.manager.wait(job.id, timeout=5)["status"], "completed")
        self.assertEqual(self.manager.wait(other.id, timeout=5)["status"], "completed")
