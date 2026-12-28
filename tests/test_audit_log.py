import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from whitehat_mcp.audit_log import log_event


class AuditLogTests(unittest.TestCase):
    def test_log_event_appends_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            with mock.patch.dict(os.environ, {"WHITEHAT_AUDIT_LOG": str(path)}, clear=False):
                log_event("tool_call", tool="web_audit", target="http://t/")
                log_event("denied", reason="scope")
            lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["event"], "tool_call")
        self.assertEqual(lines[0]["tool"], "web_audit")
        self.assertEqual(lines[1]["reason"], "scope")
        self.assertIn("ts", lines[0])
