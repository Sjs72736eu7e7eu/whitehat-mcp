import json
import unittest

from whitehat_mcp import reporting
from whitehat_mcp.pdf import render_pdf
from whitehat_mcp.report import normalize_finding, summarize


def sample_report():
    findings = [
        normalize_finding(
            fid="exposed-env-file",
            title="Exposed environment file",
            severity="critical",
            description="The .env file is public.",
            remediation="Rotate every secret.",
            evidence="HTTP 200 for /.env",
            url="http://t/.env",
            tool="web_audit",
        )
    ]
    return summarize("http://t/", findings, {"web_audit": "ok"})


class PdfTests(unittest.TestCase):
    def test_pdf_structure(self):
        data = render_pdf(sample_report())
        self.assertIsInstance(data, bytes)
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        self.assertIn(b"/Type /Page", data)
        self.assertIn(b"WhiteHat MCP security assessment report", data)

    def test_pdf_escapes_parentheses(self):
        report = sample_report()
        report["findings"][0]["title"] = "bad (title) \\ with parens"
        data = render_pdf(report)
        self.assertIn(b"\\(title\\)", data)

    def test_render_report_bytes_supports_pdf_and_text(self):
        self.assertTrue(reporting.render_report_bytes(sample_report(), "pdf").startswith(b"%PDF"))
        payload = json.loads(reporting.render_report_bytes(sample_report(), "json"))
        self.assertEqual(payload["target"], "http://t/")
