import json
import unittest

from whitehat_mcp import reporting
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
        ),
        normalize_finding(
            fid="missing-csp",
            title="Missing CSP",
            severity="high",
            description="No CSP.",
            url="http://t/",
            tool="web_audit",
            cwe="CWE-693",
        ),
        normalize_finding(
            fid="robots-txt-present",
            title="robots.txt is present",
            severity="info",
            url="http://t/robots.txt",
            tool="web_audit",
        ),
    ]
    return summarize("http://t/", findings, {"web_audit": "ok"})


class ReportingTests(unittest.TestCase):
    def test_markdown_has_required_sections(self):
        text = reporting.render_markdown(sample_report())
        for heading in (
            "Executive summary",
            "Assessment scope",
            "Methodology",
            "Severity distribution",
            "Findings",
            "Limitations",
            "Timeline",
        ):
            self.assertIn(heading, text)
        self.assertIn("Exposed environment file", text)

    def test_html_is_escaped_and_complete(self):
        report = sample_report()
        report["findings"][0]["title"] = "<script>alert(1)</script>"
        text = reporting.render_html(report)
        self.assertNotIn("<script>alert(1)</script>", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("<!doctype html>", text)

    def test_sarif_structure(self):
        data = json.loads(reporting.render_sarif(sample_report()))
        self.assertEqual(data["version"], "2.1.0")
        run = data["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "whitehat-mcp")
        levels = {result["ruleId"]: result["level"] for result in run["results"]}
        self.assertEqual(levels["exposed-env-file"], "error")
        self.assertEqual(levels["robots-txt-present"], "note")

    def test_json_renderer_round_trips(self):
        data = json.loads(reporting.render_json(sample_report()))
        self.assertEqual(data["target"], "http://t/")

    def test_unsupported_format_raises(self):
        with self.assertRaises(ValueError):
            reporting.render_report(sample_report(), "pdf")

    def test_render_report_dispatch(self):
        self.assertIn("# WhiteHat MCP", reporting.render_report(sample_report(), "markdown"))
        self.assertIn('"version": "2.1.0"', reporting.render_report(sample_report(), "sarif"))
