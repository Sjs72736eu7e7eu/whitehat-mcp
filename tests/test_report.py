import unittest

from whitehat_mcp.report import dedupe_findings, grade_for, normalize_finding, score_findings, summarize


def finding(fid="x", severity="high", url="http://t/", tool="t", **kw):
    return normalize_finding(fid=fid, title="T", severity=severity, url=url, tool=tool, **kw)


class ReportTests(unittest.TestCase):
    def test_unknown_severity_falls_back_to_info(self):
        self.assertEqual(finding(severity="panic")["severity"], "info")

    def test_score_and_grades(self):
        fs = [finding("a", "critical"), finding("b", "high"), finding("c", "medium")]
        self.assertEqual(score_findings(fs), 100 - 25 - 12 - 6)
        self.assertEqual(grade_for(90), "A")
        self.assertEqual(grade_for(89), "B")
        self.assertEqual(grade_for(79), "C")
        self.assertEqual(grade_for(69), "D")
        self.assertEqual(grade_for(59), "E")
        self.assertEqual(grade_for(49), "F")
        self.assertEqual(score_findings([finding("x", "critical")] * 10), 0)

    def test_info_does_not_reduce_score(self):
        self.assertEqual(score_findings([finding("x", "info")]), 100)

    def test_dedupe_uses_id_url_and_tool(self):
        fs = [finding("a"), finding("a"), finding("a", url="http://other/")]
        self.assertEqual(len(dedupe_findings(fs)), 2)

    def test_summarize_sorts_counts_and_keeps_tools(self):
        fs = [finding("low1", "low"), finding("crit", "critical"), finding("info1", "info")]
        summary = summarize("http://t/", fs, {"web_audit": "ok"})
        self.assertEqual([f["id"] for f in summary["findings"]], ["crit", "low1", "info1"])
        self.assertEqual(summary["counts"], {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 1})
        self.assertEqual(summary["tools"], {"web_audit": "ok"})
        self.assertEqual(summary["score"], 100 - 25 - 2)
        self.assertEqual(summary["grade"], "C")
        self.assertTrue(summary["generated_at"].endswith("Z"))
