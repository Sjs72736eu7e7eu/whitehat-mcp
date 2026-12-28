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

    def test_finding_intelligence_fields(self):
        finding = normalize_finding(
            fid="x",
            title="t",
            severity="high",
            cvss=7.5,
            cwe="CWE-79",
            confidence="high",
            verification_status="verified",
            references=["https://a"],
            tool="t",
        )
        self.assertEqual(finding["cvss"], 7.5)
        self.assertEqual(finding["cwe"], "CWE-79")
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(finding["verification_status"], "verified")
        self.assertEqual(finding["references"], ["https://a"])
        bad = normalize_finding(
            fid="x", title="t", severity="high", cvss=99, confidence="nope", verification_status="nope"
        )
        self.assertIsNone(bad["cvss"])
        self.assertEqual(bad["confidence"], "medium")
        self.assertEqual(bad["verification_status"], "detected")

    def test_compare_reports(self):
        from whitehat_mcp.report import compare_reports

        previous = {"score": 50, "findings": [{"id": "a", "url": "u1"}, {"id": "b", "url": "u2"}]}
        current = {"score": 80, "findings": [{"id": "b", "url": "u2"}, {"id": "c", "url": "u3"}]}
        diff = compare_reports(previous, current)
        self.assertEqual(diff["new_count"], 1)
        self.assertEqual(diff["resolved_count"], 1)
        self.assertEqual(diff["remaining_count"], 1)
        self.assertEqual(diff["previous_score"], 50)
        self.assertEqual(diff["current_score"], 80)

    def test_asset_timestamp_and_rejected_status(self):
        finding = normalize_finding(
            fid="x", title="t", severity="low", url="http://u/", verification_status="rejected", asset="host1"
        )
        self.assertEqual(finding["asset"], "host1")
        self.assertEqual(finding["verification_status"], "rejected")
        self.assertTrue(finding["detected_at"].endswith("Z"))
        fallback = normalize_finding(fid="y", title="t", severity="low", url="http://u/")
        self.assertEqual(fallback["asset"], "http://u/")
