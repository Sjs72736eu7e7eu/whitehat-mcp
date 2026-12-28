import unittest

from whitehat_mcp.cvss import base_score, parse_vector
from whitehat_mcp.report import normalize_finding


class CvssTests(unittest.TestCase):
    def test_known_base_scores(self):
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_invalid_vectors_raise(self):
        with self.assertRaises(ValueError):
            parse_vector("CVSS:2.0/AV:N")
        with self.assertRaises(ValueError):
            base_score("CVSS:3.1/AV:N/AC:L")
        with self.assertRaises(ValueError):
            base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:Z/I:H/A:H")

    def test_normalize_finding_computes_cvss_from_vector(self):
        finding = normalize_finding(
            fid="x",
            title="t",
            severity="critical",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
        self.assertEqual(finding["cvss"], 9.8)

    def test_bad_vector_does_not_crash(self):
        finding = normalize_finding(fid="x", title="t", severity="low", cvss_vector="garbage")
        self.assertIsNone(finding["cvss"])
