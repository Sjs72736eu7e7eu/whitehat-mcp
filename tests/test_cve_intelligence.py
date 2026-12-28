import json
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

from whitehat_mcp import cve_intelligence as cve

SAMPLE_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-44228",
                "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features..."}],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            }
                        }
                    ],
                    "cvssMetricV40": [
                        {"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "CVSS:4.0/AV:N"}}
                    ],
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}],
                "published": "2021-12-10T10:15:09.143",
                "lastModified": "2025-10-01T00:00:00.000",
            }
        }
    ]
}


class CveIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.patcher = mock.patch.dict(
            os.environ, {"WHITEHAT_CVE_CACHE": os.path.join(self.tmp.name, "cache.json")}, clear=False
        )
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_parses_nvd_payload(self):
        data = cve.parse_nvd_vulnerability(SAMPLE_RESPONSE["vulnerabilities"][0])
        self.assertEqual(data["id"], "CVE-2021-44228")
        self.assertEqual(data["cvss_v31"]["score"], 10.0)
        self.assertEqual(data["cvss_v31"]["severity"], "CRITICAL")
        self.assertEqual(data["cvss_v40"]["score"], 10.0)
        self.assertEqual(data["cwes"], ["CWE-502"])
        self.assertEqual(data["references"], ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"])

    def test_lookup_uses_cache(self):
        calls = []

        def fetcher(url, params, key):
            calls.append(params)
            return SAMPLE_RESPONSE

        first = cve.lookup_cve("CVE-2021-44228", fetcher=fetcher)
        second = cve.lookup_cve("CVE-2021-44228", fetcher=fetcher)
        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])
        self.assertEqual(len(calls), 1)

    def test_offline_without_cache_raises(self):
        with self.assertRaises(cve.CveLookupError):
            cve.lookup_cve("CVE-2021-44228", offline=True)

    def test_offline_with_cache_returns_data(self):
        cve.lookup_cve("CVE-2021-44228", fetcher=lambda url, params, key: SAMPLE_RESPONSE)
        result = cve.lookup_cve("CVE-2021-44228", offline=True)
        self.assertTrue(result["cached"])
        self.assertEqual(result["id"], "CVE-2021-44228")

    def test_invalid_id_raises(self):
        with self.assertRaises(cve.CveLookupError):
            cve.lookup_cve("NOT-A-CVE")

    def test_empty_response_raises(self):
        with self.assertRaises(cve.CveLookupError):
            cve.lookup_cve("CVE-2021-44228", fetcher=lambda url, params, key: {"vulnerabilities": []})

    def test_retry_then_success(self):
        state = {"calls": 0}

        def flaky(url, params, key):
            state["calls"] += 1
            if state["calls"] < 3:
                raise urllib.error.URLError("temporary")
            return SAMPLE_RESPONSE

        with mock.patch("whitehat_mcp.cve_intelligence.time.sleep"):
            result = cve.lookup_cve("CVE-2021-44228", fetcher=flaky)
        self.assertEqual(state["calls"], 3)
        self.assertEqual(result["id"], "CVE-2021-44228")

    def test_match_product_never_confirms(self):
        self.assertEqual(cve.match_product("Apache Log4j 2.14.1 JNDI", "log4j", "2.14.1"), "possible")
        self.assertEqual(cve.match_product("Apache Log4j 2.14.1 JNDI", "log4j", "2.17.0"), "possible")
        self.assertEqual(cve.match_product("Apache Log4j 2.14.1 JNDI", "nginx"), "no_match")
