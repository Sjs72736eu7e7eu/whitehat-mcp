import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import TestServer, make_handler
from whitehat_mcp import tools
from whitehat_mcp.report import normalize_finding

DEMO_ROUTES = {
    "/": (
        200,
        [("Content-Type", "text/html; charset=utf-8"), ("Set-Cookie", "sessionid=demo; Path=/")],
        "<html><body>Login</body></html>",
    ),
    "/.git/config": (200, [("Content-Type", "text/plain")], "[core]\n\tbare = false\n"),
    "/.env": (200, [("Content-Type", "text/plain")], "SECRET_KEY=abc\n"),
    "/robots.txt": (200, [("Content-Type", "text/plain")], "User-agent: *\nDisallow: /admin/\n"),
}


SCOPE_ENV = {
    "WHITEHAT_ALLOW_LOCALHOST": "1",
    "WHITEHAT_ALLOW_PRIVATE": "1",
    "WHITEHAT_ALLOWED_TARGETS": "127.0.0.1,localhost,example.com",
}


class ScopeEnvMixin:
    def setUp(self):
        self._old_env = {key: os.environ.get(key) for key in SCOPE_ENV}
        os.environ.update(SCOPE_ENV)

    def tearDown(self):
        for key, value in self._old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class GateTests(ScopeEnvMixin, unittest.TestCase):
    def test_active_tools_require_authorization(self):
        with self.assertRaises(tools.AuthorizationError):
            tools.port_scan("127.0.0.1", authorized=False)
        with self.assertRaises(tools.AuthorizationError):
            tools.vuln_scan("http://example.com", authorized=False)
        with self.assertRaises(tools.AuthorizationError):
            tools.web_server_scan("http://example.com", authorized=False)
        with self.assertRaises(tools.AuthorizationError):
            tools.content_discovery("http://example.com", authorized=False)
        with self.assertRaises(tools.AuthorizationError):
            tools.sql_injection_scan("http://example.com/?id=1", authorized=False)
        with self.assertRaises(tools.AuthorizationError):
            tools.full_audit("http://example.com", authorized=False)

    def test_invalid_targets_are_rejected(self):
        with self.assertRaises(ValueError):
            tools.port_scan("-sV", authorized=True)
        with self.assertRaises(ValueError):
            tools.exploit_search("--help")
        with self.assertRaises(ValueError):
            tools.vuln_scan("http://example.com; rm -rf /", authorized=True)


class LiveToolTests(ScopeEnvMixin, unittest.TestCase):
    def test_web_audit_finds_demo_vulnerabilities(self):
        with TestServer(make_handler(DEMO_ROUTES)) as server:
            result = tools.web_audit(server.url)
        self.assertIsNone(result["error"])
        ids = {f["id"] for f in result["findings"]}
        self.assertIn("exposed-git-config", ids)
        self.assertIn("exposed-env-file", ids)
        self.assertIn("missing-csp", ids)
        self.assertIn("cookie-missing-flags", ids)
        self.assertTrue(all(f["tool"] == "web_audit" for f in result["findings"]))

    def test_web_audit_unreachable_target_returns_error(self):
        result = tools.web_audit("http://127.0.0.1:1", timeout=1)
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["findings"], [])

    @unittest.skipUnless(shutil.which("whatweb"), "whatweb is required")
    def test_fingerprint_identifies_server_banner(self):
        handler = make_handler(DEMO_ROUTES, server_banner="DemoServer/1.2.3")
        with TestServer(handler) as server:
            result = tools.fingerprint(server.url)
        self.assertIsNone(result["error"])
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["id"], "fingerprint")
        self.assertEqual(finding["severity"], "info")
        self.assertIn("DemoServer/1.2.3", finding["evidence"])

    @unittest.skipUnless(shutil.which("nmap"), "nmap is required")
    def test_port_scan_finds_the_listening_port(self):
        with TestServer(make_handler(DEMO_ROUTES)) as server:
            result = tools.port_scan(f"http://127.0.0.1:{server.port}", authorized=True, ports=str(server.port))
        self.assertIsNone(result["error"])
        ids = {f["id"] for f in result["findings"]}
        self.assertIn(f"port-{server.port}-tcp", ids)

    @unittest.skipUnless(shutil.which("ffuf"), "ffuf is required")
    def test_content_discovery_finds_robots_txt(self):
        with tempfile.TemporaryDirectory() as tmp:
            wordlist = Path(tmp) / "words.txt"
            wordlist.write_text("robots.txt\nsurely-missing-xyz\n", encoding="utf-8")
            env = {**SCOPE_ENV, "WHITEHAT_ALLOWED_WORDLIST_DIRS": tmp}
            with mock.patch.dict(os.environ, env, clear=False):
                with TestServer(make_handler(DEMO_ROUTES)) as server:
                    result = tools.content_discovery(server.url, authorized=True, wordlist=str(wordlist))
        self.assertIsNone(result["error"])
        self.assertTrue(any("robots.txt" in f["title"] for f in result["findings"]))

    @unittest.skipUnless(shutil.which("searchsploit"), "searchsploit is required")
    def test_exploit_search_returns_informational_findings(self):
        result = tools.exploit_search("apache")
        self.assertIsNone(result["error"])
        self.assertTrue(result["findings"])
        self.assertTrue(all(f["severity"] == "info" and f["tool"] == "searchsploit" for f in result["findings"]))

    def test_content_discovery_rejects_missing_wordlist(self):
        result = tools.content_discovery("http://127.0.0.1:1", authorized=True, wordlist="/no/such/wordlist.txt")
        self.assertIn("file not found", result["error"])

    def test_tool_status_lists_tools(self):
        status = tools.tool_status()
        self.assertIn("nmap", status)
        self.assertIn("nuclei", status)
        self.assertTrue(all(isinstance(v, bool) for v in status.values()))


class MockedToolTests(ScopeEnvMixin, unittest.TestCase):
    NIKTO_DATA = [
        {
            "vulnerabilities": [
                {"id": "000029", "method": "GET", "msg": "Cookie sessionid created without the httponly flag.", "url": "/"},
                {"id": "000999", "method": "GET", "msg": "SQL injection found in /search.", "url": "/search"},
            ]
        }
    ]

    def test_nikto_findings_are_parsed_and_classified(self):
        def fake_run(cmd, timeout=120):
            out = cmd[cmd.index("-output") + 1]
            Path(out).write_text(json.dumps(self.NIKTO_DATA), encoding="utf-8")
            return "", None

        with mock.patch.object(tools, "_run", side_effect=fake_run):
            result = tools.web_server_scan("http://example.com", authorized=True)
        self.assertIsNone(result["error"])
        by_id = {f["id"]: f for f in result["findings"]}
        self.assertEqual(by_id["nikto-000029"]["severity"], "low")
        self.assertEqual(by_id["nikto-000999"]["severity"], "high")
        self.assertEqual(by_id["nikto-000029"]["url"], "http://example.com/")

    def test_nikto_timeout_is_reported(self):
        with mock.patch.object(tools, "_run", return_value=("", "nikto timed out after 180s")):
            result = tools.web_server_scan("http://example.com", authorized=True)
        self.assertEqual(result["error"], "nikto timed out after 180s")
        self.assertEqual(result["findings"], [])

    def test_sqlmap_output_produces_critical_finding(self):
        output = (
            "Parameter: id (GET)\n"
            "    Type: boolean-based blind\n"
            "    Title: AND boolean-based blind\n"
        )
        with mock.patch.object(tools, "_run", return_value=(output, None)):
            result = tools.sql_injection_scan("http://example.com/?id=1", authorized=True)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["severity"], "critical")

    def test_full_audit_merges_and_summarizes(self):
        handler = make_handler(DEMO_ROUTES, server_banner="DemoServer/1.2.3")
        with TestServer(handler) as server:
            port_result = tools._result(
                "port_scan",
                server.url,
                [normalize_finding(fid="port-80-tcp", title="Open port 80/tcp", severity="info", url=server.url, tool="nmap")],
            )
            with (
                mock.patch.object(tools, "port_scan", return_value=port_result),
                mock.patch.object(tools, "vuln_scan", return_value=tools._result("vuln_scan", server.url, [], "nuclei is not installed")),
                mock.patch.object(tools, "web_server_scan", return_value=tools._result("web_server_scan", server.url, [], None)),
            ):
                report = tools.full_audit(server.url, authorized=True)

        ids = {f["id"] for f in report["findings"]}
        self.assertIn("exposed-git-config", ids)
        self.assertIn("port-80-tcp", ids)
        self.assertEqual(report["tools"]["vuln_scan"], "nuclei is not installed")
        self.assertEqual(report["tools"]["port_scan"], "ok")
        self.assertEqual(report["tools"]["web_audit"], "ok")
        self.assertEqual(report["counts"]["critical"], 2)
        self.assertLess(report["score"], 60)
        self.assertIn(report["grade"], {"E", "F"})

    def test_full_audit_reports_crashing_check_in_tools(self):
        handler = make_handler(DEMO_ROUTES)

        def explode(*args, **kwargs):
            raise RuntimeError("boom")

        with TestServer(handler) as server:
            with (
                mock.patch.object(tools, "port_scan", side_effect=explode),
                mock.patch.object(tools, "vuln_scan", return_value=tools._result("vuln_scan", server.url, [], None)),
                mock.patch.object(tools, "web_server_scan", return_value=tools._result("web_server_scan", server.url, [], None)),
                mock.patch.object(tools, "fingerprint", return_value=tools._result("fingerprint", server.url, [], None)),
            ):
                report = tools.full_audit(server.url, authorized=True)
        self.assertIn("RuntimeError: boom", report["tools"]["port_scan"])
        self.assertTrue(report["findings"])
