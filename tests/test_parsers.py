import unittest

from whitehat_mcp import tools

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
      <port protocol="tcp" portid="6379"><state state="closed"/></port>
    </ports>
  </host>
</nmaprun>"""

NUCLEI_JSONL = (
    '{"template-id":"tech-detect","info":{"name":"Technologies","severity":"info","description":"Some info"},"matched-at":"http://x/","host":"x"}\n'
    '{"template-id":"cve-2024-0001","info":{"name":"Example CVE","severity":"critical","description":["line one","line two"]},"matched-at":"http://x/y"}\n'
    'not json at all\n'
)

FFUF_OUTPUT = (
    "robots.txt               [Status: 200, Size: 51, Words: 7, Lines: 3, Duration: 1ms]\n"
    "\x1b[2Kadmin                    [Status: 403, Size: 279, Words: 20, Lines: 10, Duration: 2ms]\n"
    "login                    [Status: 301, Size: 0, Words: 1, Lines: 1, Duration: 1ms]\n"
    ":: Progress: [10/10] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 :\n"
)

SQLMAP_OUTPUT = """
sqlmap identified the following injection point(s) with a total of 1 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1234=1234
---
"""


class NmapParserTests(unittest.TestCase):
    def test_parses_open_ports_and_severity(self):
        by_id = {f["id"]: f for f in tools._parse_nmap_xml(NMAP_XML)}
        self.assertEqual(set(by_id), {"port-22-tcp", "port-80-tcp", "port-445-tcp"})
        self.assertEqual(by_id["port-22-tcp"]["severity"], "medium")
        self.assertEqual(by_id["port-80-tcp"]["severity"], "info")
        self.assertEqual(by_id["port-445-tcp"]["severity"], "high")
        self.assertIn("OpenSSH 9.6", by_id["port-22-tcp"]["evidence"])
        self.assertEqual(by_id["port-22-tcp"]["tool"], "nmap")
        self.assertTrue(by_id["port-22-tcp"]["url"].endswith(":22"))


class NucleiParserTests(unittest.TestCase):
    def test_parses_jsonl_and_ignores_garbage(self):
        findings = tools._parse_nuclei_jsonl(NUCLEI_JSONL)
        by_id = {f["id"]: f for f in findings}
        self.assertEqual(set(by_id), {"nuclei-tech-detect", "nuclei-cve-2024-0001"})
        cve = by_id["nuclei-cve-2024-0001"]
        self.assertEqual(cve["severity"], "critical")
        self.assertEqual(cve["description"], "line one line two")
        self.assertEqual(cve["tool"], "nuclei")
        self.assertEqual(cve["url"], "http://x/y")


class FfufParserTests(unittest.TestCase):
    def test_parses_status_codes_and_strips_ansi(self):
        findings = tools._parse_ffuf(FFUF_OUTPUT, "http://x")
        by_title = {f["title"]: f for f in findings}
        self.assertEqual(len(findings), 3)
        robots = next(f for f in findings if "robots.txt" in f["title"])
        self.assertEqual(robots["severity"], "medium")
        admin = next(f for f in findings if "admin" in f["title"])
        self.assertEqual(admin["severity"], "low")
        login = next(f for f in findings if "login" in f["title"])
        self.assertEqual(login["severity"], "low")
        self.assertEqual(robots["url"], "http://x/robots.txt")
        for f in findings:
            self.assertNotIn("\x1b", f["title"])


class SqlmapParserTests(unittest.TestCase):
    def test_parses_injection_parameters(self):
        findings = tools._parse_sqlmap(SQLMAP_OUTPUT, "http://x/?id=1")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["id"], "sqlmap-injection-id")
        self.assertIn("boolean-based blind", f["title"] + f["description"] + f["evidence"])

    def test_clean_output_has_no_findings(self):
        self.assertEqual(tools._parse_sqlmap("all tested parameters do not appear to be injectable", "http://x"), [])
