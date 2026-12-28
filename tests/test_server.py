import json
import subprocess
import sys
import unittest

EXPECTED_TOOLS = {
    "full_audit",
    "web_audit",
    "port_scan",
    "vuln_scan",
    "web_server_scan",
    "fingerprint",
    "content_discovery",
    "subdomain_enum",
    "exploit_search",
    "sql_injection_scan",
    "environment_check",
    "scope_policy",
    "assessment_plan",
    "scan_start",
    "scan_status",
    "scan_list",
    "scan_cancel",
    "scan_result",
    "export_report",
    "principal_info",
    "cve_lookup",
}


class ServerSmokeTests(unittest.TestCase):
    def test_server_lists_tools_and_runs_environment_check(self):
        proc = subprocess.Popen(
            [sys.executable, "-m", "whitehat_mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def send(message):
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()

        def recv():
            line = proc.stdout.readline()
            if not line:
                raise AssertionError("server closed stdout: " + proc.stderr.read())
            return json.loads(line)

        try:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "whitehat-mcp-tests", "version": "0.1"},
                    },
                }
            )
            initialize = recv()
            self.assertEqual(initialize["result"]["serverInfo"]["name"], "whitehat-mcp")

            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tools_list = recv()
            names = {tool["name"] for tool in tools_list["result"]["tools"]}
            self.assertEqual(names, EXPECTED_TOOLS)

            send(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "environment_check", "arguments": {}},
                }
            )
            call = recv()
            payload = json.loads(call["result"]["content"][0]["text"])
            self.assertIn("nmap", payload["tools"])
            self.assertIn("version", payload)
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)
