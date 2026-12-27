# Test Results

Date: 2026-12-28 · Environment: Kali Linux, Python 3.14.8, mcp 1.30.0.

Command: `.venv/bin/python -m unittest discover -v`

Result: **61 tests — OK (0 failures, 0 errors)**, ~27 s.

| Suite | Tests | Result | Notes |
| --- | --- | --- | --- |
| test_report | 8 | Passed | scoring, grades, dedupe, intelligence fields, report comparison |
| test_policy | 13 | Passed | default-deny, localhost/private blocking, allowlist wildcard & CIDR, SSRF, DNS rebinding mixed answers, unresolvable host, env parsing |
| test_sanitize | 5 | Passed | ANSI/control stripping, truncation, prompt-injection kept as data, field cleaning |
| test_scan_manager | 6 | Passed | completion, persistence, failure, cancellation, list/status, recovery |
| test_reporting | 6 | Passed | Markdown sections, HTML escaping, SARIF 2.1.0, JSON, format dispatch |
| test_plan | 3 | Passed | web plan with rationale, deep flag, missing tools list |
| test_parsers | 4 | Passed | nmap XML, nuclei JSONL, ffuf (ANSI), sqlmap |
| test_tools | 13 | Passed | authorization gate (6 tools), injection rejection, invalid target rejection, live web_audit/fingerprint/nmap/ffuf/searchsploit, mocked nikto/sqlmap, full_audit merge, crash reporting |
| test_server | 1 | Passed | MCP stdio handshake, 18 tool names, environment_check call |

Live tool tests skip cleanly when the external binary is absent (e.g. on GitHub-hosted runners without nmap/nikto).

## Not executed / limitations

- **nuclei** is installed on this machine but crashes with `SIGILL` (CPU instruction set). `vuln_scan` and the `full_audit` entry report the error instead of claiming success; no nuclei test is marked passed.
- **nikto** was executed live against the local fixture (findings produced) during the earlier manual run; the automated suite mocks its output to keep the test suite fast.
- No test touches any public host. All live tests use 127.0.0.1 fixtures.
