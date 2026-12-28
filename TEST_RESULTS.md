# Test Results

Date: 2026-12-28 · Environment: Kali Linux, Python 3.14.8, mcp 1.30.0.

Command: `.venv/bin/python -m unittest discover -v`

Result: **76 tests — OK (0 failures, 0 errors)**, ~30 s.

| Suite | Tests | Result | Notes |
| --- | --- | --- | --- |
| test_report | 8 | Passed | scoring, grades, dedupe, intelligence fields, report comparison |
| test_policy | 13 | Passed | default-deny, localhost/private blocking, allowlist wildcard & CIDR, SSRF, DNS rebinding, unresolvable host, env parsing |
| test_auth | 5 | Passed | local principal, per-token policy, unknown token rejected, comma targets, token enforced by tools |
| test_cvss | 4 | Passed | known base scores (9.8 / 6.1 / 0.0), invalid vectors, auto-fill from vector |
| test_sanitize | 5 | Passed | ANSI/control stripping, truncation, prompt-injection kept as data |
| test_scan_manager | 6 | Passed | completion, persistence, failure, cancellation, list/status, recovery |
| test_reporting | 6 | Passed | Markdown sections, HTML escaping, SARIF 2.1.0, JSON, dispatch |
| test_pdf | 3 | Passed | PDF structure, escaping, bytes renderer |
| test_dashboard | 3 | Passed | job loading, HTML escaping, /health //api/jobs // 404 |
| test_plan | 3 | Passed | web plan with rationale, deep flag, missing tools |
| test_parsers | 4 | Passed | nmap XML, nuclei JSONL, ffuf (ANSI), sqlmap |
| test_tools | 13 | Passed | authorization gate, injection rejection, live web_audit/fingerprint/nmap/ffuf/searchsploit, mocked nikto/sqlmap, full_audit merge, crash reporting |
| test_server | 1 | Passed | MCP stdio handshake, 20 tool names, environment_check call |

Live tool tests skip cleanly when the external binary is absent (e.g. on GitHub-hosted runners).

## Not executed / limitations

- **nuclei** is installed on this machine but crashes with `SIGILL` (CPU instruction set). `vuln_scan` and the `full_audit` entry report the error instead of claiming success.
- **nikto** and **sqlmap** are covered via captured-output mocks in the automated suite (real nikto was executed manually against the local fixture earlier).
- No test touches any public host. All live tests use 127.0.0.1 fixtures.
