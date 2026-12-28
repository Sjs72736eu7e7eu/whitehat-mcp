# v1.1.0 Test Results

Date: 2026-12-28 · Environment: Kali Linux, Python 3.14.8, mcp 1.30.0.
Command: `.venv/bin/python -m unittest discover`

Result: **Ran 120 tests — OK (0 failures, 0 errors)** (~57 s).

| Suite | Tests | Result | Coverage |
| --- | --- | --- | --- |
| test_dns_security | 12 | Passed | IPv4-mapped IPv6, IPv6 link-local, mixed answers, DNS answer change, DNS failure, IP allowlist, decision log, redirect to blocked host, redirect to allowed localhost |
| test_policy | 13 | Passed | default-deny, localhost/private blocking, wildcard/CIDR, SSRF, rebinding, env parsing |
| test_auth / test_auth_hardening | 12 | Passed | expiry, revocation, invalid config, rotation, per-tool permissions, IP allowlist |
| test_resource_limits | 7 | Passed | env limits, preexec callable, truncation, isolation status, real rlimit subprocess, per-principal quota |
| test_cve_intelligence | 8 | Passed | NVD parse (CVSS 3.1/4.0, CWE, references), cache, offline, invalid id, empty response, retry, match |
| test_file_safety | 8 | Passed | allowed dir, outside dir, symlink escape, directory, missing file, write path, symlink write |
| test_audit_log | 1 | Passed | JSONL audit event |
| test_report | 10 | Passed | scoring, grades, dedupe, intelligence fields, comparison, asset/timestamp/rejected |
| test_cvss | 4 | Passed | v3.1 base score |
| test_sanitize | 5 | Passed | ANSI/control/truncation |
| test_scan_manager | 6 | Passed | completion, persistence, failure, cancellation, list/status, recovery |
| test_reporting | 6 | Passed | Markdown, HTML escaping, SARIF, JSON |
| test_pdf | 3 | Passed | PDF structure, escaping |
| test_dashboard | 3 | Passed | load jobs, escaping, endpoints |
| test_plan | 3 | Passed | planner |
| test_parsers | 4 | Passed | nmap, nuclei, ffuf, sqlmap |
| test_tools | 13 | Passed | gates, injection rejection, live local tools, mocked, full_audit merge, crash reporting |
| test_server | 1 | Passed | MCP stdio handshake, 21 tool names |

## Skipped / not executed

- nuclei (SIGILL on this CPU) — reported as error by tools; not marked as passed.
- External binaries on GitHub-hosted runners are absent: those live tests skip automatically.
- No remote/public target was scanned. All fixtures are loopback only.
