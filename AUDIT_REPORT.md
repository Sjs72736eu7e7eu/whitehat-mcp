# Repository Audit — whitehat-mcp (pre-upgrade baseline)

Audit date: 2026-12-28 · Baseline commit: `36cb713` (v0.1.0) · Scope: entire repository.

## 1. Repository structure (baseline)

```
whitehat-mcp/
  mcp_server.py                 entry point
  whitehat_mcp/
    __init__.py   __main__.py
    server.py                   11 FastMCP tools
    tools.py                    subprocess wrappers: nmap, nuclei, nikto, whatweb, ffuf,
                                subfinder, sqlmap, searchsploit + built-in web audit
    report.py                   findings, dedupe, score, grade, summarize
    webaudit/                   vendored HTTP checks (headers, cookies, cors, methods, files, tls)
  examples/vuln_demo.py         deliberately vulnerable local fixture
  tests/                        26 tests (report, parsers, live tools, MCP stdio smoke)
```

## 2. MCP tools and implementations (baseline)

| Tool | Implementation | External binary |
| --- | --- | --- |
| `full_audit` | `tools.full_audit` | all of the below |
| `web_audit` | vendored `webaudit` | none (Python urllib) |
| `port_scan` | `tools.port_scan` | nmap |
| `vuln_scan` | `tools.vuln_scan` | nuclei |
| `web_server_scan` | `tools.web_server_scan` | nikto |
| `fingerprint` | `tools.fingerprint` | whatweb |
| `content_discovery` | `tools.content_discovery` | ffuf + dirb wordlist |
| `subdomain_enum` | `tools.subdomain_enum` | subfinder |
| `exploit_search` | `tools.exploit_search` | searchsploit |
| `sql_injection_scan` | `tools.sql_injection_scan` | sqlmap |
| `environment_check` | `tools.tool_status` | — |

## 3. Subprocess execution

- All external tools are executed with `subprocess.run(list_of_args, ...)` — never `shell=True`.
- Per-tool timeouts exist (60–240 s) and are enforced via `subprocess.TimeoutExpired`.
- After the upgrade: the basename of every executed binary is checked with `shutil.which` and arguments are validated before execution.

## 4. Input validation and authorization (baseline findings)

- The only gate was a boolean parameter `authorized=true`. Any caller could set it.
- No target allowlist, no DNS validation, no private-network protection (SSRF), no scope enforcement.
- Validation was limited to a regex in `_safe_arg` that rejected option injection and control characters.

## 5. Network access and target handling

- `webaudit` used `urllib.request` with redirects followed; tool targets were used as-is.
- No protection against the target resolving to internal addresses.

## 6. File handling and temp directories

- Temporary files were created with `tempfile.TemporaryDirectory()` — safe.
- `content_discovery` validates that the wordlist path is a file, but any readable path could be passed (documented limitation).

## 7. Logging and error handling

- Tool failures returned `{"error": "..."}`; a crash (e.g. nuclei SIGILL) was reported. No structured audit log.

## 8. Tests and CI (baseline)

- 26 unit/integration tests, no CI workflow, no security regression tests.

## 9. Dead code / duplication

- `webaudit/cli.py` and `webaudit/__main__.py` are vendored from WebLens and unused inside the MCP server (kept for compatibility; flagged).

## 10. Vulnerabilities found in whitehat-mcp itself (baseline)

| ID | Severity | Finding | Status after upgrade |
| --- | --- | --- | --- |
| WH-01 | High | Boolean `authorized` was the only authorization; no centralized policy | Fixed: `policy.py` default-deny allowlist + auth gate in every tool |
| WH-02 | High | SSRF / internal network scanning possible (no private-IP protection, no DNS validation) | Fixed: resolved IPs validated, loopback/private/link-local/reserved blocked by default |
| WH-03 | Medium | No scope restriction (allowlist) on targets | Fixed: `WHITEHAT_ALLOWED_TARGETS` allowlist with wildcard/CIDR support |
| WH-04 | Medium | Scanner output inserted into findings without sanitization (ANSI/control chars) | Fixed: `sanitize.py` applied to every finding |
| WH-05 | Medium | No job tracking, concurrency limits or cancellation | Fixed: `scan_manager.py` with bounded pool, persistence and cancel |
| WH-06 | Low | Findings had no confidence/verification/CWE/CVE fields | Fixed: extended evidence engine fields |
| WH-07 | Low | No report formats (JSON/Markdown/HTML/SARIF) | Fixed: `reporting.py` |
| WH-08 | Low | No CI or SECURITY.md | Fixed: GitHub Actions workflow and docs added |
