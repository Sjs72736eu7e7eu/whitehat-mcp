# Implementation Roadmap

| Milestone | Scope | Status (2026-12-28) |
| --- | --- | --- |
| M1 | Repository audit and architecture | **Done** — `AUDIT_REPORT.md`, `ARCHITECTURE.md`, `SECURITY_FINDINGS.md` |
| M2 | Security core, authorization, scope enforcement | **Done** — `policy.py` (allowlist, wildcard, CIDR, DNS resolution, SSRF blocking), gate in every tool, tests |
| M3 | Scan Manager and resource controls | **Done** — `scan_manager.py` (queue, bounded concurrency, cancellation, persistence, recovery) |
| M4 | Security tool integration | **Done** — existing nmap/nuclei/nikto/whatweb/ffuf/subfinder/sqlmap/searchsploit wrappers audited and made scope-aware |
| M5 | Evidence and vulnerability intelligence | **Partial/Done** — extended finding schema, sanitization, dedupe, compare; CVSS autocalc not implemented |
| M6 | AI agent integration | **Partial** — deterministic planner with rationale, untrusted-data notice; no LLM client inside the server |
| M7 | Reporting | **Done** — JSON / Markdown / HTML / SARIF; PDF not implemented; no dashboard |
| M8 | Testing and independent review | **Done** — 61 tests passing including SSRF, rebinding, injection, gate, manager, reporting, prompt-injection data tests |
| M9 | Documentation and release preparation | **Done** — docs, CI, release readiness report; GitHub release/tag not created yet |

## Remaining gaps

- Authentication for remote MCP transports (server is stdio-only; a remote transport would need an auth layer first).
- PDF report export.
- CVSS computation from vectors and CVE enrichment (requires external data source).
- TOCTOU between policy DNS check and tool-executed DNS resolution (see `REMAINING_ISSUES.md`).
