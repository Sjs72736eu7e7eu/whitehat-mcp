# Remaining Issues and Limitations

| # | Area | Issue | Impact | Status |
| --- | --- | --- | --- | --- |
| 1 | AuthN for remote MCP | Server is stdio-only; no authentication layer for remote transports | Low (no remote transport exists) | Not implemented (documented) |
| 2 | Per-user / per-agent authorization | No user identity; policy is process-wide via environment | Medium for multi-user deployments | Not implemented |
| 3 | DNS TOCTOU | Policy resolves and validates the host before running tools; the external tool resolves again itself | A malicious DNS server could rebind between check and execution | Known limitation |
| 4 | nuclei | Binary crashes on CPUs without the required instruction set; templates must be installed | Tool marked error in report | Externally limited; reported honestly |
| 5 | CVSS | `cvss` field exists but no automatic scoring from CVSS vectors | Low | Not implemented |
| 6 | CVE enrichment | No external CVE database lookup | Low | Not implemented |
| 7 | PDF export | Not implemented (JSON/Markdown/HTML/SARIF only) | Low | Not implemented |
| 8 | Dashboard | No HTTP dashboard; architecture is stdio MCP | Low | Not implemented |
| 9 | Resource limits | Per-subprocess timeouts only; no cgroups/CPU/memory quotas | Medium | Partial |
| 10 | Wordlist path | `content_discovery` accepts any readable wordlist path | Low (local user's own file) | Accepted |
| 11 | Vendored `webaudit` | Contains unused CLI modules | None | Kept for compatibility |
| 12 | Historical comparison via MCP | `compare_reports` exists in Python API but is not exposed as MCP tool | Low | Partial |
