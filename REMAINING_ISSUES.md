# Remaining Issues and Limitations (v1.1.0)

| # | Area | Issue | Impact | Status |
| --- | --- | --- | --- | --- |
| 1 | Remote MCP transport | Server is stdio-only; no remote transport exposed | Low | NOT IMPLEMENTED (documented in M6) |
| 2 | DNS TOCTOU (external binaries) | whitehat-mcp validates the host and every redirect in its own HTTP client, but nmap/nikto/etc. resolve the target themselves | A malicious DNS server could rebind between check and tool execution | Known limitation; documented |
| 3 | nuclei | Binary crashes with SIGILL on this CPU; templates must be installed | Reported as tool error | External limitation |
| 4 | CVE enrichment | CVE lookup is an explicit MCP tool (`cve_lookup`); automatic enrichment of findings is not implemented | Low | Not implemented |
| 5 | cgroup v2 quotas | rlimits enforced per subprocess; cgroup detection implemented but writes require host delegation (cgroup_writable flag) | Medium on shared hosts | Partial |
| 6 | Output-size limit | Output is truncated after capture (no streaming cap) | Medium for huge tool output | Partial |
| 7 | Vendored `webaudit` | Contains unused CLI modules | None | Kept for compatibility |

Resolved in 1.1.0: IPv4-mapped IPv6 bypass, redirect SSRF validation, DNS decision log, token hardening
(expiry/revocation/rotation/tool permissions/IP allowlists), file path restrictions, CVE NVD client, per-principal quotas, audit log.
