# Remaining Issues and Limitations (v1.0.0)

| # | Area | Issue | Impact | Status |
| --- | --- | --- | --- | --- |
| 1 | Remote MCP transport | Server is stdio-only; no authenticated remote transport | Low (no remote transport exposed) | Accepted |
| 2 | DNS TOCTOU | Policy resolves and validates the host before running tools; external tools resolve again themselves | A malicious DNS server could rebind between check and execution | Known limitation |
| 3 | nuclei | Binary crashes on CPUs without the required instruction set; templates must be installed | Reported as tool error | External limitation |
| 4 | CVE enrichment | No online CVE/NVD enrichment; CVE/CWE fields exist but are not auto-filled | Low | Not implemented |
| 5 | Resource limits | Per-subprocess timeouts; no cgroups/CPU/memory quotas | Medium in hostile multi-tenant use | Partial |
| 6 | Wordlist path | `content_discovery` accepts any readable wordlist path | Low (local user's own file) | Accepted |
| 7 | Vendored `webaudit` | Contains unused CLI modules | None | Kept for compatibility |
| 8 | Per-user identity | Tokens are env-configured secrets, not a user database | Low for local use | Implemented (env-based principals) |

Resolved in 1.0.0: PDF export, local dashboard, per-principal authorization (tokens), CVSS v3.1 base score.
