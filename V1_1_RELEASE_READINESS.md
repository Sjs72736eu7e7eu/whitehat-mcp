# v1.1.0 Release Readiness

| Acceptance criterion | Status | Evidence |
| --- | --- | --- |
| DNS protections demonstrably enforced | ✅ | test_dns_security 12 tests, decision log |
| TOCTOU limitations resolved or documented | ✅ resolved for HTTP client/redirects; documented for external binaries | V1_1_SECURITY_AUDIT_REPORT |
| Resource limits actually enforced | ✅ partial: rlimits enforced per subprocess; cgroups detected/reported | test_resource_limits |
| Auth and principal isolation tests pass | ✅ | test_auth_hardening, test_auth |
| File-system protections pass | ✅ | test_file_safety |
| CVE intelligence works correctly | ✅ | test_cve_intelligence |
| 1.0.0 functionality operational | ✅ | 120 tests |
| All regression tests pass | ✅ | V1_1_REGRESSION_REPORT |
| CI green | ✅ | GitHub Actions (main, this commit) |
| No unresolved critical security issue | ✅ | V1_1_SECURITY_AUDIT_REPORT |
| Installation works from clean env | ✅ | clone + venv + pip install + tests |
| Claims have supporting evidence | ✅ | test suite + docs |

## Blocked / not implemented

- **M6 remote MCP security** — NOT IMPLEMENTED (stdio transport only; no remote endpoint exposed).
- Automatic CVE enrichment of findings — NOT IMPLEMENTED (CVE lookup is an explicit tool).
- Hard cgroup quota enforcement — PARTIAL (rlimits active; cgroups only where the host delegates).

## Verdict

v1.1.0 is **ready for release** with the above documented limitations.
