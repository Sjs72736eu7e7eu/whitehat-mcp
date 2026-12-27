# Security Findings — whitehat-mcp

Findings about the product itself, with source evidence from the pre-upgrade audit (commit `36cb713`).

| ID | Severity | Area | Finding | Evidence | Resolution in 0.2.0 |
| --- | --- | --- | --- | --- | --- |
| WH-01 | High | Authorization | Only a caller-supplied boolean `authorized` gated active tools; no central policy, trivially bypassed | `tools._require_authorized` was the only check | `policy.py` default-deny + `validate_request` on every network tool |
| WH-02 | High | SSRF | Any host was accepted, including 127.0.0.1, RFC1918, link-local; no DNS validation | `tools._safe_arg` only validated characters | `ScopePolicy.enforce` resolves DNS and blocks loopback/private/reserved unless explicitly enabled |
| WH-03 | Medium | Scope | No allowlist | — | `WHITEHAT_ALLOWED_TARGETS` with wildcard and CIDR support |
| WH-04 | Medium | Output safety | Raw tool output (ANSI escapes, control chars) flowed into findings | ffuf output contained \x1b[2K | `sanitize.sanitize_finding` in `_result` and `sanitize_text` |
| WH-05 | Medium | Resource control | No concurrency limit, job tracking or cancellation; a caller could spawn many scans | tools ran synchronously per call | `ScanManager` with bounded pool, persistence, cancel |
| WH-06 | Low | Evidence quality | Findings lacked confidence, verification status, CWE/CVE/CVSS | `report.normalize_finding` had 9 fields | Extended schema (19 fields) |
| WH-07 | Low | Reporting | Only raw dict output | — | JSON / Markdown / HTML / SARIF renderers |
| WH-08 | Low | Supply chain / CI | No CI, no security policy | — | `.github/workflows/ci.yml`, `SECURITY.md` |

No command injection was identified: all subprocess calls use argument lists with `shell=False` and option-injection is rejected by `_safe_arg`.
No path traversal was identified in temporary file handling (`tempfile.TemporaryDirectory`).
