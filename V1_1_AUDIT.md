# v1.1.0 Pre-Implementation Audit

Audit of v1.0.0 (`7257399`) for the 1.1.0 work items, with source evidence.

| Area | State in 1.0.0 | Risk | 1.1.0 action |
| --- | --- | --- | --- |
| DNS TOCTOU | `policy.ScopePolicy.enforce` resolves the host once and validates it; external tools resolve again independently | Medium | `dns_security.py` centralized layer + re-validation of every redirect; TOCTOU for external binaries documented |
| IPv4-mapped IPv6 | `ipaddress.ip_address("::ffff:127.0.0.1")` classified by `is_private` but not normalized | Medium bypass | `canonical_ip` maps mapped IPv6 to IPv4 before classification |
| Mixed DNS answers | Any single private address blocked (already) | — | kept, covered by tests + decision log |
| Redirects | `urllib` followed redirects without validating the target | High SSRF | `_ValidatingRedirectHandler` calls the scope policy before each redirect |
| Resource limits | Only subprocess timeouts | High | rlimits via `preexec_fn`, output truncation, cgroup v2 detection + status |
| Per-principal quotas | None | Medium | per-principal concurrency cap in `ScanManager` |
| CVE intelligence | None | Low | `cve_intelligence.py` with NVD API, cache, retries, offline mode |
| Token hardening | Static tokens, no expiry/revocation/tool permissions, `dict.get` lookup | Medium | `hmac.compare_digest` comparison, expiry, revocation, rotation window, tool allowlist, IP allowlist |
| File-system tools | wordlist path arbitrary file; `export_report` wrote any path | Medium | canonical paths, symlink rejection, approved directories |
| Findings | detected / tool_confirmed / verified / suspected exists | Low | add `rejected` status, `asset`, `detected_at`, correlation helpers |
| Audit trail | None | Medium | `audit_log.py` JSONL for tool calls and DNS decisions |
| Remote MCP | none | — | NOT IMPLEMENTED, stays stdio-only |
