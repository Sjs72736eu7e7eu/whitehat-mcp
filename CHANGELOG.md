# Changelog

## 1.1.1 — unreleased (branch security-fix-1.1.0)

Remediation of the ten findings of the independent hard security assessment. Details:
`SECURITY_REMEDIATION_REPORT.md`, `SECURITY_REGRESSION_REPORT.md`, `HARD_TEST_RESULTS.md`.

### Fixed
- SSRF: redirect validation is passed to worker threads explicitly and no longer relies on a ContextVar; a fetch without a validation context fails closed (HIGH).
- SSRF: HTTP client pins the socket to the address that the scope policy validated, keeping TLS hostname verification and SNI; no second DNS lookup (HIGH).
- Scope: RFC 6598 CGNAT `100.64.0.0/10` and other special-purpose ranges are classified explicitly and blocked by default (MEDIUM).
- Auth: an empty or whitespace token is rejected instead of becoming the local principal; when `WHITEHAT_TOKENS` is set, a missing token requires `WHITEHAT_ALLOW_LOCAL=1` (MEDIUM).
- Jobs: `scan_list`, `scan_status`, `scan_result`, `scan_cancel` and `export_report` enforce job ownership; only admin principals see other principals' jobs (MEDIUM).
- Auth: `previous` token configuration must be a list of strings and tokens must be at least 6 characters (LOW).
- Jobs: job ids are validated against a strict pattern, recovery ignores symlinks/outside files/invalid ids and never writes outside the scan directory (LOW).
- Gates: `web_audit`, `fingerprint` and `subdomain_enum` expose and enforce `authorized=true`; SECURITY.md now matches the real behaviour (LOW).
- Sanitizer: 8-bit C1 escapes (U+009B), bidi overrides and invisible formatting characters are stripped (LOW).
- Dashboard: foreign `Host`/`Origin` headers are rejected with 403 (LOW).

## 1.1.0 — 2026-12-28

### Added
- `dns_security.py`: centralized DNS resolution, IPv4/IPv6 + IPv4-mapped IPv6 normalization, range classification, JSONL DNS decision log, re-validation on every call and on every redirect.
- `resource_limits.py`: rlimits for subprocesses (CPU, memory, nofile, nproc), output truncation, cgroup v2 detection, isolation status.
- `file_safety.py`: approved-directory validation for wordlists and report export, symlink refusal.
- `audit_log.py`: JSONL audit trail.
- `cve_intelligence.py` + `cve_lookup` MCP tool: NVD API 2.0 with cache/TTL, rate limit, retries, offline mode, CVSS 3.1/4.0, CWE, references.
- Auth hardening: token expiry, revocation, rotation, per-principal tool permissions and IP allowlists, constant-time comparison.
- Per-principal scan quota in `ScanManager`; atomic job persistence.
- Finding fields `asset`, `detected_at`, status `rejected`.
- 44 new tests (120 total).

### Fixed
- Concurrent temp-file race when persisting scan job metadata.
- IPv4-mapped IPv6 addresses are normalized before classification.
- Redirect destinations are validated before being followed.

## 1.0.0 — 2026-12-28
(see previous entries: per-principal auth, CVSS, PDF, dashboard, export)

## 0.2.0 — 2026-12-28
(security core, scan manager, findings engine, reporting, planner)

## 0.1.0 — 2026-12-27
Initial release.
