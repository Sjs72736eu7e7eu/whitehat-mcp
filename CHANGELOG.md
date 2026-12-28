# Changelog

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
