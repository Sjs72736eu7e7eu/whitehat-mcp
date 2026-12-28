# v1.1.0 Implementation Report

Branch: `develop-1.1.0` (from `7257399`, tag `backup-v1.0.0`).

## New modules (whitehat_mcp/)

| Module | Purpose |
| --- | --- |
| `dns_security.py` | canonical IPv4/IPv6 handling, IPv4-mapped IPv6 normalization, range classification, centralized resolution, JSONL DNS decision log |
| `resource_limits.py` | env-driven rlimits (CPU, memory, nofile, nproc) via preexec_fn, output truncation, cgroup v2 detection, isolation status |
| `file_safety.py` | canonical path validation for wordlists (read) and report export (write), symlink refusal |
| `audit_log.py` | JSONL audit log |
| `cve_intelligence.py` | NVD API 2.0 client: cache + TTL, rate limiting, retry/backoff, offline mode, CVSS 3.1/4.0 + CWE + references parsing, product match (never “confirmed”) |

## Modified

- `policy.py` — uses dns_security, adds `allowed_ips` and decision logging.
- `auth.py` — constant-time token compare, expiry, revocation, rotation (`rotate_token`), per-principal tools and IPs, validation errors.
- `tools.py` — per-tool principal permission check, rlimits preexec + output truncation, wordlist validation, redirect validation context, audit logging.
- `webaudit/fetch.py` — redirect destination validation with the active scope policy (URL_VALIDATOR context variable).
- `scan_manager.py` — per-principal quota (`WHITEHAT_MAX_PER_PRINCIPAL`), concurrent save race fixed, atomic temp files.
- `report.py` — `rejected` verification status, `asset`, `detected_at`.
- `server.py` — `cve_lookup` tool, isolation info in `environment_check`, export path validation.
- `__init__.py`, `pyproject.toml` — version 1.1.0.
- CI workflow — matrix Python, baseline tests, compile, ruff syntax lint, secret scan.

## New tests

`test_dns_security.py` (12), `test_resource_limits.py` (7), `test_cve_intelligence.py` (8), `test_auth_hardening.py` (7), `test_file_safety.py` (8), `test_audit_log.py` (1), plus 2 added to `test_report.py`.
