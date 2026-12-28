# Changelog

## 1.0.0 — 2026-12-28

### Added
- Per-principal authorization (`auth.py`): `WHITEHAT_TOKENS` maps API tokens to named principals with their own target allowlist and SSRF flags; every tool accepts an optional `token`.
- CVSS v3.1 base-score calculator (`cvss.py`): `normalize_finding` computes `cvss` automatically from a `cvss_vector`.
- Dependency-free PDF report writer (`pdf.py`) and `reporting.render_report_bytes`.
- Read-only local dashboard (`dashboard.py`) with `/health`, `/api/jobs` and an HTML overview; CLI `python -m whitehat_mcp.dashboard`.
- New MCP tools: `export_report` (json/markdown/html/sarif/pdf to disk) and `principal_info`.
- Tests: 76 total (was 61) — CVSS, token auth, PDF, dashboard.

### Changed
- Version 1.0.0.
- `full_audit`, `scan_start` and all scoped tools take an optional `token` for per-principal scope.

## 0.2.0 — 2026-12-28

### Added
- Centralized default-deny security policy (`policy.py`): allowlist, wildcard and CIDR support, DNS resolution validation, SSRF protection for loopback/private/reserved addresses.
- Scan Manager (`scan_manager.py`): job IDs, bounded queue, concurrency limits, cancellation, persistent metadata, recovery of interrupted jobs.
- Extended finding schema: confidence, verification status, CVSS, CWE, CVE, tool version, references, evidence source.
- Report renderers: JSON, Markdown, HTML (escaped), SARIF 2.1.0; report comparison helper.
- Assessment planner (`plan.py`) with per-tool rationale and availability.
- Sanitisation of untrusted output (`sanitize.py`).
- New MCP tools: `scope_policy`, `assessment_plan`, `scan_start`, `scan_status`, `scan_list`, `scan_cancel`, `scan_result`.
- CI workflow, SECURITY.md, CONTRIBUTING.md, INSTALLATION.md, API_REFERENCE.md, audit and release docs.
- Tests: 61 total (was 26) covering SSRF, DNS rebinding, injection rejection, gate, manager, reporting, sanitisation.

### Changed
- Every network-touching tool now enforces the scope policy.
- `full_audit` supports cooperative cancellation.
- `environment_check` also reports the active scope policy.

## 0.1.0 — 2026-12-27

Initial release.
