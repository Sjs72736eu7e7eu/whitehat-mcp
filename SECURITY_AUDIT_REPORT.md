# Security Audit Report — whitehat-mcp 0.2.0

Independent review of the codebase after the security upgrade. Every statement is backed by source code
and by the executed test suite (`TEST_RESULTS.md`).

## 1. Scope

- Repository: whitehat-mcp @ 0.2.0 (working tree tested 2026-12-28).
- Components: `server.py`, `tools.py`, `policy.py`, `sanitize.py`, `report.py`, `scan_manager.py`,
  `reporting.py`, `plan.py`, vendored `webaudit/`, tests, CI.

## 2. What was verified

| Area | Control | Evidence |
| --- | --- | --- |
| Authorization | Active tools refuse without `authorized=true` | `test_active_tools_require_authorization` |
| Scope | Default-deny, allowlist exact/wildcard/CIDR | `test_policy.py` |
| SSRF | Loopback, RFC1918, link-local, reserved blocked; DNS results inspected | `test_dns_resolution_is_validated_for_ssrf`, `test_private_addresses_blocked_by_default` |
| DNS rebinding | A host resolving to a public and a loopback address is rejected | `test_rebinding_mixed_answer_is_blocked` |
| Command injection | Option injection (`-sV`, `--help`) and shell metacharacters rejected; no `shell=True` | `test_invalid_targets_are_rejected`, source review of `tools._run` |
| Output safety | ANSI/control chars stripped from all findings | `test_sanitize.py`, `test_parses_status_codes_and_strips_ansi` |
| Concurrency | Bounded pool, cancellation, recovery | `test_scan_manager.py` |
| Reporting safety | HTML output escaped | `test_html_is_escaped_and_complete` |
| Protocol | MCP stdio initialize / tools/list / tools/call | `test_server.py` |

## 3. Findings

No open critical or high issues were found in the upgraded code. All eight baseline findings
(WH-01 … WH-08, see `SECURITY_FINDINGS.md`) are fixed and covered by regression tests.

Residual risks are documented in `REMAINING_ISSUES.md`:

- DNS TOCTOU between policy check and tool execution (medium, accepted limitation).
- No authentication / per-user authorization for remote MCP transports (stdio only today).
- No hard CPU/memory quotas beyond subprocess timeouts.

## 4. Not tested

- nuclei (binary crashes with SIGILL on this CPU).
- Any public target (intentionally out of scope).
- PDF and dashboard (not implemented).

## 5. Verdict

Security posture of the MCP core is acceptable for a pre-1.0 release (v0.2.0). Not yet sufficient for a
1.0 claim because remote authentication and per-user authorization are unimplemented.
