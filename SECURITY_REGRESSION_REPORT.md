# Security regression report — branch `security-fix-1.1.0`

This report records the regression evidence for the remediation of the ten hard-security findings.
Per-finding root-cause analysis lives in `SECURITY_REMEDIATION_REPORT.md`; the external script output
lives in `HARD_TEST_RESULTS.md`.

## What runs

| Suite | Command | Tests | Result |
|-------|---------|-------|--------|
| Project unit/integration suite | `.venv/bin/python -m unittest discover -s tests` | 152 | OK |
| New hard-security regression suite | `.venv/bin/python -m unittest tests.test_security_regressions` | 31 | OK |
| External hard-security script | `.venv/bin/python ~/Projects/whitehat-mcp-hardtest/hard_security_test.py` | 38 checks | 38 PASS / 0 FAIL |
| Lint (CI rules) | `ruff check --select E9,F63,F7,F82 whitehat_mcp tests` | — | All checks passed |

Environment: Python 3.14.8 on Linux x86_64, mcp 1.30.0, local fixtures only.

Suite arithmetic: 121 tests were present on the branch before this work (120 at v1.1.0 plus one test
added in `tests/test_auth.py` for the new empty-token contract); adding
`tests/test_security_regressions.py` (31 tests) gives 152.

## Regression tests by finding

All new tests live in `tests/test_security_regressions.py` and are grouped per finding:

- **Finding 1 (HIGH, worker-thread redirect SSRF)** — `Finding1WorkerThreadRedirectTests`
  - `test_fetch_without_a_validator_fails_closed`
  - `test_worker_thread_fetch_gets_the_validator_explicitly`
  - `test_worker_thread_probe_redirect_to_private_ip_is_blocked`
- **Finding 2 (HIGH, DNS rebinding)** — `Finding2DnsRebindingTests`
  - `test_rebinding_to_loopback_is_blocked_before_connecting`
  - `test_second_dns_answer_cannot_change_the_destination`
- **Finding 3 (MEDIUM, CGNAT)** — `Finding3CgnatClassificationTests`
  - `test_boundaries`, `test_documentation_ranges_are_reserved`, `test_policy_blocks_cgnat_by_default`
- **Finding 4 (MEDIUM, empty-token bypass)** — `Finding4EmptyTokenTests`
  - `test_empty_and_whitespace_tokens_are_rejected`,
    `test_empty_token_cannot_bypass_tool_policy`, `test_invalid_token_is_rejected`,
    `test_local_principal_requires_explicit_opt_in_when_tokens_exist`
- **Finding 5 (MEDIUM, cross-principal job access)** — `Finding5JobOwnershipTests`
  - `test_owner_and_admin_can_access`,
    `test_other_principal_cannot_list_read_cancel_or_export`,
    `test_unauthenticated_callers_get_no_job_data`
- **Finding 6 (LOW, one-character tokens)** — `Finding6TokenConfigurationTests`
  - `test_list_previous_still_supports_rotation`, `test_non_list_previous_types_are_rejected`,
    `test_short_previous_tokens_are_never_accepted`, `test_string_previous_is_rejected`
- **Finding 7 (LOW, recovery path traversal)** — `Finding7RecoveryTraversalTests`
  - `test_absolute_and_nested_ids_are_rejected`, `test_submit_rejects_invalid_job_id`,
    `test_symlinked_metadata_is_ignored`, `test_traversal_id_is_not_written_outside`,
    `test_valid_persisted_jobs_are_recovered`
- **Finding 8 (LOW, authorization gates)** — `Finding8AuthorizationGateTests`
  - `test_mcp_tools_expose_authorized_parameter`, `test_mcp_wrapper_refuses_without_authorization`,
    `test_tools_refuse_without_authorization`
- **Finding 9 (LOW, output sanitization)** — `Finding9SanitizeTests`
  - `test_bidi_and_invisible_controls_are_stripped`, `test_c1_csi_is_stripped`,
    `test_legitimate_multilingual_text_is_preserved`
- **Finding 10 (LOW, dashboard Host header)** — `Finding10DashboardHostTests`
  - `test_foreign_host_is_rejected_and_data_is_not_leaked`

## Changes to existing tests

- `tests/test_auth.py`: `test_local_principal_without_token` now calls `resolve_principal(None)` and
  clears `WHITEHAT_TOKENS`, and a new `test_explicit_empty_token_is_rejected` asserts the finding-4
  contract. No test was deleted or weakened; the two changed assertions encode the intended new
  behaviour.

## Verification notes

- No external network target is contacted: every SSRF/DNS/dashboard test uses loopback servers or a
  patched `getaddrinfo`.
- The hard-security script imports `~/Projects/whitehat-mcp`; the fixed package was copied into that
  clone (branch `security-fix-1.1.0`, uncommitted) before the final run so the run exercised the
  remediated source.
- Cross-version runs (Python 3.10 and 3.12) are configured in `.github/workflows/ci.yml` and will run
  once the branch is pushed.
