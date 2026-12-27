# Security Regression Report

All findings from `SECURITY_FINDINGS.md` were re-tested after the upgrade.

| ID | Regression test | Result |
| --- | --- | --- |
| WH-01 | `GateTests.test_active_tools_require_authorization` (6 active tools refuse without authorized=true) | Passed |
| WH-02 | `PolicyTests.test_localhost_blocked_unless_allowed`, `test_private_addresses_blocked_by_default`, `test_dns_resolution_is_validated_for_ssrf`, `test_rebinding_mixed_answer_is_blocked` | Passed |
| WH-03 | `PolicyTests.test_default_deny_without_allowlist`, `test_allowlist_wildcard_and_cidr`, `test_public_ip_allowed_by_cidr` | Passed |
| WH-04 | `SanitizeTests.*` + `FfufParserTests.test_parses_status_codes_and_strips_ansi` | Passed |
| WH-05 | `ScanManagerTests.*` (completion, failure, cancel, recovery) | Passed |
| WH-06 | `ReportTests.test_finding_intelligence_fields` | Passed |
| WH-07 | `ReportingTests.*` | Passed |
| WH-08 | CI workflow added (`.github/workflows/ci.yml`), `SECURITY.md` present | Passed (workflow executed on GitHub after push) |

## Command-injection checks

`GateTests.test_invalid_targets_are_rejected` confirms option injection (`-sV`, `--help`) and shell metacharacters (`; rm -rf /`) are rejected before any subprocess call. All subprocess calls use argument lists without a shell.
