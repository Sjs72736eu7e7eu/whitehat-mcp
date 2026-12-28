# v1.1.0 Security Audit Report

Scope: repository at develop-1.1.0 after all changes; evidence = source + executed test suite.

## Controls verified by tests

| Control | Test evidence |
| --- | --- |
| Centralized DNS resolution and classification | test_dns_security.ClassifyTests, CanonicalIpTests |
| IPv4-mapped IPv6 bypass blocked | test_ipv4_mapped_loopback_is_blocked |
| IPv6 link-local blocked | test_ipv6_link_local_is_blocked |
| Mixed public/private answer blocked | test_mixed_public_private_answer_is_blocked |
| Rebinding / answer change blocked on re-validation | test_dns_answer_change_is_revalidated_on_every_call |
| DNS failure fails closed | test_dns_failure_blocks |
| Redirect destination validated before following | test_redirect_to_blocked_host_is_refused, test_redirect_to_allowed_localhost_is_followed |
| DNS decisions logged | test_decision_log_is_written |
| Per-principal tool permission | test_per_principal_tool_permissions |
| Token expiry/revocation/rotation | TokenHardeningTests |
| Token compare constant-time | auth._secret_matches uses hmac.compare_digest |
| Resource rlimits applied to child processes | test_rlimits_are_enforced_in_subprocess |
| Per-principal scan quota | test_per_principal_quota_is_enforced |
| File path restrictions + symlink refusal | test_file_safety (8 tests) |
| CVE cache, offline, retry | test_cve_intelligence (8 tests) |
| Audit trail | test_log_event_appends_jsonl |
| Prompt injection stays data | test_sanitize.TestPromptInjection |

## Residual risks (documented, not hidden)

- **DNS TOCTOU for external binaries**: nmap/nikto/etc. resolve targets themselves. whitehat-mcp validates every host and every redirect in its own HTTP client, but cannot pin resolution inside third-party binaries.
- **cgroup v2**: detection is implemented; delegation depends on the host.
- **Remote transport**: not implemented; stdio only.
- **CVE enrichment**: NVD lookup is an explicit tool call; automatic finding enrichment is not implemented.
- **No unresolved critical/high finding in the MCP core** was identified during this audit.
