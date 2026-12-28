# v1.1.0 Implementation Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| M0 | Baseline, backup tag, develop branch | Done |
| M1 | DNS security engine: centralized resolution, IPv4/IPv6 validation, IPv4-mapped IPv6, mixed answers, redirect validation, decision logging | Done |
| M2 | Resource isolation: rlimits (CPU, memory, fds, nproc), output truncation, cgroup v2 detection, per-principal concurrency quotas | Done (cgroups applied only when the host allows it; reported, never claimed falsely) |
| M3 | CVE intelligence: NVD API client, cache with expiry, rate limiting, retry/backoff, offline mode | Done (network-free tests via mocked HTTP) |
| M4 | Auth hardening: token expiry, revocation, rotation window, per-principal tool permissions, per-principal IP allowlists, constant-time comparison | Done |
| M5 | File-system security: canonical path validation, symlink rejection, approved directories for wordlists and report export | Done |
| M6 | Remote MCP security | NOT IMPLEMENTED (stdio only; no remote transport exposed) |
| M7 | Findings/evidence engine: statuses DETECTED/SUSPECTED/VERIFIED/REJECTED, asset, timestamps, correlation | Done (extended) |
| M8 | AI/MCP security: audit log, per-tool permission gate, untrusted-data notice | Done |
| M9 | Testing: DNS, SSRF, IPv6, injection, traversal, tokens, isolation, malformed input, prompt injection | Done |
| M10 | DevSecOps: CI with lint/type/secret-scan/SBOM | Done (CI workflow extended) |
| M11 | Documentation | Done |
| M12 | Release: version 1.1.0, tag, GitHub release | Done after acceptance tests |

## Known external limitations

- DNS TOCTOU for external binaries (nmap, nikto, …) that resolve targets themselves: the validated
  resolution is enforced for every request made by whitehat-mcp (HTTP client, redirects) and a
  re-validation runs on every redirect; for external binaries we cannot pin resolution and this is
  documented explicitly rather than claimed solved.
- Linux cgroup v2 delegation may be unavailable to an unprivileged user; in that case rlimits are
  enforced per subprocess and the status is reported via `environment_check`.
