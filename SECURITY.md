# Security Policy

## Reporting a vulnerability

Report security issues privately to the maintainer through GitHub's "Report a vulnerability" feature
(Security → Advisories → Report a vulnerability). Do not open a public issue for unresolved vulnerabilities.

## Security model

- The server is **stdio-only** and intended to run locally under the calling user's account.
- Every network-touching MCP tool (`full_audit`, `web_audit`, `port_scan`, `vuln_scan`,
  `web_server_scan`, `fingerprint`, `content_discovery`, `subdomain_enum`, `sql_injection_scan`,
  `scan_start`) requires `authorized=true` at the MCP server boundary **and** a target that passes the
  scope policy (`WHITEHAT_ALLOWED_TARGETS`, `WHITEHAT_ALLOW_PRIVATE`, `WHITEHAT_ALLOW_LOCALHOST`).
  The Python helpers in `whitehat_mcp.tools` accept an `authorized` flag that defaults to `True` so that
  trusted in-process callers (`full_audit`, managed scan jobs) can compose; they still enforce the
  scope policy and the token permissions. Use the MCP server, not the Python helpers, as an
  authorization boundary.
- Default-deny: with no allowlist configured, no target passes.
- Findings are sanitized; external tool output is treated as untrusted data.

## Authorization behaviour (per principal)

`WHITEHAT_TOKENS` maps API tokens to principals, each with its own target allowlist, IP allowlist,
`allow_private`, `allow_localhost`, allowed tools, optional `quotas`, `expires_at`, `revoked`,
`previous` (rotation) and `admin`.

- A token is accepted only when it matches a configured token or one of its `previous` entries,
  is not revoked and is not expired. Tokens shorter than 6 characters are never accepted.
- `previous` must be a list of strings. A string value is rejected as a configuration error instead of
  being iterated into one-character tokens.
- An explicitly empty or whitespace-only token is always rejected. It never falls back to the local
  principal.
- When `WHITEHAT_TOKENS` is configured, calls without a token are rejected unless
  `WHITEHAT_ALLOW_LOCAL=1` explicitly enables the local principal (single-user stdio mode). When
  `WHITEHAT_TOKENS` is empty the server runs in single-user local mode with the environment policy.
- Principal `admin: true` is the only way to act across principals; it is also the only way to list
  jobs, read results, cancel a job or export a report that belongs to another principal.

## Network safety

- Targets are resolved once by the centralized DNS layer. Every address is classified against
  explicit tables (loopback, link-local, multicast, unspecified, RFC 6598 CGNAT `100.64.0.0/10`,
  private, reserved/documentation ranges) and must be inside the allowlist. `100.64.0.0/10` is never
  treated as global.
- The HTTP client connects only to the exact addresses that the scope policy approved. A second DNS
  answer cannot move the connection elsewhere (no DNS rebinding), TLS still verifies the hostname of
  the URL while connecting to the pinned address, and IPv4/IPv6 are both supported.
- Every redirect hop is re-authorized by the same policy before it is followed. The validator is
  passed to worker threads as an explicit argument, so redirect validation cannot be lost when a
  check runs on a thread pool, and a request without a validation context fails closed.
- The TLS check pins its socket to the validated address as well.

## Jobs, files and the dashboard

- Managed jobs are bound to the principal that created them. `scan_list`, `scan_status`,
  `scan_result`, `scan_cancel` and `export_report` require the owning principal's token (or an admin
  token) and return the same "job not found" error for missing and foreign jobs.
- Job ids must match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`. Recovered metadata that is a symlink, lives
  outside the scan directory, is malformed or carries an invalid id is ignored, and recovered jobs
  are never written outside the scan directory.
- Reports are written only to the approved report directories (`WHITEHAT_ALLOWED_REPORT_DIRS`), and
  writes through symlinks are refused.
- All untrusted text is stripped of 7-bit ANSI escapes, 8-bit C1 escapes (including U+009B),
  bidi overrides and isolates (U+202A–U+202E, U+2066–U+2069, U+200E/U+200F, U+061C), invisible
  formatting characters and control characters before it reaches logs, reports or evidence.
- The local dashboard answers only `Host` values whose name is in the loopback allowlist
  (`127.0.0.1`, `localhost`, `::1`; override with `WHITEHAT_DASHBOARD_ALLOWED_HOSTS`). Foreign `Host`
  and `Origin` headers receive `403`, responses carry `Cache-Control: no-store`, and the server still
  binds to `127.0.0.1` by default.

## Scope of authorisation

Only scan systems you own or have written permission to test. The maintainers are not responsible for misuse.
