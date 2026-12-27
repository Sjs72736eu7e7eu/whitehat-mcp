# Security Policy

## Reporting a vulnerability

Report security issues privately to the maintainer through GitHub's "Report a vulnerability" feature
(Security → Advisories → Report a vulnerability). Do not open a public issue for unresolved vulnerabilities.

## Security model

- The server is **stdio-only** and intended to run locally under the calling user's account.
- Every network-touching tool requires `authorized=true` **and** a target that passes the scope policy
  (`WHITEHAT_ALLOWED_TARGETS`, `WHITEHAT_ALLOW_PRIVATE`, `WHITEHAT_ALLOW_LOCALHOST`).
- Default-deny: with no allowlist configured, no target passes.
- Findings are sanitized; external tool output is treated as untrusted data.

## Scope of authorisation

Only scan systems you own or have written permission to test. The maintainers are not responsible for misuse.
