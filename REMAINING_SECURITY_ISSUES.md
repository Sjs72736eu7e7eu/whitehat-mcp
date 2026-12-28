# Remaining security issues and limitations — branch `security-fix-1.1.0`

All ten findings of the hard security assessment are fixed and covered by tests. The items below are
known limitations that remain after the remediation; none of them re-opens a reported finding.

## Known limitations

1. **Python-tools layer authorization default.** The MCP server boundary defaults `authorized=False` and
   refuses network tools without it. The internal `whitehat_mcp.tools` functions default
   `authorized=True` because `full_audit` and managed scan jobs compose them in-process; a caller that
   imports `whitehat_mcp.tools` directly still gets the scope policy and token enforcement but opts out
   of the explicit `authorized` flag. Documented in `SECURITY.md`; do not expose the Python helpers as
   a remote surface.
2. **Token entropy is not measured.** Tokens shorter than 6 characters are rejected and misconfigured
   entries are ignored, but the server cannot judge randomness. Operators must generate high-entropy
   tokens.
3. **HTTP/1.1 only, no proxy support.** The pinned HTTP client does not honour `HTTP(S)_PROXY`
   environment variables and does not implement HTTP/2; environments that require an egress proxy will
   fail closed (connection error) rather than bypass the pinning.
4. **Redirect hop limit.** Chains longer than 5 redirects return an error instead of a partial result.
5. **CGNAT and special ranges follow static tables.** `100.64.0.0/10`, documentation ranges, 6to4,
   Teredo and similar blocks are hard-coded; newly allocated special-purpose ranges require a table
   update.
6. **Dashboard authentication.** The dashboard is read-only, loopback-only and now validates `Host` and
   `Origin`, but it has no user authentication. Anyone with local access to the loopback port can read
   job metadata. `WHITEHAT_DASHBOARD_ALLOWED_HOSTS` can widen the accepted Host names, so operators
   should keep it at the default.
7. **External scanners are not sandboxed by the project.** nmap, nuclei, nikto, whatweb, ffuf,
   subfinder, sqlmap and searchsploit are invoked with validated arguments and resource limits, but
   their own sandboxing is out of scope. On this CPU nuclei crashes with SIGILL, so its tests are
   skipped rather than passed.
8. **Job persistence has no integrity protection.** Metadata files are validated for path safety and
   id format, but a local attacker who can write to the scan directory can still forge a job owned by
   another principal (they already had local write access to the user's config directory).
9. **Cross-version verification.** Python 3.10 and 3.12 are verified only through the CI matrix once the
   branch is pushed; the local verification was on Python 3.14.8.

## Non-goals

- Scanning targets without written authorization remains out of scope; the `authorized` flag and scope
  policy are the enforcement points.
- No automatic release, tag or registry publication is part of this remediation.
