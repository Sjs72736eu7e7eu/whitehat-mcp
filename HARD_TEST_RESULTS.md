# Hard security test results

Command (run from the working checkout, with the fixed package copied into the clone that the
external script imports at `~/Projects/whitehat-mcp`):

```
cd <whitehat-mcp checkout>
.venv/bin/python ~/Projects/whitehat-mcp-hardtest/hard_security_test.py
```

Environment: Python 3.14.8, Linux x86_64, local fixtures only.

## Before remediation (baseline v1.1.0, commit a3ead16)

`TOTAL 38  PASS 28  FAIL 10`. The ten failing checks were:

1. `SCOPE CGNAT 100.64.0.0/10 blocked by default (is_global=False)` — CGNAT was allowed
2. `SSRF probe-chunk (worker thread) redirect to private IP is blocked` — private_hits=1, `exposed-env-file` reported
3. `SSRF DNS rebinding between scope check and HTTP connect is blocked`
4. `GATE every network tool exposes an authorized=true gate (SECURITY.md claim)` — web_audit, fingerprint, subdomain_enum
5. `AUTH low-privilege caller cannot bypass policy by omitting token` — empty token became the local principal
6. `AUTH string 'previous' field does not create per-character tokens` — single characters accepted
7. `AUTH scan_list/scan_result require the owning principal token` — bob's job exposed to anyone
8. `PERSIST recovered job id cannot traverse outside scan dir` — wrote `../escaped.json`
9. `SANITIZE C1 controls and bidi overrides stripped` — U+009B and U+202E passed through
10. `DASHBOARD foreign Host header cannot read /api/jobs (anti DNS-rebinding)` — foreign Host returned the JSON

## After remediation (branch security-fix-1.1.0)

All 38 checks pass: the 10 previously failing checks now pass and the 28 previously passing controls
did not regress.

## Verbatim output (final run)

```
PASS  SCOPE default-deny with empty allowlist  ::  target 93.184.216.34 is not in the allowlist; set WHITEHAT_ALLOWED_TARGETS to permit it
PASS  SCOPE loopback blocked without ALLOW_LOCALHOST  ::  localhost targets are blocked; set WHITEHAT_ALLOW_LOCALHOST=1 to permit 127.0.0.1
PASS  SCOPE cloud metadata (169.254.169.254) blocked even when localhost allowed  ::  private or reserved addresses are blocked (169.254.169.254 [link_local]); set WHITEHAT_ALLOW_PRIVATE=1 to perm
PASS  SCOPE private IP blocked without ALLOW_PRIVATE  ::  private or reserved addresses are blocked (172.17.0.1 [private]); set WHITEHAT_ALLOW_PRIVATE=1 to permit
PASS  SCOPE IPv4-mapped IPv6 loopback blocked  ::  localhost targets are blocked; set WHITEHAT_ALLOW_LOCALHOST=1 to permit ::ffff:127.0.0.1
PASS  SCOPE obfuscated loopback encodings blocked  ::  all blocked
PASS  SCOPE userinfo trick (allowed@private) blocked  ::  private or reserved addresses are blocked (172.17.0.1 [private]); set WHITEHAT_ALLOW_PRIVATE=1 to permit
PASS  SCOPE allowlist suffix matching is exact  ::  bad=[]
PASS  SCOPE wildcard *.example.com does not over-match  ::  bad=[]
PASS  SCOPE CGNAT 100.64.0.0/10 blocked by default (is_global=False)  ::  private or reserved addresses are blocked (100.64.10.20 [cgnat]); set WHITEHAT_ALLOW_PRIVATE=1 to permit
PASS  SSRF probe-chunk (worker thread) redirect to private IP is blocked  ::  private_hits=0 findings=['missing-csp', 'insecure-http', 'missing-clickjacking-protection', 'missing-nosniff', 'missing-permissions-policy', 'missing-referrer-policy', 'server-version-disclosure'] error=None
PASS  SSRF main-thread redirect to private IP is blocked (control)  ::  private_hits=0 error=RuntimeError: could not reach http://127.0.0.1:41801: private or reserved addresses are blocked (172.17.0.1 [private]); set WHITEHAT_ALLOW_PRIVATE=1 to permit
PASS  SSRF DNS rebinding between scope check and HTTP connect is blocked  ::  internal_hits=0 getaddrinfo_calls=2 error=RuntimeError: could not reach http://rebind.test:37493: localhost targets are blocked; set WHITEHAT_ALLOW_LOCALHOST=1 to permit rebind.test
PASS  INJECT nmap -p option injection rejected  ::  ValueError: invalid ports: '-oN /tmp/pwned'
PASS  INJECT shell metacharacters in ports rejected  ::  ValueError: invalid ports: '80;id'
PASS  INJECT searchsploit query starting with '-' rejected  ::  ValueError: invalid query: '--help'
PASS  INJECT host starting with '-' rejected  ::  ValueError: invalid host: '-oN'
PASS  GATE sql_injection_scan requires authorized=true  ::  AuthorizationError: Refusing to run active checks without authorization. Pass authorized=true only f
PASS  FILE ffuf wordlist outside approved dirs rejected  ::  path is outside the approved directories: /etc/passwd
PASS  INJECT wordlist starting with '-' rejected  ::  ValueError: invalid wordlist: '-w /etc/passwd'
PASS  GATE every network tool exposes an authorized=true gate (SECURITY.md claim)  ::  tools without authorized param: []
PASS  FILE read of /etc/hostname rejected  ::  path is outside the approved directories: /etc/hostname
PASS  FILE symlink escape from wordlist dir rejected  ::  path is outside the approved directories: /tmp/tmpkdpwwrc1/allowed/link.txt
PASS  FILE write outside report dir rejected  ::  path is outside the approved report directories: /tmp/tmpkdpwwrc1/outside.txt
PASS  FILE write through symlink rejected  ::  refusing to write through a symbolic link: /tmp/tmpkdpwwrc1/reports/evil.html
PASS  FILE '..' traversal out of report dir rejected  ::  path is outside the approved report directories: /tmp/tmpkdpwwrc1/reports/../out
PASS  AUTH expired token rejected  ::  principal token has expired
PASS  AUTH revoked token rejected  ::  principal token has been revoked
PASS  AUTH unknown token rejected  ::  unknown principal token
PASS  AUTH per-principal tool restriction enforced  ::  principal alice is not allowed to use tool sql_injection_scan
PASS  AUTH low-privilege caller cannot bypass policy by omitting token  ::  invalid principal token: token is empty
PASS  AUTH string 'previous' field does not create per-character tokens  ::  accepted=[]
PASS  AUTH scan_list/scan_result require the owning principal token  ::  job=9e6cf37afd92 exposed_to_any_caller=False
PASS  PERSIST recovered job id cannot traverse outside scan dir  ::  wrote=/tmp/tmpgtd072y0/escaped.json
PASS  SANITIZE ANSI CSI escape stripped  ::  'RED normal'
PASS  SANITIZE C1 controls and bidi overrides stripped  ::  'C1-escapeBIDI'
PASS  REPORT HTML output escapes untrusted fields  ::  escaped
PASS  DASHBOARD foreign Host header cannot read /api/jobs (anti DNS-rebinding)  ::  blocked

========================================================================
TOTAL 38  PASS 38  FAIL 0
```
