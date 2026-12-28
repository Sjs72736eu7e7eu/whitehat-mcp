# Security remediation report — hard security assessment (branch `security-fix-1.1.0`)

Scope: the ten findings of the independent hard-security assessment of whitehat-mcp. Each finding was
reproduced, fixed at its root cause in the shipped source, and covered by a regression test. Baseline
`v1.0.0` (commit `7257399`) and the released `v1.1.0` tag (`a3ead16`) were not modified; all work is on
the branch `security-fix-1.1.0`.

Test environment: Python 3.14.8, local fixtures only (no external targets were contacted).

## Summary

| # | Severity | Finding | Root cause | Fixed in | Regression tests |
|---|----------|---------|------------|----------|------------------|
| 1 | HIGH | SSRF via redirect in worker threads | Redirect validation lived in a `ContextVar` read inside `urllib`'s redirect handler; `ThreadPoolExecutor` workers do not inherit it | `webaudit/fetch.py`, `webaudit/checks/base.py`, `webaudit/checks/tls.py`, `webaudit/scanner.py`, `tools.py` | `Finding1WorkerThreadRedirectTests` |
| 2 | HIGH | DNS rebinding between scope check and connect | Host validated with one `getaddrinfo`, then `urllib` resolved the host again when connecting | `webaudit/fetch.py`, `policy.py`, `webaudit/checks/tls.py`, `webaudit/cli.py` | `Finding2DnsRebindingTests` |
| 3 | MEDIUM | CGNAT `100.64.0.0/10` classified as global | Classification relied on `is_private`/`is_reserved`, which do not cover RFC 6598 | `dns_security.py`, `policy.py` | `Finding3CgnatClassificationTests` |
| 4 | MEDIUM | Empty token = unrestricted local principal | `if not token:` treated `""` like "no token" and returned the env-policy local principal | `auth.py`, `tools.py`, `server.py` | `Finding4EmptyTokenTests` |
| 5 | MEDIUM | Cross-principal job access | `scan_list`/`scan_status`/`scan_result`/`scan_cancel`/`export_report` never compared job owner with caller | `server.py`, `auth.py` | `Finding5JobOwnershipTests` |
| 6 | LOW | Single-character token generation | `previous` string was iterated into characters | `auth.py` | `Finding6TokenConfigurationTests` |
| 7 | LOW | Job recovery path traversal | Recovered metadata was trusted for `id`, then used to build a file path | `scan_manager.py` | `Finding7RecoveryTraversalTests` |
| 8 | LOW | Inconsistent authorization gates | `web_audit`, `fingerprint`, `subdomain_enum` had no `authorized` parameter | `server.py`, `tools.py`, `SECURITY.md` | `Finding8AuthorizationGateTests` |
| 9 | LOW | Incomplete output sanitization | Only 7-bit ANSI CSI and C0 controls were stripped | `sanitize.py` | `Finding9SanitizeTests` |
| 10 | LOW | Dashboard accepts any `Host` header | No `Host`/`Origin` check before serving data | `dashboard.py` | `Finding10DashboardHostTests` |

Result: 10/10 findings fixed with regression tests; the external hard-security script reports
**38 PASS / 0 FAIL** (28 previously passing controls still pass, 10 previously failing checks now pass).

---

## Finding 1 — HIGH: SSRF through redirects in worker threads

- **Original finding:** the `.env` probe runs inside a `ThreadPoolExecutor`. When the target answers
  `302 → http://<private-ip>/loot`, the redirect was followed and the internal response was recorded
  as `exposed-env-file`.
- **Root cause:** `webaudit/fetch.py` kept the validator in `URL_VALIDATOR = ContextVar(...)` and read
  it inside `_ValidatingRedirectHandler.redirect_request`. `ThreadPoolExecutor` copies context per
  worker created, but `tools.web_audit` set/reset the var on the calling thread, so workers saw
  `URL_VALIDATOR.get() is None` and the handler silently skipped validation. A `ContextVar` is also
  the wrong place for an authorization decision because it is ambient and easy to lose.
- **Fix:**
  - Removed the `ContextVar` and the `urllib` opener entirely.
  - `webaudit/fetch.py` now takes an explicit `validator: Callable[[str], list[str]]` argument on
    every call, and `fetch()` **fails closed** when no validator is supplied
    (`"refused: no URL validation context was provided for this request"`).
  - `ScanContext` carries `url_validator` as an immutable dataclass field; `ScanContext.fetch()` passes
    it to `fetch()` on every call, so worker threads receive it as a normal argument.
  - `scan(..., url_validator=...)` threads it to the initial fetch and to the context.
  - Every redirect hop is re-authorized by calling the validator again before the next connection.
  - `tools.web_audit` builds the validator from `resolve_validated_addresses(target, token, "web_audit")`,
    which re-checks tool permission, allowlist, private-range and loopback policy for each hop.
- **Regression tests:** `tests/test_security_regressions.py::Finding1WorkerThreadRedirectTests`
  (probe redirect blocked in a worker pool; worker-thread fetch receives the validator explicitly;
  fetch without a validator fails closed).
- **Evidence:** hard test line `PASS  SSRF probe-chunk (worker thread) redirect to private IP is blocked ::
  private_hits=0 findings=[... no exposed-env-file ...]`; the main-thread control still passes.
- **Remaining limitation:** the redirect chain is capped at 5 hops; a site that exceeds it returns an
  error rather than a partial result.

## Finding 2 — HIGH: DNS rebinding in the internal HTTP client

- **Original finding:** a hostname that resolved to a public address during the scope check was
  re-resolved by the HTTP stack at connect time and could land on `127.0.0.1` / `172.17.0.1`.
- **Root cause:** `policy.enforce` resolved the host and discarded the addresses; `urllib` then
  performed its own `getaddrinfo` when opening the socket. There was no binding between the checked
  address and the used address.
- **Fix:**
  - `ScopePolicy.enforce_resolved()` (and `tools.resolve_validated_addresses()`) returns the exact
    address list that was authorized; `enforce()` is kept as a wrapper.
  - `webaudit/fetch.py` no longer uses `urllib`. It opens `_PinnedHTTPConnection` /
    `_PinnedHTTPSConnection` (subclasses of `http.client`) whose `connect()` opens the socket to the
    pinned IP address only. For TLS the socket is wrapped with `server_hostname=<URL host>`, so SNI and
    certificate hostname verification still use the URL hostname while the packet goes to the
    validated address.
  - The `Host` header is set from the URL host (with `:port` when non-default, brackets for IPv6);
    IPv4 and IPv6 both supported; every returned address is tried in order.
  - `webaudit/checks/tls.py` also pins its sockets to the validator-approved address.
  - The standalone `weblens` CLI supplies an explicit pinning validator (`_cli_validator`).
- **Regression tests:** `tests/test_security_regressions.py::Finding2DnsRebindingTests`
  (patched `getaddrinfo` returns 93.184.216.34 first and 127.0.0.1 afterwards; the recorded connect
  attempt is 93.184.216.34 only; a loopback answer raises `ScopeError` before any connect).
- **Evidence:** hard test line `PASS  SSRF DNS rebinding between scope check and HTTP connect is
  blocked :: internal_hits=0 getaddrinfo_calls=2 error=RuntimeError: could not reach
  http://rebind.test:... localhost targets are blocked ...`.
- **Remaining limitation:** an allowlisted host whose *validated* answer is public but which later
  changes to another public address can still be reached only at the first (validated) address; this is
  intentional. HTTP/2 and proxy settings in the environment are not used by this client.

## Finding 3 — MEDIUM: CGNAT classification

- **Original finding:** `100.64.0.0/10` was classified global and therefore allowed.
- **Root cause:** `classify()` used Python's `is_private`/`is_reserved`, which do not mark RFC 6598
  shared address space.
- **Fix:** `dns_security.py` now has explicit `CGNAT_NETWORKS` (`100.64.0.0/10`), `SPECIAL_V4_NETWORKS`
  (0/8, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24,
  240.0.0.0/4, 255.255.255.255/32) and `SPECIAL_V6_NETWORKS` (::/128, 100::/64, 2001::/23,
  2001:db8::/32, 2002::/16, 64:ff9b::/96, fec0::/10) tables, also fails closed when `is_global` is
  false, and returns the distinct kind `cgnat`. `policy._DISALLOWED_KINDS` includes `cgnat`.
- **Regression tests:** `Finding3CgnatClassificationTests` (100.64.0.0, 100.64.0.1, 100.100.100.200,
  100.127.255.255 are `cgnat`; 100.128.0.0 stays `global`; policy blocks the range by default;
  documentation ranges are `reserved`).
- **Evidence:** hard test line `PASS  SCOPE CGNAT 100.64.0.0/10 blocked by default (is_global=False)
  :: private or reserved addresses are blocked (100.64.10.20 [cgnat]) ...`.

## Finding 4 — MEDIUM: empty-token authentication bypass

- **Original finding:** passing `token=""` resolved to the local principal with the process-wide
  environment policy, bypassing per-principal restrictions.
- **Root cause:** `resolve_principal()` used `if not token:`, so `""` and "no token" were the same.
- **Fix:**
  - `resolve_principal(token)` distinguishes `None` (no token supplied) from any string. An empty or
    whitespace-only string raises `PermissionError("invalid principal token: token is empty")`.
  - When `WHITEHAT_TOKENS` is configured, `token=None` is rejected with an authentication error unless
    `WHITEHAT_ALLOW_LOCAL=1` explicitly opts into local stdio mode. With no tokens configured, the
    local principal (admin, env policy) is still available for single-user local use.
  - `Principal.is_admin` was added; only the local principal and explicitly `"admin": true` entries
    are administrators.
  - MCP tools take `token: str | None = None`; `server.scan_*`/`principal_info` return a safe error
    dict instead of propagating an unexpected traceback.
- **Regression tests:** `Finding4EmptyTokenTests` (`""`, `"   "`, `"\t"`, `None` with tokens
  configured all rejected; empty token cannot bypass `enforce_scope`; `WHITEHAT_ALLOW_LOCAL=1`
  re-enables local mode; unknown token rejected).
- **Evidence:** hard test line `PASS  AUTH low-privilege caller cannot bypass policy by omitting token
  :: invalid principal token: token is empty`.

## Finding 5 — MEDIUM: cross-principal job access

- **Original finding:** `scan_list()` and `scan_result(job_id)` returned every job to any caller.
- **Root cause:** jobs recorded a `principal` but no tool checked it.
- **Fix:** `server.py` now resolves the caller's principal for `scan_list`, `scan_status`,
  `scan_result`, `scan_cancel` and `export_report`. A helper `_owned_job(principal, job_id)` returns
  the job only when `principal.is_admin` or `job.principal == principal.name`; missing and foreign jobs
  both produce `{"error": "job not found"}`, so ids cannot be probed. `scan_list` filters by principal
  for non-admins. `scan_start` returns an error dict on authentication or authorization failure.
  Jobs recovered from disk carry the persisted `principal`, so recovered jobs are protected the same way.
- **Regression tests:** `Finding5JobOwnershipTests` (alice cannot list, read, cancel, export or read
  the status of bob's job; unauthenticated calls get an error; bob and the admin token can).
- **Evidence:** hard test line `PASS  AUTH scan_list/scan_result require the owning principal token ::
  job=9e6cf37afd92 exposed_to_any_caller=False`.

## Finding 6 — LOW: single-character token generation

- **Original finding:** `"previous": "abcd"` made `"a"`, `"b"`, `"c"`, `"d"` valid tokens.
- **Root cause:** `list(entry.get("previous") or [])` iterated a string into characters.
- **Fix:** `_previous_tokens()` requires `previous` to be a list/tuple of strings; any other type
  raises `TokenConfigError` (a `PermissionError`). `_entry_secrets()` rejects tokens shorter than
  `MIN_TOKEN_LENGTH = 6`. Malformed entries are skipped entirely by `_find_entry()`, so a broken entry
  cannot authenticate anyone.
- **Regression tests:** `Finding6TokenConfigurationTests` (string `previous` yields no accepted
  single-character tokens; short entries rejected; list rotation still works; int/dict/short-list
  `previous` rejected).
- **Evidence:** hard test line `PASS  AUTH string 'previous' field does not create per-character
  tokens :: accepted=[]`.
- **Remaining limitation:** minimum length is 6 characters; entropy of operator-chosen tokens is not
  measured (documented in SECURITY.md).

## Finding 7 — LOW: job recovery path traversal

- **Original finding:** a persisted job with `"id": "../escaped"` caused a write outside the scan
  directory during recovery.
- **Root cause:** `_recover()` trusted `data["id"]` and passed it to `_path()`, which concatenated it
  into a filename.
- **Fix:** `scan_manager.py` defines `JOB_ID_PATTERN = ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$` and
  `is_valid_job_id()`. `_path()` validates the id and proves the resolved path's parent equals the
  resolved scan directory. `_save()` refuses to write when `_path()` raises. `_recover()` skips
  symlinks, files that resolve outside the scan directory, non-JSON, non-dict payloads and invalid
  ids. `submit()` rejects an explicit invalid `job_id`.
- **Regression tests:** `Finding7RecoveryTraversalTests` (`../escaped`, absolute id, nested id,
  symlinked metadata, valid job recovery, `submit(job_id="../evil")`).
- **Evidence:** hard test line `PASS  PERSIST recovered job id cannot traverse outside scan dir ::
  wrote=/tmp/.../escaped.json` (file absent).

## Finding 8 — LOW: inconsistent authorization requirements

- **Original finding:** `web_audit`, `fingerprint` and `subdomain_enum` lacked the documented
  `authorized=true` gate.
- **Root cause:** the gate was added tool-by-tool and three tools were missed.
- **Fix:**
  - `server.web_audit`, `server.fingerprint` and `server.subdomain_enum` now expose
    `authorized: bool = False` and pass it to the tools layer, which raises `AuthorizationError`
    unless `authorized=True`.
  - `tools.web_audit`, `tools.fingerprint` and `tools.subdomain_enum` enforce the flag
    (`_require_authorized`). The default is `True` at the Python-tools layer because trusted
    in-process callers (`full_audit`, managed jobs) compose them; the MCP boundary always defaults to
    `False`. This is stated in SECURITY.md.
  - `SECURITY.md` was rewritten to describe the real behaviour of every gate, token and local-mode
    setting.
- **Regression tests:** `Finding8AuthorizationGateTests` (signatures expose `authorized`; the tools
  and the MCP wrappers refuse without authorization).
- **Evidence:** hard test line `PASS  GATE every network tool exposes an authorized=true gate
  (SECURITY.md claim) :: tools without authorized param: []`.

## Finding 9 — LOW: incomplete output sanitization

- **Original finding:** `\x9b31m` (8-bit CSI) and `\u202e` (bidi override) passed through
  `sanitize_text`.
- **Root cause:** only `\x1b[...` and C0 control characters matched.
- **Fix:** `sanitize.py` now strips 7-bit ANSI CSI/OSC/DCS/2-byte escapes, 8-bit C1 CSI and string
  introducers, all C0/C1 controls, bidi overrides/isolates/marks (U+202A–U+202E, U+2066–U+2069,
  U+200E, U+200F, U+061C) and invisible formatting characters (U+200B–U+200D, U+2060, U+FEFF).
  Legitimate multilingual text is preserved.
- **Regression tests:** `Finding9SanitizeTests` (C1 CSI + bidi; each bidi/invisible control; Persian,
  Japanese and Cyrillic text preserved).
- **Evidence:** hard test lines `PASS  SANITIZE ANSI CSI escape stripped :: 'RED normal'` and
  `PASS  SANITIZE C1 controls and bidi overrides stripped :: 'C1-escapeBIDI'`; the HTML report check
  still passes.

## Finding 10 — LOW: dashboard Host header validation

- **Original finding:** `GET /api/jobs` with `Host: attacker.example` returned job data.
- **Root cause:** the handler never inspected `Host` or `Origin`.
- **Fix:** `dashboard.py` adds `allowed_hosts()` (`127.0.0.1`, `localhost`, `::1`, overridable via
  `WHITEHAT_DASHBOARD_ALLOWED_HOSTS`), `host_header_allowed()` (rejects separators, handles IPv6
  brackets and ports) and `origin_allowed()`. `do_GET` returns `403` for a foreign `Host` or `Origin`
  before reading any data; responses add `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
  The default bind address is still `127.0.0.1`.
- **Regression tests:** `Finding10DashboardHostTests` (foreign Host → 403 with no data; loopback Host
  → 200 with data; foreign Origin → 403).
- **Evidence:** hard test line `PASS  DASHBOARD foreign Host header cannot read /api/jobs (anti
  DNS-rebinding) :: blocked`.

---

## Cross-cutting review performed after the ten fixes

- **All MCP tools:** every network tool now has an `authorized` parameter at the server boundary, and
  every tool that touches a target calls `enforce_scope`.
- **HTTP client:** one client (`webaudit/fetch.py`), no `urllib` opener, no ambient validator, every
  hop validated and pinned.
- **TLS:** pinned socket, hostname verification preserved.
- **Subprocess tools:** arguments validated by `_safe_arg` (leading `-`, metacharacters), run with
  resource limits, output truncated and sanitized (hard test controls still pass).
- **Authentication boundary:** one resolution function (`auth.resolve_principal`), one tool
  authorization helper (`auth.authorize_tool`), explicit `None` vs `""` semantics.
- **Files:** report/wordlist writes still go through `file_safety`, recovery hardened, job ids strict.
- **DNS:** one resolution path (`dns_security.resolve`) with explicit classification tables.
- **Reports/dashboard:** sanitized text, escaped HTML, Host/Origin checked.

## Verification

- Full suite: `152 tests` OK on Python 3.14.8 (`python -m unittest discover -s tests`).
- External hard-security script: `TOTAL 38  PASS 38  FAIL 0` (verbatim output in `HARD_TEST_RESULTS.md`).
- Lint (CI rules): `ruff check --select E9,F63,F7,F82 whitehat_mcp tests` → all checks passed.
- Cross-version verification (Python 3.10 / 3.12 / 3.14) runs in CI on push; not yet executed because
  the branch has not been pushed yet.
