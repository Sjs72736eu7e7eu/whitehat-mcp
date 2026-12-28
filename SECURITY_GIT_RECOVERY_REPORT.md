# Security git recovery report

Date: 2026-12-28 (UTC).
Repository: `Sjs72736eu7e7eu/whitehat-mcp` (public).
Working clone: `~/Projects/whitehat-mcp`.
Branch: `security-fix-1.1.0`.

## What was found

- `~/Projects/whitehat-mcp` is a **shallow clone** (`git rev-parse --is-shallow-repository` → `true`)
  containing only the grafted commit `a3ead16` (`v1.1.0`, also `main`).
- Its local branch `security-fix-1.1.0` pointed at `a3ead16` with 14 modified files
  (`557 insertions(+), 143 deletions(-)`), all under `whitehat_mcp/`.
- `git cat-file -t 2376431` in that clone returned `fatal: Not a valid object name 2376431`: the commit
  was never in this clone's object database, so the earlier push from this clone could only publish
  `a3ead16` (`origin/security-fix-1.1.0` was `a3ead16`).
- The commit **does exist** in the separate worktree repository used for the remediation
  (`~/.capy/worktrees/jam_01MAW6KDFTMFWNK66AA8DRZ02T/whitehat-mcp`, not shallow):
  `237643130b1efb83f618a0a55343b4cacf760138`, author `Mr. Hat`, parent
  `a3ead16f424aa27f1bcd70000519d6736470a101`, subject
  "Security remediation 1.1.1: fix all 10 hard-assessment findings".

## Backup (Phase 2)

Location: `~/.capy/work/security-fix-backup-20261228T075431Z/`

| Artifact | SHA-256 |
|----------|---------|
| `package/modified-files.tar` (14 files) | `9b61c067921489a5f0b8062f2033e5681960dea6ff7a30b5a107d4b0c16eaaae` |
| `diffs/working-vs-head.patch` | `2de96ba2fc2c3c16e0f5b760a7cb281eaf8e36ea094dbfc991af34034c3e0423` |
| `git-status.txt` | `8896467829fa6ababe51d57e214777262264a07daf9da2ba56c87a18fac71520` |
| `head.txt` | `75b5011579b3b7afab159bb54d934bb04554d38ff88a40e24b7991437993cad9` |
| `refs.txt` | `05de056c17b6ed806b91c37ce55a4102a7b964fb259781325a2d141a69de6958` |

Also stored: `checksums.sha256` (per-file hashes of the 14 files), `branches.txt`, `remotes.txt`,
`remote-refs.txt`, `modified-files.txt`. The tar was extracted into `verify/` and every file matched
the recorded SHA-256 (`sha256sum -c` → all OK, 14/14).

Current working state is additionally preserved in the clone as
`stash@{0}: On security-fix-1.1.0: uncommitted security fixes before recovery (backup)` (not dropped).

## Recovery (Phase 4)

1. `git fetch ~/.capy/worktrees/.../whitehat-mcp security-fix-1.1.0:refs/heads/recovered-2376431`
   transferred the missing commit into a fresh ref `recovered-2376431`.
2. Verified: `git cat-file -t 2376431` → `commit`;
   `git rev-parse recovered-2376431` → `237643130b1efb83f618a0a55343b4cacf760138`;
   parent → `a3ead16f424aa27f1bcd70000519d6736470a101`.
3. The 14 uncommitted files were compared byte-for-byte with the same paths inside `2376431`:
   **all 14 identical** (0 mismatches), so the uncommitted work was exactly the tested fix code; the
   commit additionally carries the regression tests, docs, SECURITY.md, CHANGELOG and the version bump.
4. `git stash push -u` preserved the working copies, then `git checkout -B security-fix-1.1.0
   recovered-2376431` moved the branch to the verified commit. No `reset --hard`, no `clean`, no forced
   checkout, no force push, no history rewritten.
5. `main` (`a3ead16`), `v1.1.0` (tag object `43025580817b713181a694e654a606e5265206ba` →
   `a3ead16`) and baseline `7257399` are unchanged.

## Verification of the ten findings (Phase 3)

Reviewed in the checked-out tree of `2376431`:

| # | Finding | Remediation present in code | Test |
|---|---------|-----------------------------|------|
| 1 | Worker-thread redirect SSRF | `webaudit/fetch.py` takes an explicit `validator`; no `ContextVar`; `_authorize()` raises `FetchBlocked` when `validator is None`; `ScanContext.url_validator` is passed on every `ctx.fetch`; `scan()` forwards it; redirects re-enter `_authorize` on the next hop | `Finding1WorkerThreadRedirectTests` |
| 2 | DNS rebinding | `policy.enforce_resolved()` returns the approved addresses; `_PinnedHTTPConnection`/`_PinnedHTTPSConnection.connect()` call `socket.create_connection((pinned_ip, port))`; HTTPS wraps with `server_hostname=self.host`, so SNI and hostname verification use the URL host while the packet goes to the pinned IP; `tools.web_audit` validator calls `resolve_validated_addresses`; TLS check pins too | `Finding2DnsRebindingTests` |
| 3 | CGNAT | `dns_security.CGNAT_NETWORKS` (`100.64.0.0/10`) + explicit v4/v6 special tables, `classify()` returns `cgnat`, `policy._DISALLOWED_KINDS` includes it | `Finding3CgnatClassificationTests` |
| 4 | Empty-token bypass | `resolve_principal()` rejects `""`/whitespace with `PermissionError`; with `WHITEHAT_TOKENS` set, `None` requires `WHITEHAT_ALLOW_LOCAL=1`; `tools`/`server` token params default to `None` | `Finding4EmptyTokenTests` |
| 5 | Cross-principal jobs | `server._owned_job()` compares `job.principal` to the caller (admins bypass); used by `scan_status`, `scan_result`, `scan_cancel`, `export_report`; `scan_list` filters; foreign and missing jobs return the same "job not found" | `Finding5JobOwnershipTests` |
| 6 | One-char tokens | `_previous_tokens()` requires a list of strings; `_entry_secrets()` enforces `MIN_TOKEN_LENGTH = 6`; malformed entries are skipped | `Finding6TokenConfigurationTests` |
| 7 | Recovery traversal | `JOB_ID_PATTERN`, `is_valid_job_id()`, `_path()` resolves and checks the parent equals the scan dir, `_recover()` skips symlinks/outside/non-dict/invalid ids, `submit()` rejects invalid ids | `Finding7RecoveryTraversalTests` |
| 8 | Missing gates | `server.web_audit/fingerprint/subdomain_enum` expose `authorized`; `tools.*` call `_require_authorized`; SECURITY.md updated | `Finding8AuthorizationGateTests` |
| 9 | Sanitization | `sanitize.py` strips 7-bit ANSI, C1 escapes (`\x9b`, `\x9d`, …), bidi controls, invisible format chars and controls | `Finding9SanitizeTests` |
| 10 | Dashboard Host | `host_header_allowed()` / `origin_allowed()` with loopback allowlist; 403 before any data is read | `Finding10DashboardHostTests` |

Remaining limitations are listed in `REMAINING_SECURITY_ISSUES.md` (notably: the internal
`whitehat_mcp.tools` helpers default `authorized=True` for in-process callers while the MCP boundary
defaults to `False`; no proxy/HTTP2 support in the pinned client; token entropy is not measured).

## Tests re-run in the clone at 2376431 (Phase 5)

| Check | Command | Result |
|-------|---------|--------|
| Project suite | `.venv/bin/python -m unittest discover -s tests` | 152 tests OK (Python 3.14.8) |
| CI-style discovery | `.venv/bin/python -m unittest discover` | 152 tests OK |
| Regression suite | `.venv/bin/python -m unittest tests.test_security_regressions` | 31 tests OK |
| Independent hard test | `.venv/bin/python ~/Projects/whitehat-mcp-hardtest/hard_security_test.py` | `TOTAL 38  PASS 38  FAIL 0` |
| Lint | `ruff check --select E9,F63,F7,F82 whitehat_mcp tests` | All checks passed |
| Whitespace check | `git diff --check HEAD~1 HEAD` | clean |

Python 3.10 and 3.12 were not available locally (only 3.14.8 is installed); they run in CI.

## Commit and push (Phase 6)

- Pushed commit: `237643130b1efb83f618a0a55343b4cacf760138` (parent `a3ead16`), normal (non-force) push
  `a3ead16..2376431  security-fix-1.1.0 -> security-fix-1.1.0`.
- Remote state after push: `refs/heads/security-fix-1.1.0 = 237643130b1efb83f618a0a55343b4cacf760138`;
  `main = a3ead16`; `develop-1.1.0 = a3ead16`; `v1.1.0 = 43025580… → a3ead16`. Unchanged except the
  branch.

## CI workflow (Phase 7)

- The workflow `.github/workflows/ci.yml` ran Python 3.10 / 3.12 / 3.14 matrix plus ruff
  (E9/F63/F7/F82) and a secret scan, but its `on.push.branches` list was `[main, develop-1.1.0]`, so the
  branch push produced **no run** (verified with `gh run list`: latest runs are the older main/develop
  pushes).
- To make the branch verifiable, a follow-up commit on `security-fix-1.1.0`
  (`bea98c48be7b4e110ca7e412f0f7b88cc3a3577a`) adds `security-fix-1.1.0` to `on.push.branches` and
  adds this report.
- CI run **52252208557** on `bea98c4` completed **success**:
  - `test (3.10)` — success
  - `test (3.12)` — success
  - `test (3.14)` — success
  - `quality` — success (`ruff check whitehat_mcp tests --select E9,F63,F7,F82` + secret scan)

## Final summary

- Original verified security commit: `237643130b1efb83f618a0a55343b4cacf760138`.
- Follow-up docs/CI commit on the same branch: `bea98c48be7b4e110ca7e412f0f7b88cc3a3577a`.
- No new security-code commit was created: the recovered commit was used directly after byte-level
  comparison. The follow-up commit only edits `.github/workflows/ci.yml` and this report.
- Push history of `security-fix-1.1.0`: `a3ead16..2376431` (security fixes), `2376431..bea98c4`
  (CI trigger + this report), then report-only commits; confirm the current remote head with
  `git ls-remote origin security-fix-1.1.0`.
- `main` (`a3ead16`), `develop-1.1.0` (`a3ead16`) and tag `v1.1.0` (`43025580…` → `a3ead16`) are
  unchanged; baseline `7257399` was not touched.
- Backup: `~/.capy/work/security-fix-backup-20261228T075431Z/` (checksums verified) + `stash@{0}`.
- Not done (per instructions): no merge into `main`, no `v1.1.1` tag, no GitHub Release.
