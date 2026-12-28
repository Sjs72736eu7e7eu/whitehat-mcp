# Release readiness — security remediation (branch `security-fix-1.1.0`)

## Status: READY ON BRANCH — NOT RELEASED

Everything needed to release is done and verified on the branch. No tag was moved or created, no
GitHub release was published, and the baseline commit `7257399` (v1.0.0) is untouched. The released
`v1.1.0` tag (`a3ead16`) still points to the pre-remediation code.

## Gate checks

| Gate | Result | Evidence |
|------|--------|----------|
| 10/10 hard-security findings fixed in source | pass | `SECURITY_REMEDIATION_REPORT.md` |
| External hard-security script re-run | `TOTAL 38  PASS 38  FAIL 0` | `HARD_TEST_RESULTS.md` (verbatim output) |
| Previously passing 28 controls | 28/28 still pass | `HARD_TEST_RESULTS.md` |
| Project test suite | 152 tests OK (Python 3.14.8) | `SECURITY_REGRESSION_REPORT.md` |
| New regression tests for all 10 findings | 31 tests OK | `SECURITY_REGRESSION_REPORT.md` |
| Lint (CI rules E9/F63/F7/F82) | clean | run locally with ruff 0.17.8 |
| Baseline `7257399` preserved | unchanged | commit history |
| No release, no tag, no force-push | yes | git state |

Not yet executed (they need the branch on GitHub):

- CI matrix on Python 3.10 / 3.12 / 3.14.
- Secret scan / clean-environment install from a fresh clone of the branch.
- Registry publication (not planned as part of this task).

## Version

- `whitehat_mcp.__version__` and `pyproject.toml` are bumped to **1.1.1** because the `v1.1.0` tag and
  GitHub release already exist and point to the unremediated code; overwriting a published tag is not
  acceptable. If the maintainers prefer to publish the fix as 1.1.0, that requires deleting the
  existing tag/release, which was deliberately avoided.

## Files changed on the branch

```
whitehat_mcp/dns_security.py
whitehat_mcp/policy.py
whitehat_mcp/auth.py
whitehat_mcp/tools.py
whitehat_mcp/server.py
whitehat_mcp/scan_manager.py
whitehat_mcp/sanitize.py
whitehat_mcp/dashboard.py
whitehat_mcp/webaudit/fetch.py
whitehat_mcp/webaudit/scanner.py
whitehat_mcp/webaudit/cli.py
whitehat_mcp/webaudit/checks/base.py
whitehat_mcp/webaudit/checks/tls.py
whitehat_mcp/__init__.py
pyproject.toml
CHANGELOG.md
SECURITY.md
SECURITY_REMEDIATION_REPORT.md
SECURITY_REGRESSION_REPORT.md
HARD_TEST_RESULTS.md
REMAINING_SECURITY_ISSUES.md
RELEASE_READINESS.md
tests/test_auth.py
tests/test_security_regressions.py
```

## To release (after maintainer approval)

1. `git push -u origin security-fix-1.1.0`
2. Watch CI (Python 3.10/3.12/3.14) and the secret scan on the branch.
3. Merge into `main` (fast-forward or merge commit; no force-push).
4. Tag `v1.1.1` on the merged commit and publish the GitHub release notes from `CHANGELOG.md`.
