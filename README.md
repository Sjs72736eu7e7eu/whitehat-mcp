# whitehat-mcp

A white-hat security **MCP server** for AI agents. It runs the real toolchain —
built-in HTTP audit, nmap, nuclei, nikto, whatweb, ffuf, subfinder, sqlmap and searchsploit —
behind a centralized **scope policy**, a managed **scan queue**, an **evidence engine** and
JSON / Markdown / HTML / SARIF reports.

> **Version 1.1.0** — centralized DNS security layer, rlimits/cgroup detection, CVE intelligence, hardened per-principal tokens, file-system guards and audit logging. See [V1_1_RELEASE_READINESS.md](V1_1_RELEASE_READINESS.md) and [REMAINING_ISSUES.md](REMAINING_ISSUES.md).

## Security model (read this first)

- **Default-deny scope policy.** Configure `WHITEHAT_ALLOWED_TARGETS` (hostnames, `*.example.com`, IPs or CIDRs).
  Nothing passes without an allowlist entry.
- **SSRF protection.** Targets are resolved with DNS; loopback, private, link-local, reserved and multicast
  addresses are blocked unless you explicitly opt in with `WHITEHAT_ALLOW_LOCALHOST=1` / `WHITEHAT_ALLOW_PRIVATE=1`.
- **Authorization gate.** Every active tool still requires `authorized=true`, and the scope policy is always
  enforced by the same code path in `whitehat_mcp/policy.py`.
- **Untrusted output.** All evidence is sanitized (ANSI/control characters stripped, truncated) before it
  becomes a finding; reports carry an explicit data-only notice.
- **Safe subprocesses.** Argument lists only, never `shell=True`; option injection is rejected; optional rlimits (`WHITEHAT_CPU_LIMIT_SEC`, `WHITEHAT_MEMORY_LIMIT_MB`, `WHITEHAT_NOFILE_LIMIT`, `WHITEHAT_NPROC_LIMIT`) per child.
- **DNS security layer.** IPv4/IPv6 (incl. IPv4-mapped IPv6) classification, mixed-answer rejection, re-validation on every call and redirect, JSONL DNS decision log.
- **Hardened tokens.** Expiry, revocation, rotation window, per-principal tool permissions and IP allowlists, constant-time comparison.

```bash
export WHITEHAT_ALLOWED_TARGETS="example.com,*.example.com,203.0.113.0/24"
# local testing against the bundled vulnerable fixture:
export WHITEHAT_ALLOWED_TARGETS="127.0.0.1,localhost" WHITEHAT_ALLOW_LOCALHOST=1
```

## MCP tools

| Tool | What it does |
| --- | --- |
| `full_audit(target, authorized, deep)` | Runs every check and returns one classified report with score and A–F grade. |
| `web_audit(target)` | Built-in HTTP audit: headers, cookies, CORS, methods, exposed files, TLS. |
| `port_scan(target, authorized, ports)` | `nmap -sV --version-light`, open ports classified by risk. |
| `vuln_scan(target, authorized, severity)` | `nuclei` templates, severities preserved. |
| `web_server_scan(target, authorized)` | `nikto` findings classified by severity. |
| `fingerprint(target)` | `whatweb` technology fingerprint. |
| `content_discovery(target, authorized, wordlist)` | `ffuf` common-path discovery. |
| `subdomain_enum(domain)` | `subfinder` passive enumeration. |
| `exploit_search(query)` | `searchsploit` public exploit lookup (information only). |
| `sql_injection_scan(url, authorized)` | `sqlmap` (`--smart --level=1 --risk=1`), confirmed injections become **critical**. |
| `scan_start / scan_status / scan_result / scan_cancel / scan_list` | Managed background scan jobs. |
| `assessment_plan(target, deep)` | Ordered tool plan with a rationale per step. |
| `scope_policy()` | Active allowlist and SSRF settings. |
| `cve_lookup(cve_id, offline)` | NVD CVE metadata (CVSS 3.1/4.0, CWE, references) with cache. |
| `principal_info(token)` | The policy bound to an API token (`WHITEHAT_TOKENS`). |
| `export_report(job_id, format, path)` | Write a report to disk (json, markdown, html, sarif, pdf). |
| `environment_check()` | Installed external tools and scope policy. |

## Finding schema

```json
{
  "id": "exposed-env-file",
  "title": "Exposed environment file",
  "severity": "critical",
  "description": "…",
  "remediation": "…",
  "evidence": "HTTP 200 for /.env (124 bytes)",
  "evidence_source": "web_audit",
  "url": "http://target/.env",
  "tool": "web_audit",
  "check": "files",
  "cvss": null,
  "cvss_vector": "",
  "cwe": "",
  "cve": "",
  "confidence": "medium",
  "verification_status": "detected",
  "tool_version": "",
  "references": []
}
```

Severity weights: critical 25, high 12, medium 6, low 2, info 0. Score starts at 100 (min 0);
grades A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, E ≥ 50, F below.

## Install and register

```bash
git clone https://github.com/Sjs72736eu7e7eu/whitehat-mcp.git
cd whitehat-mcp
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
claude mcp add whitehat -- "$PWD/.venv/bin/python" "$PWD/mcp_server.py"
```

Generic MCP client config:

```json
{
  "mcpServers": {
    "whitehat": {
      "command": "/path/to/whitehat-mcp/.venv/bin/python",
      "args": ["/path/to/whitehat-mcp/mcp_server.py"],
      "env": {
        "WHITEHAT_ALLOWED_TARGETS": "example.com",
        "WHITEHAT_SCAN_DIR": "/home/you/.config/whitehat-mcp/scans"
      }
    }
  }
}
```

Per-principal tokens:

```bash
export WHITEHAT_TOKENS='{"token-alice": {"name": "alice", "targets": ["alice.example.com"]}}'
```

Local dashboard (read-only, stdlib):

```bash
python -m whitehat_mcp.dashboard --port 8765
```

More: [INSTALLATION.md](INSTALLATION.md) · [API_REFERENCE.md](API_REFERENCE.md) · [ARCHITECTURE.md](ARCHITECTURE.md)

## Reports

`scan_result(job_id, format)` renders `json`, `markdown`, `html` or `sarif` (SARIF 2.1.0).
Direct Python API: `whitehat_mcp.reporting.render_report(report, fmt)`.
PDF export and a dashboard are **not implemented** (tracked in [REMAINING_ISSUES.md](REMAINING_ISSUES.md)).

## Development

```bash
.venv/bin/python -m unittest discover -v   # 61 tests
```

The suite uses local fixtures only (port 127.0.0.1) and never touches public hosts.
External tool tests skip when the binary is missing.

## Documentation index

- [AUDIT_REPORT.md](AUDIT_REPORT.md) — baseline repository audit
- [ARCHITECTURE.md](ARCHITECTURE.md) — components and trust boundaries
- [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) — product security findings and fixes
- [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) — post-upgrade security audit
- [TEST_RESULTS.md](TEST_RESULTS.md) · [SECURITY_REGRESSION_REPORT.md](SECURITY_REGRESSION_REPORT.md)
- [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md) · [IMPLEMENTATION_REPORT.md](IMPLEMENTATION_REPORT.md)
- [REMAINING_ISSUES.md](REMAINING_ISSUES.md) · [RELEASE_READINESS_REPORT.md](RELEASE_READINESS_REPORT.md)
- [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

## Responsible use

For defensive security work and authorised assessments only. Only scan systems you own or have
written permission to test.

## License

MIT — see [LICENSE](LICENSE).
