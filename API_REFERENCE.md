# API Reference (MCP tools)

## Scan tools

| Tool | Arguments | Authorization | Scope check |
| --- | --- | --- | --- |
| `full_audit` | `target`, `authorized`, `deep` | required | yes |
| `web_audit` | `target` | not required | yes |
| `port_scan` | `target`, `authorized`, `ports` | required | yes |
| `vuln_scan` | `target`, `authorized`, `severity` | required | yes |
| `web_server_scan` | `target`, `authorized` | required | yes |
| `fingerprint` | `target` | not required | yes |
| `content_discovery` | `target`, `authorized`, `wordlist` | required | yes |
| `subdomain_enum` | `domain` | not required | yes |
| `exploit_search` | `query` | not required | no (no target traffic) |
| `sql_injection_scan` | `url`, `authorized` | required | yes |
| `environment_check` | — | not required | no |

All scoped tool responses have the shape `{"tool", "target", "findings": [Finding], "error": "..." | null}`.

## Finding schema

```json
{
  "id": "string", "title": "string", "severity": "critical|high|medium|low|info",
  "description": "string", "remediation": "string", "evidence": "string", "url": "string",
  "tool": "string", "check": "string", "cvss": null, "cvss_vector": "",
  "cwe": "", "cve": "", "confidence": "low|medium|high",
  "verification_status": "detected|suspected|tool_confirmed|verified",
  "tool_version": "", "references": [], "evidence_source": "string"
}
```

## Managed jobs

| Tool | Arguments | Returns |
| --- | --- | --- |
| `scan_start` | `target`, `authorized`, `deep` | job summary `{id, status, ...}` (async) |
| `scan_status` | `job_id` | job summary |
| `scan_list` | `limit` | `{"jobs": [...]}` |
| `scan_cancel` | `job_id` | `{"job_id", "cancelled": bool}` |
| `scan_result` | `job_id`, `format` (`json`/`markdown`/`html`/`sarif`) | rendered report |

## Reports and principals

| Tool | Arguments | Returns |
| --- | --- | --- |
| `export_report` | `job_id`, `format` (json/markdown/html/sarif/pdf), `path` | path and byte size |
| `principal_info` | `token` | name + policy of that token |

All scoped tools accept an optional `token` argument that selects the per-principal policy (`WHITEHAT_TOKENS`).

## Planning and policy

- `assessment_plan(target, deep=false)` → ordered steps with `tool`, `available`, `requires_authorization`, `reason`.
- `scope_policy()` → `{"allowed_targets", "allow_private", "allow_localhost"}`.
