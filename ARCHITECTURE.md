# Architecture

```mermaid
flowchart TD
    A[MCP client / AI agent] --> B[whitehat_mcp.server  (FastMCP, stdio)]
    B --> C[tools.validate_request]
    C --> D[policy.ScopePolicy]
    D -->|allowlist / SSRF ok| E[tools.* wrappers]
    D -->|deny| X[ScopeError]
    E --> F[subprocess: nmap nuclei nikto whatweb ffuf subfinder sqlmap searchsploit]
    E --> G[webaudit: built-in HTTP checks]
    F --> H[parsers]
    G --> H
    H --> I[sanitize.sanitize_finding]
    I --> J[report.normalize_finding / score / summarize]
    J --> K[scan_manager.ScanManager (queue, concurrency, cancel, persistence)]
    K --> L[reporting: JSON / Markdown / HTML / SARIF]
    B --> M[plan.assessment_plan]
    B --> N[scope_policy]
```

## Modules

| Module | Responsibility |
| --- | --- |
| `server.py` | FastMCP server exposing the tools over stdio. |
| `tools.py` | Tool wrappers, parsers, subprocess execution, synchronous `full_audit`, authorization + scope gate. |
| `policy.py` | Centralized default-deny authorization and scope enforcement (allowlist, CIDR, wildcard, DNS resolution, SSRF blocking). |
| `sanitize.py` | Neutralizes untrusted text (ANSI, control chars, truncation) before it reaches findings. |
| `report.py` | Finding schema (severity, confidence, verification status, CVSS/CWE/CVE), dedupe, scoring, grading, report comparison. |
| `scan_manager.py` | Bounded job queue, job IDs, timeouts via runner, cancellation, persistent metadata, recovery of interrupted jobs. |
| `reporting.py` | JSON, Markdown, HTML (escaped), SARIF 2.1.0 renderers. |
| `plan.py` | Deterministic assessment planner with rationale and tool availability. |
| `webaudit/` | Vendored dependency-free HTTP audit (headers, cookies, CORS, methods, files, TLS). |

## Trust boundaries

- **Caller (MCP client)**: untrusted authorization claims. `authorized=true` is required but never sufficient — the scope policy must also pass.
- **Target content**: untrusted data. Findings are sanitized and carry the notice in `report["notice"]`.
- **External tools**: their stdout is parsed as data only; failures are reported in `report["tools"]`, never as success.

## Configuration (environment)

| Variable | Meaning |
| --- | --- |
| `WHITEHAT_ALLOWED_TARGETS` | Comma separated allowlist: hostnames, `*.domain`, IPs, CIDR. Empty = default-deny. |
| `WHITEHAT_ALLOW_PRIVATE` | `1` allows private/reserved/link-local addresses. |
| `WHITEHAT_ALLOW_LOCALHOST` | `1` allows loopback targets. |
| `WHITEHAT_MAX_CONCURRENT` | Max concurrent scan jobs (default 2). |
| `WHITEHAT_SCAN_DIR` | Directory for persisted job metadata (default `~/.config/whitehat-mcp/scans`). |
