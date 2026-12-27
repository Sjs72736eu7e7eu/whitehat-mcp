# whitehat-mcp

A white-hat security **MCP server** for AI agents. One `full_audit` call runs the real toolchain —
built-in HTTP audit, nmap, nuclei, nikto, whatweb, ffuf, sqlmap and searchsploit —
and returns a single report that finds the holes and classifies every finding by severity.

Built for Kali Linux. Each external tool is optional and reported as `not installed` if missing.

## Tools

| MCP tool | What it does |
| --- | --- |
| `full_audit` | Runs every check below against one target and merges them into one report with score, grade and counts. `deep=true` adds ffuf and sqlmap. |
| `web_audit` | Built-in HTTP audit: security headers, cookies, CORS, HTTP methods, exposed sensitive files (`.git`, `.env`, backups, dumps…), TLS and an A–F score. |
| `port_scan` | `nmap -sV --version-light` — open ports and services, classified by risk. |
| `vuln_scan` | `nuclei` — template based vulnerability scan, findings keep nuclei severity. |
| `web_server_scan` | `nikto` — web server issues, classified by severity. |
| `fingerprint` | `whatweb` — technology fingerprint (informational). |
| `content_discovery` | `ffuf` — common-path brute force with the local dirb wordlist. |
| `subdomain_enum` | `subfinder` — passive subdomain enumeration. |
| `exploit_search` | `searchsploit` — public exploits for a product or CVE (informational). |
| `sql_injection_scan` | `sqlmap --smart --level=1 --risk=1` — confirmed SQL injection becomes a **critical** finding. |
| `environment_check` | Reports which external tools are installed on the machine. |

## Findings and scoring

Every finding is a small object:

```json
{
  "id": "exposed-env-file",
  "title": "Exposed environment file",
  "severity": "critical",
  "description": "…",
  "remediation": "…",
  "evidence": "HTTP 200 for /.env (124 bytes)",
  "url": "http://target/.env",
  "tool": "web_audit",
  "check": "files"
}
```

Severity weights: **critical 25**, **high 12**, **medium 6**, **low 2**, **info 0**.
Score starts at 100 and never drops below 0. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, E ≥ 50, F below.

## Install

```bash
git clone https://github.com/Sjs72736eu7e7eu/whitehat-mcp.git
cd whitehat-mcp
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### Register with Claude Code

```bash
claude mcp add whitehat -- "$PWD/.venv/bin/python" "$PWD/mcp_server.py"
```

Or use this generic MCP client config:

```json
{
  "mcpServers": {
    "whitehat": {
      "command": "/path/to/whitehat-mcp/.venv/bin/python",
      "args": ["/path/to/whitehat-mcp/mcp_server.py"]
    }
  }
}
```

## Example

```
full_audit(target="http://127.0.0.1:8080", authorized=true)
```

returns:

```json
{
  "target": "http://127.0.0.1:8080",
  "score": 0,
  "grade": "F",
  "counts": {"critical": 2, "high": 2, "medium": 5, "low": 4, "info": 2},
  "tools": {"web_audit": "ok", "port_scan": "ok", "vuln_scan": "ok", "web_server_scan": "ok", "fingerprint": "ok"},
  "findings": ["…sorted from critical to info…"]
}
```

## Authorization gate

Every active tool (`port_scan`, `vuln_scan`, `web_server_scan`, `content_discovery`,
`sql_injection_scan`, `full_audit`) refuses to run unless you pass `authorized=true`.
Only pass it for systems **you own or have written permission to test**.

Passive tools that make no traffic to the target: `subdomain_enum`, `exploit_search`, `environment_check`.

## Development

```bash
.venv/bin/python -m unittest discover -v
```

The suite starts a local vulnerable HTTP server (`examples/vuln_demo.py` logic), so it never
touches the internet: 26 tests cover the parsers, the severity/scoring logic, the authorization
gate, live nmap/ffuf/whatweb/searchsploit runs and the MCP stdio handshake.

Test the server by hand:

```bash
python examples/vuln_demo.py --port 8080 &
.venv/bin/python mcp_server.py
```

## Notes

- `nuclei` needs templates (`nuclei -update-templates`) and a CPU that supports its instruction set;
  if it crashes, `full_audit` reports the error in `tools.vuln_scan` instead of failing.
- A missing external binary never crashes the report: its entry in `tools` holds the reason.

## Responsible use

This tool is for defensive security work and authorised assessments only. You are responsible
for having permission to test the targets you point it at.

## License

MIT — see [LICENSE](LICENSE).
