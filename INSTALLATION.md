# Installation

## Requirements

- Python 3.10+
- Linux (Kali recommended) with optional external tools on `PATH`: `nmap`, `nuclei`, `nikto`, `whatweb`, `ffuf`, `subfinder`, `sqlmap`, `searchsploit`.
- Missing tools are reported per check and never crash a scan.

## Steps

```bash
git clone https://github.com/Sjs72736eu7e7eu/whitehat-mcp.git
cd whitehat-mcp
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Configure the scope policy

```bash
export WHITEHAT_ALLOWED_TARGETS="example.com,*.example.com,203.0.113.0/24"
export WHITEHAT_ALLOW_PRIVATE=0
export WHITEHAT_ALLOW_LOCALHOST=0
```

For local testing against the bundled vulnerable fixture:

```bash
export WHITEHAT_ALLOWED_TARGETS="127.0.0.1,localhost"
export WHITEHAT_ALLOW_LOCALHOST=1
```

## Register the MCP server

```bash
claude mcp add whitehat -- "$PWD/.venv/bin/python" "$PWD/mcp_server.py"
```

## Verification

```bash
.venv/bin/python -m unittest discover -v
```
