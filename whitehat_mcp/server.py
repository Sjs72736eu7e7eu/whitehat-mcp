from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import __version__, tools

mcp = FastMCP("whitehat-mcp")


@mcp.tool()
def full_audit(target: str, authorized: bool = False, deep: bool = False) -> dict:
    """Full white-hat audit of one target: web checks, nmap port scan, nuclei, nikto, whatweb and a severity-classified report.

    Set authorized=true only for systems you own or have written permission to test.
    Set deep=true to also run ffuf content discovery and sqlmap.
    """
    return tools.full_audit(target, authorized=authorized, deep=deep)


@mcp.tool()
def web_audit(target: str) -> dict:
    """Built-in HTTP audit: security headers, cookies, CORS, HTTP methods, sensitive files, TLS and a score."""
    return tools.web_audit(target)


@mcp.tool()
def port_scan(target: str, authorized: bool = False, ports: str = "") -> dict:
    """Run nmap -sV against a host and classify open ports by risk. Requires authorized=true."""
    return tools.port_scan(target, authorized=authorized, ports=ports)


@mcp.tool()
def vuln_scan(target: str, authorized: bool = False, severity: str = "critical,high,medium,low") -> dict:
    """Run nuclei templates against a URL and return classified findings. Requires authorized=true."""
    return tools.vuln_scan(target, authorized=authorized, severity=severity)


@mcp.tool()
def web_server_scan(target: str, authorized: bool = False) -> dict:
    """Run nikto against a web server and classify its findings. Requires authorized=true."""
    return tools.web_server_scan(target, authorized=authorized)


@mcp.tool()
def fingerprint(target: str) -> dict:
    """Fingerprint the web technologies of a target with whatweb."""
    return tools.fingerprint(target)


@mcp.tool()
def content_discovery(target: str, authorized: bool = False, wordlist: str = tools.DEFAULT_WORDLIST) -> dict:
    """Brute-force common paths with ffuf to find hidden or exposed content. Requires authorized=true."""
    return tools.content_discovery(target, authorized=authorized, wordlist=wordlist)


@mcp.tool()
def subdomain_enum(domain: str) -> dict:
    """Passive subdomain enumeration with subfinder."""
    return tools.subdomain_enum(domain)


@mcp.tool()
def exploit_search(query: str) -> dict:
    """Search Exploit-DB with searchsploit for public exploits matching a product, version or CVE."""
    return tools.exploit_search(query)


@mcp.tool()
def sql_injection_scan(url: str, authorized: bool = False) -> dict:
    """Active SQL injection test with sqlmap (level 1, risk 1, smart mode). Requires authorized=true."""
    return tools.sql_injection_scan(url, authorized=authorized)


@mcp.tool()
def environment_check() -> dict:
    """Return the installed external tools (nmap, nuclei, nikto, whatweb, ffuf, subfinder, sqlmap, searchsploit)."""
    return {"version": __version__, "tools": tools.tool_status()}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
