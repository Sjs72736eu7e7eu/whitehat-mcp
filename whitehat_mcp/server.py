from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from . import __version__, plan, reporting, scan_manager, tools
from .policy import ScopePolicy

mcp = FastMCP("whitehat-mcp")


# --------------------------------------------------------------------------- direct scan tools


@mcp.tool()
def full_audit(target: str, authorized: bool = False, deep: bool = False) -> dict:
    """Full white-hat audit of one target: web checks, nmap port scan, nuclei, nikto, whatweb and a severity-classified report.

    The target must pass the scope policy (WHITEHAT_ALLOWED_TARGETS) and set authorized=true only for
    systems you own or have written permission to test. deep=true also runs ffuf and sqlmap.
    """
    return tools.full_audit(target, authorized=authorized, deep=deep)


@mcp.tool()
def web_audit(target: str) -> dict:
    """Built-in HTTP audit: security headers, cookies, CORS, HTTP methods, sensitive files, TLS and a score."""
    return tools.web_audit(target)


@mcp.tool()
def port_scan(target: str, authorized: bool = False, ports: str = "") -> dict:
    """Run nmap -sV against a host and classify open ports by risk. Requires authorized=true and a scoped target."""
    return tools.port_scan(target, authorized=authorized, ports=ports)


@mcp.tool()
def vuln_scan(target: str, authorized: bool = False, severity: str = "critical,high,medium,low") -> dict:
    """Run nuclei templates against a URL and return classified findings. Requires authorized=true and a scoped target."""
    return tools.vuln_scan(target, authorized=authorized, severity=severity)


@mcp.tool()
def web_server_scan(target: str, authorized: bool = False) -> dict:
    """Run nikto against a web server and classify its findings. Requires authorized=true and a scoped target."""
    return tools.web_server_scan(target, authorized=authorized)


@mcp.tool()
def fingerprint(target: str) -> dict:
    """Fingerprint the web technologies of a target with whatweb. The target must pass the scope policy."""
    return tools.fingerprint(target)


@mcp.tool()
def content_discovery(target: str, authorized: bool = False, wordlist: str = tools.DEFAULT_WORDLIST) -> dict:
    """Brute-force common paths with ffuf to find hidden or exposed content. Requires authorized=true and a scoped target."""
    return tools.content_discovery(target, authorized=authorized, wordlist=wordlist)


@mcp.tool()
def subdomain_enum(domain: str) -> dict:
    """Passive subdomain enumeration with subfinder. The domain must pass the scope policy."""
    return tools.subdomain_enum(domain)


@mcp.tool()
def exploit_search(query: str) -> dict:
    """Search Exploit-DB with searchsploit for public exploits matching a product, version or CVE."""
    return tools.exploit_search(query)


@mcp.tool()
def sql_injection_scan(url: str, authorized: bool = False) -> dict:
    """Active SQL injection test with sqlmap (level 1, risk 1, smart mode). Requires authorized=true and a scoped target."""
    return tools.sql_injection_scan(url, authorized=authorized)


@mcp.tool()
def environment_check() -> dict:
    """Return the installed external tools and the active scope policy."""
    return {
        "version": __version__,
        "tools": tools.tool_status(),
        "scope_policy": ScopePolicy.from_env().describe(),
    }


# --------------------------------------------------------------------------- planning and scope


@mcp.tool()
def scope_policy() -> dict:
    """Show the active allowlist and SSRF settings (WHITEHAT_ALLOWED_TARGETS, WHITEHAT_ALLOW_PRIVATE, WHITEHAT_ALLOW_LOCALHOST)."""
    return ScopePolicy.from_env().describe()


@mcp.tool()
def assessment_plan(target: str, deep: bool = False) -> dict:
    """Return the ordered tool plan for a target with the rationale and availability of every step."""
    return plan.build_plan(target, deep=deep)


# --------------------------------------------------------------------------- managed scan jobs


@mcp.tool()
def scan_start(target: str, authorized: bool = False, deep: bool = False) -> dict:
    """Queue a full audit as a managed background job after the authorization and scope checks pass.

    Returns a job id; poll it with scan_status and read the report with scan_result.
    """
    tools.validate_request(target, authorized)
    manager = scan_manager.get_manager()

    def runner(cancel_event):
        return tools.full_audit(target, authorized=True, deep=deep, cancel_event=cancel_event)

    job = manager.submit(target, runner, options={"deep": deep})
    return job.summary()


@mcp.tool()
def scan_status(job_id: str) -> dict:
    """Return the status and summary of a managed scan job."""
    status = scan_manager.get_manager().status(job_id)
    return status if status else {"error": f"unknown job: {job_id}"}


@mcp.tool()
def scan_list(limit: int = 20) -> dict:
    """List the most recent managed scan jobs."""
    return {"jobs": scan_manager.get_manager().list_jobs(limit=limit)}


@mcp.tool()
def scan_cancel(job_id: str) -> dict:
    """Request cancellation of a queued or running scan job."""
    return {"job_id": job_id, "cancelled": scan_manager.get_manager().cancel(job_id)}


@mcp.tool()
def scan_result(job_id: str, format: str = "json") -> str | dict:
    """Return the rendered report of a finished job. Formats: json, markdown, html, sarif."""
    manager = scan_manager.get_manager()
    job = manager.get(job_id)
    if job is None:
        return {"error": f"unknown job: {job_id}"}
    if job.report is None:
        return {
            "job_id": job_id,
            "status": job.status,
            "error": job.error or "results are not available yet",
        }
    return reporting.render_report(job.report, format)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
