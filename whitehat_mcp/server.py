from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from . import __version__, auth, cve_intelligence, file_safety, plan, reporting, resource_limits, scan_manager, tools
from .policy import ScopePolicy

mcp = FastMCP("whitehat-mcp")


# --------------------------------------------------------------------------- direct scan tools


@mcp.tool()
def full_audit(target: str, authorized: bool = False, deep: bool = False, token: str = "") -> dict:
    """Full white-hat audit of one target: web checks, nmap port scan, nuclei, nikto, whatweb and a severity-classified report.

    The target must pass the scope policy (WHITEHAT_ALLOWED_TARGETS or the per-principal token policy).
    Set authorized=true only for systems you own or have written permission to test.
    deep=true also runs ffuf and sqlmap.
    """
    return tools.full_audit(target, authorized=authorized, deep=deep, token=token)


@mcp.tool()
def web_audit(target: str, token: str = "") -> dict:
    """Built-in HTTP audit: security headers, cookies, CORS, HTTP methods, sensitive files, TLS and a score."""
    return tools.web_audit(target, token=token)


@mcp.tool()
def port_scan(target: str, authorized: bool = False, ports: str = "", token: str = "") -> dict:
    """Run nmap -sV against a host and classify open ports by risk. Requires authorized=true and a scoped target."""
    return tools.port_scan(target, authorized=authorized, ports=ports, token=token)


@mcp.tool()
def vuln_scan(target: str, authorized: bool = False, severity: str = "critical,high,medium,low", token: str = "") -> dict:
    """Run nuclei templates against a URL and return classified findings. Requires authorized=true and a scoped target."""
    return tools.vuln_scan(target, authorized=authorized, severity=severity, token=token)


@mcp.tool()
def web_server_scan(target: str, authorized: bool = False, token: str = "") -> dict:
    """Run nikto against a web server and classify its findings. Requires authorized=true and a scoped target."""
    return tools.web_server_scan(target, authorized=authorized, token=token)


@mcp.tool()
def fingerprint(target: str, token: str = "") -> dict:
    """Fingerprint the web technologies of a target with whatweb. The target must pass the scope policy."""
    return tools.fingerprint(target, token=token)


@mcp.tool()
def content_discovery(target: str, authorized: bool = False, wordlist: str = tools.DEFAULT_WORDLIST, token: str = "") -> dict:
    """Brute-force common paths with ffuf to find hidden or exposed content. Requires authorized=true and a scoped target."""
    return tools.content_discovery(target, authorized=authorized, wordlist=wordlist, token=token)


@mcp.tool()
def subdomain_enum(domain: str, token: str = "") -> dict:
    """Passive subdomain enumeration with subfinder. The domain must pass the scope policy."""
    return tools.subdomain_enum(domain, token=token)


@mcp.tool()
def exploit_search(query: str) -> dict:
    """Search Exploit-DB with searchsploit for public exploits matching a product, version or CVE."""
    return tools.exploit_search(query)


@mcp.tool()
def sql_injection_scan(url: str, authorized: bool = False, token: str = "") -> dict:
    """Active SQL injection test with sqlmap (level 1, risk 1, smart mode). Requires authorized=true and a scoped target."""
    return tools.sql_injection_scan(url, authorized=authorized, token=token)


@mcp.tool()
def cve_lookup(cve_id: str, offline: bool = False) -> dict:
    """Look up CVE metadata (CVSS v3.1/v4.0, CWE, references) from the NIST NVD API with a local cache.

    Set offline=true to read only the cached copy.
    """
    try:
        return cve_intelligence.lookup_cve(cve_id, offline=offline)
    except cve_intelligence.CveLookupError as exc:
        return {"error": str(exc)}


@mcp.tool()
def environment_check() -> dict:
    """Return the installed external tools and the active scope policy."""
    return {
        "version": __version__,
        "tools": tools.tool_status(),
        "scope_policy": ScopePolicy.from_env().describe(),
        "isolation": resource_limits.isolation_status(),
    }


# --------------------------------------------------------------------------- planning, scope, principals


@mcp.tool()
def scope_policy() -> dict:
    """Show the active allowlist and SSRF settings (WHITEHAT_ALLOWED_TARGETS, WHITEHAT_ALLOW_PRIVATE, WHITEHAT_ALLOW_LOCALHOST)."""
    return ScopePolicy.from_env().describe()


@mcp.tool()
def principal_info(token: str = "") -> dict:
    """Return the principal name and policy bound to an API token (WHITEHAT_TOKENS); empty token is the local principal."""
    principal = auth.resolve_principal(token)
    return {"name": principal.name, "policy": principal.policy.describe()}


@mcp.tool()
def assessment_plan(target: str, deep: bool = False) -> dict:
    """Return the ordered tool plan for a target with the rationale and availability of every step."""
    return plan.build_plan(target, deep=deep)


# --------------------------------------------------------------------------- managed scan jobs


@mcp.tool()
def scan_start(target: str, authorized: bool = False, deep: bool = False, token: str = "") -> dict:
    """Queue a full audit as a managed background job after the authorization and scope checks pass.

    Returns a job id; poll it with scan_status and read the report with scan_result.
    """
    principal = auth.resolve_principal(token)
    tools.validate_request(target, authorized, token=token)
    manager = scan_manager.get_manager()

    def runner(cancel_event):
        return tools.full_audit(target, authorized=True, deep=deep, cancel_event=cancel_event, token=token)

    job = manager.submit(target, runner, options={"deep": deep}, principal=principal.name)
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


@mcp.tool()
def export_report(job_id: str, format: str = "html", path: str = "") -> dict:
    """Write a finished job's report to disk. Formats: json, markdown, html, sarif, pdf.

    Without a path the file is written under ~/.config/whitehat-mcp/reports/.
    """
    manager = scan_manager.get_manager()
    job = manager.get(job_id)
    if job is None:
        return {"error": f"unknown job: {job_id}"}
    if job.report is None:
        return {"job_id": job_id, "status": job.status, "error": job.error or "results are not available yet"}
    fmt = (format or "json").lower()
    if fmt not in ("json", "markdown", "md", "html", "sarif", "pdf"):
        return {"error": f"unsupported report format: {format!r}"}
    suffix = {"markdown": "md", "md": "md"}.get(fmt, fmt)
    requested = path if path else str(Path("~/.config/whitehat-mcp/reports").expanduser() / f"{job_id}.{suffix}")
    try:
        target_path = file_safety.validate_write_path(requested)
    except file_safety.FileSecurityError as exc:
        return {"error": str(exc)}
    target_path.parent.mkdir(parents=True, exist_ok=True)
    data = reporting.render_report_bytes(job.report, fmt)
    target_path.write_bytes(data)
    return {"job_id": job_id, "format": fmt, "path": str(target_path), "bytes": len(data)}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
