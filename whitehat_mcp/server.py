from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from . import __version__, auth, cve_intelligence, file_safety, plan, reporting, resource_limits, scan_manager, tools
from .policy import ScopePolicy

mcp = FastMCP("whitehat-mcp")


def _owned_job(principal: auth.Principal, job_id: str):
    """Return the job only when it exists and belongs to the principal (admins see every job).

    A missing job and a job owned by someone else are indistinguishable to the caller so that
    job identifiers cannot be probed.
    """
    job = scan_manager.get_manager().get(job_id)
    if job is None:
        return None
    if principal.is_admin or job.principal == principal.name:
        return job
    return None


# --------------------------------------------------------------------------- direct scan tools


@mcp.tool()
def full_audit(target: str, authorized: bool = False, deep: bool = False, token: str | None = None) -> dict:
    """Full white-hat audit of one target: web checks, nmap port scan, nuclei, nikto, whatweb and a severity-classified report.

    The target must pass the scope policy (WHITEHAT_ALLOWED_TARGETS or the per-principal token policy).
    Set authorized=true only for systems you own or have written permission to test.
    deep=true also runs ffuf and sqlmap.
    """
    return tools.full_audit(target, authorized=authorized, deep=deep, token=token)


@mcp.tool()
def web_audit(target: str, authorized: bool = False, token: str | None = None) -> dict:
    """Built-in HTTP audit: security headers, cookies, CORS, HTTP methods, sensitive files, TLS and a score.

    Requires authorized=true and a target inside the scope policy.
    """
    return tools.web_audit(target, authorized=authorized, token=token)


@mcp.tool()
def port_scan(target: str, authorized: bool = False, ports: str = "", token: str | None = None) -> dict:
    """Run nmap -sV against a host and classify open ports by risk. Requires authorized=true and a scoped target."""
    return tools.port_scan(target, authorized=authorized, ports=ports, token=token)


@mcp.tool()
def vuln_scan(target: str, authorized: bool = False, severity: str = "critical,high,medium,low", token: str | None = None) -> dict:
    """Run nuclei templates against a URL and return classified findings. Requires authorized=true and a scoped target."""
    return tools.vuln_scan(target, authorized=authorized, severity=severity, token=token)


@mcp.tool()
def web_server_scan(target: str, authorized: bool = False, token: str | None = None) -> dict:
    """Run nikto against a web server and classify its findings. Requires authorized=true and a scoped target."""
    return tools.web_server_scan(target, authorized=authorized, token=token)


@mcp.tool()
def fingerprint(target: str, authorized: bool = False, token: str | None = None) -> dict:
    """Fingerprint the web technologies of a target with whatweb. Requires authorized=true and a scoped target."""
    return tools.fingerprint(target, authorized=authorized, token=token)


@mcp.tool()
def content_discovery(target: str, authorized: bool = False, wordlist: str = tools.DEFAULT_WORDLIST, token: str | None = None) -> dict:
    """Brute-force common paths with ffuf to find hidden or exposed content. Requires authorized=true and a scoped target."""
    return tools.content_discovery(target, authorized=authorized, wordlist=wordlist, token=token)


@mcp.tool()
def subdomain_enum(domain: str, authorized: bool = False, token: str | None = None) -> dict:
    """Passive subdomain enumeration with subfinder. Requires authorized=true and a scoped domain."""
    return tools.subdomain_enum(domain, authorized=authorized, token=token)


@mcp.tool()
def exploit_search(query: str) -> dict:
    """Search Exploit-DB with searchsploit for public exploits matching a product, version or CVE."""
    return tools.exploit_search(query)


@mcp.tool()
def sql_injection_scan(url: str, authorized: bool = False, token: str | None = None) -> dict:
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
def principal_info(token: str | None = None) -> dict:
    """Return the principal name and policy bound to an API token (WHITEHAT_TOKENS).

    Without a token the local principal is returned only when no tokens are configured or
    WHITEHAT_ALLOW_LOCAL is enabled; otherwise the call fails with an authentication error.
    """
    try:
        principal = auth.resolve_principal(token)
    except PermissionError as exc:
        return {"error": str(exc)}
    return {"name": principal.name, "policy": principal.policy.describe(), "admin": principal.is_admin}


@mcp.tool()
def assessment_plan(target: str, deep: bool = False) -> dict:
    """Return the ordered tool plan for a target with the rationale and availability of every step."""
    return plan.build_plan(target, deep=deep)


# --------------------------------------------------------------------------- managed scan jobs


@mcp.tool()
def scan_start(target: str, authorized: bool = False, deep: bool = False, token: str | None = None) -> dict:
    """Queue a full audit as a managed background job after the authorization and scope checks pass.

    Returns a job id; poll it with scan_status and read the report with scan_result.
    """
    try:
        principal = auth.resolve_principal(token)
    except PermissionError as exc:
        return {"error": str(exc)}
    try:
        tools.validate_request(target, authorized, token=token)
    except (tools.AuthorizationError, ValueError) as exc:
        return {"error": str(exc)}
    manager = scan_manager.get_manager()

    def runner(cancel_event):
        return tools.full_audit(target, authorized=True, deep=deep, cancel_event=cancel_event, token=token)

    job = manager.submit(target, runner, options={"deep": deep}, principal=principal.name)
    return job.summary()


@mcp.tool()
def scan_status(job_id: str, token: str | None = None) -> dict:
    """Return the status and summary of a managed scan job owned by the calling principal."""
    try:
        principal = auth.resolve_principal(token)
    except PermissionError as exc:
        return {"error": str(exc)}
    job = _owned_job(principal, job_id)
    return job.summary() if job else {"error": "job not found"}


@mcp.tool()
def scan_list(limit: int = 20, token: str | None = None) -> dict:
    """List the most recent managed scan jobs visible to the calling principal."""
    try:
        principal = auth.resolve_principal(token)
    except PermissionError as exc:
        return {"error": str(exc)}
    jobs = scan_manager.get_manager().list_jobs(limit=max(1, int(limit)))
    if not principal.is_admin:
        jobs = [job for job in jobs if job.get("principal") == principal.name]
    return {"jobs": jobs}


@mcp.tool()
def scan_cancel(job_id: str, token: str | None = None) -> dict:
    """Request cancellation of a queued or running scan job owned by the calling principal."""
    try:
        principal = auth.resolve_principal(token)
    except PermissionError as exc:
        return {"error": str(exc)}
    if _owned_job(principal, job_id) is None:
        return {"job_id": job_id, "cancelled": False, "error": "job not found"}
    return {"job_id": job_id, "cancelled": scan_manager.get_manager().cancel(job_id)}


@mcp.tool()
def scan_result(job_id: str, format: str = "json", token: str | None = None) -> str | dict:
    """Return the rendered report of a finished job owned by the calling principal. Formats: json, markdown, html, sarif."""
    try:
        principal = auth.resolve_principal(token)
    except PermissionError as exc:
        return {"error": str(exc)}
    job = _owned_job(principal, job_id)
    if job is None:
        return {"error": "job not found"}
    if job.report is None:
        return {
            "job_id": job_id,
            "status": job.status,
            "error": job.error or "results are not available yet",
        }
    return reporting.render_report(job.report, format)


@mcp.tool()
def export_report(job_id: str, format: str = "html", path: str = "", token: str | None = None) -> dict:
    """Write a finished job's report to disk. Formats: json, markdown, html, sarif, pdf.

    The job must belong to the calling principal. Without a path the file is written under
    ~/.config/whitehat-mcp/reports/.
    """
    try:
        principal = auth.resolve_principal(token)
    except PermissionError as exc:
        return {"error": str(exc)}
    job = _owned_job(principal, job_id)
    if job is None:
        return {"error": "job not found"}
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
