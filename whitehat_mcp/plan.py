"""Deterministic assessment planner: explains which tools run on a target and why."""

from __future__ import annotations

from urllib.parse import urlsplit

from . import tools

WEB_TOOLS = ("web_audit", "vuln_scan", "web_server_scan", "fingerprint")
DEEP_WEB_TOOLS = ("content_discovery", "sql_injection_scan")
HOST_TOOLS = ("port_scan",)
PASSIVE_TOOLS = ("subdomain_enum", "exploit_search")


def is_web_target(target: str) -> bool:
    return "://" in target or target.startswith(("127.", "localhost", "[::1]"))


def build_plan(target: str, deep: bool = False) -> dict:
    """Return the ordered tool selection with a rationale for every step."""
    status = tools.tool_status()
    web = is_web_target(target)
    steps: list[dict] = []

    def add(tool: str, reason: str, requires_authorization: bool) -> None:
        available = True if tool == "web_audit" else status.get(tool, False)
        steps.append(
            {
                "tool": tool,
                "available": available,
                "requires_authorization": requires_authorization,
                "reason": reason,
            }
        )

    add("web_audit", "Built-in HTTP audit gives the fastest signal on headers, cookies, CORS, files and TLS.", False)
    if web:
        add("fingerprint", "Identify the web stack before running vulnerability templates so results can be interpreted.", False)
        add("vuln_scan", "nuclei templates cover known CVEs and misconfigurations for the detected stack.", True)
        add("web_server_scan", "nikto covers web server specific issues and exposed files.", True)
        if deep:
            add("content_discovery", "ffuf finds hidden paths that increase the chance of exploitable findings.", True)
            add("sql_injection_scan", "sqlmap confirms suspected injection points instead of only alerting.", True)
    add("port_scan", "nmap maps the exposed services behind the target before deeper testing.", True)

    scheme = urlsplit(target).scheme.lower() if "://" in target else ""
    missing = [step["tool"] for step in steps if not step["available"]]
    return {
        "target": target,
        "scheme": scheme or "none",
        "steps": steps,
        "missing_tools": missing,
        "human_approval_required": any(step["requires_authorization"] for step in steps),
        "note": (
            "Active tools run only after explicit authorization and a passing scope policy check. "
            "The plan never expands the approved scope."
        ),
    }
