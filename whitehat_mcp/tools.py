from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

from .audit_log import log_event
from .file_safety import FileSecurityError, validate_read_file
from .policy import ScopePolicy
from .report import normalize_finding, summarize
from .resource_limits import apply_limits_preexec, truncate_output
from .sanitize import sanitize_finding

TOOL_TIMEOUT = 120
DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"

ACTIVE_TOOL_NOTICE = (
    "Refusing to run active checks without authorization. "
    "Pass authorized=true only for systems you own or have written permission to test."
)


class AuthorizationError(ValueError):
    """Raised when an active tool is called without authorized=true."""


def _require_authorized(authorized: bool) -> None:
    if not authorized:
        raise AuthorizationError(ACTIVE_TOOL_NOTICE)


def enforce_scope(target: str, token: str | None = None, tool: str = "") -> str:
    """Validate the principal's tool permission, allowlist and SSRF rules."""
    host, _addresses = resolve_validated_addresses(target, token=token, tool=tool)
    return host


def resolve_validated_addresses(target: str, token: str | None = None, tool: str = "") -> tuple[str, list[str]]:
    """Authorize the caller, then validate target scope and return the exact addresses that were approved.

    The returned addresses are bound to the connection so a second DNS answer cannot redirect the
    request to an unauthorised destination.
    """
    from .auth import authorize_tool, resolve_principal

    authorize_tool(token, tool)
    return resolve_principal(token).policy.enforce_resolved(target)


def validate_request(target: str, authorized: bool, token: str | None = None) -> None:
    """Run every gate a request must pass before any tool touches the network."""
    _require_authorized(authorized)
    _safe_arg(_normalize_url(target), "target")
    host = enforce_scope(target, token)
    log_event("request_validated", target=target, host=host, authorized=authorized)


def _clean_host(target: str) -> str:
    target = (target or "").strip()
    if "://" in target:
        return urlsplit(target).hostname or ""
    return target.split("/")[0].split(":")[0]


def _normalize_url(target: str) -> str:
    target = (target or "").strip()
    if "://" not in target:
        target = "http://" + target
    return target.rstrip("/")


def _safe_arg(value: str, name: str = "target") -> str:
    value = (value or "").strip()
    if not value or value.startswith("-"):
        raise ValueError(f"invalid {name}: {value!r}")
    if not re.fullmatch(r"[A-Za-z0-9._:/\[\]?=&%@,+~-]+", value):
        raise ValueError(f"invalid {name}: {value!r}")
    return value


def _result(tool: str, target: str, findings: list[dict] | None = None, error: str | None = None) -> dict:
    return {
        "tool": tool,
        "target": target,
        "findings": [sanitize_finding(finding) for finding in (findings or [])],
        "error": error,
    }


def _run(cmd: list[str], timeout: int = TOOL_TIMEOUT) -> tuple[str, str | None]:
    if shutil.which(cmd[0]) is None:
        return "", f"{cmd[0]} is not installed"
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            preexec_fn=apply_limits_preexec(),
        )
    except subprocess.TimeoutExpired:
        return "", f"{cmd[0]} timed out after {timeout}s"
    except OSError as exc:
        return "", f"{cmd[0]} failed: {exc}"
    if not proc.stdout.strip() and proc.returncode != 0:
        stderr = proc.stderr or ""
        if "SIGILL" in stderr or "illegal instruction" in stderr:
            return "", f"{cmd[0]} crashed with SIGILL (illegal instruction on this CPU) and cannot run here"
        lines = (stderr or proc.stdout).strip().splitlines()
        tail = lines[-1] if lines else ""
        return "", f"{cmd[0]} exited with code {proc.returncode}: {tail}".strip()
    return truncate_output(proc.stdout), None


def tool_status() -> dict[str, bool]:
    names = ["nmap", "nuclei", "nikto", "whatweb", "ffuf", "subfinder", "sqlmap", "searchsploit"]
    return {name: bool(shutil.which(name)) for name in names}


# --------------------------------------------------------------------------- web audit


def web_audit(
    target: str,
    timeout: float = 10.0,
    workers: int = 8,
    token: str | None = None,
    authorized: bool = True,
) -> dict:
    """Built-in HTTP checks: headers, cookies, CORS, methods, sensitive files and TLS."""
    _require_authorized(authorized)
    enforce_scope(target, token, "web_audit")

    def validator(url: str) -> list[str]:
        return resolve_validated_addresses(url, token=token, tool="web_audit")[1]

    try:
        from .webaudit.scanner import scan

        result = scan(target, timeout=timeout, workers=workers, url_validator=validator)
    except Exception as exc:
        return _result("web_audit", target, [], f"{type(exc).__name__}: {exc}")

    findings = [
        normalize_finding(
            fid=finding.id,
            title=finding.title,
            severity=finding.severity.value,
            description=finding.description,
            remediation=finding.remediation,
            evidence=finding.evidence,
            url=finding.url,
            tool="web_audit",
            check=finding.check,
        )
        for finding in result.findings
    ]
    return _result("web_audit", target, findings)


# --------------------------------------------------------------------------- nmap


PORT_RISK = {
    21: "high",
    22: "medium",
    23: "high",
    25: "low",
    110: "low",
    139: "medium",
    143: "low",
    445: "high",
    512: "high",
    513: "high",
    514: "high",
    873: "medium",
    1433: "medium",
    1521: "medium",
    2049: "medium",
    2375: "high",
    3306: "medium",
    3389: "high",
    5432: "medium",
    5900: "medium",
    5985: "medium",
    5986: "medium",
    6379: "high",
    9200: "high",
    11211: "high",
    27017: "high",
}
BENIGN_PORTS = {80, 443}


def _parse_nmap_xml(xml_text: str) -> list[dict]:
    findings: list[dict] = []
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        address_el = host.find("address")
        address = address_el.get("addr", "") if address_el is not None else ""
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = int(port.get("portid", "0"))
            proto = port.get("protocol", "tcp")
            service = port.find("service")
            name = service.get("name", "") if service is not None else ""
            product = service.get("product", "") if service is not None else ""
            version = service.get("version", "") if service is not None else ""
            banner = " ".join(part for part in (name, product, version) if part).strip()
            severity = PORT_RISK.get(portid, "info" if portid in BENIGN_PORTS else "low")
            findings.append(
                normalize_finding(
                    fid=f"port-{portid}-{proto}",
                    title=f"Open port {portid}/{proto}" + (f" ({name})" if name else ""),
                    severity=severity,
                    description=(
                        f"nmap reports an open {proto} port {portid}"
                        + (f" running {banner}" if banner else "")
                        + "."
                    ),
                    remediation="Close ports that do not need to be reachable, or restrict them with a firewall.",
                    evidence=banner or f"{portid}/{proto} open",
                    url=f"{address or 'target'}:{portid}",
                    tool="nmap",
                )
            )
    return findings


def port_scan(target: str, authorized: bool = False, ports: str = "", timeout: int = 180, token: str | None = None) -> dict:
    """Run nmap -sV against the target host and classify open ports by risk."""
    _require_authorized(authorized)
    host = _safe_arg(_clean_host(target), "host")
    enforce_scope(target, token, "port_scan")
    cmd = ["nmap", "-sV", "--version-light", "-T4", "-oX", "-", "--noninteractive"]
    if ports:
        cmd += ["-p", _safe_arg(ports, "ports")]
    else:
        cmd += ["--top-ports", "100"]
    cmd.append(host)
    stdout, error = _run(cmd, timeout=timeout)
    if error:
        return _result("port_scan", target, [], error)
    try:
        findings = _parse_nmap_xml(stdout)
    except ET.ParseError as exc:
        return _result("port_scan", target, [], f"could not parse nmap output: {exc}")
    return _result("port_scan", target, findings)


# --------------------------------------------------------------------------- nuclei


def _parse_nuclei_jsonl(text: str) -> list[dict]:
    findings: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = data.get("info") or {}
        template = data.get("template-id") or data.get("templateID") or info.get("name") or "unknown"
        severity = str(info.get("severity") or "info").lower()
        name = info.get("name") or template
        matched = data.get("matched-at") or data.get("host") or ""
        description = info.get("description") or "A nuclei template matched this target."
        if isinstance(description, list):
            description = " ".join(str(part) for part in description)
        description = " ".join(str(description).split())
        remediation = info.get("remediation") or "Review the matched template and fix the underlying issue."
        findings.append(
            normalize_finding(
                fid=f"nuclei-{template}",
                title=str(name),
                severity=severity,
                description=description,
                remediation=str(remediation),
                evidence=f"template {template} matched at {matched}",
                url=str(matched),
                tool="nuclei",
            )
        )
    return findings


def vuln_scan(target: str, authorized: bool = False, severity: str = "critical,high,medium,low", timeout: int = 240, token: str | None = None) -> dict:
    """Run nuclei against the target and return its findings with their severities."""
    _require_authorized(authorized)
    url = _safe_arg(_normalize_url(target), "target")
    enforce_scope(target, token, "vuln_scan")
    cmd = [
        "nuclei",
        "-u",
        url,
        "-jsonl",
        "-silent",
        "-no-interactsh",
        "-severity",
        _safe_arg(severity, "severity"),
        "-timeout",
        "5",
        "-rate-limit",
        "100",
    ]
    stdout, error = _run(cmd, timeout=timeout)
    if error:
        return _result("vuln_scan", target, [], error)
    return _result("vuln_scan", target, _parse_nuclei_jsonl(stdout))


# --------------------------------------------------------------------------- nikto


def _nikto_severity(message: str) -> str:
    lower = message.lower()
    if any(
        key in lower
        for key in (
            "sql injection",
            "cross site scripting",
            "cross-site scripting",
            "xss",
            "remote code execution",
            "command execution",
            "file inclusion",
            "rce",
            "shell",
        )
    ):
        return "high"
    if any(key in lower for key in ("outdated", "disclosure", "exposed", "backup", "config", "default", "password")):
        return "medium"
    return "low"


def web_server_scan(target: str, authorized: bool = False, timeout: int = 180, token: str | None = None) -> dict:
    """Run nikto against the target web server and classify its findings."""
    _require_authorized(authorized)
    url = _safe_arg(_normalize_url(target), "target")
    enforce_scope(target, token, "web_server_scan")
    with tempfile.TemporaryDirectory() as tmp:
        out_file = Path(tmp) / "nikto.json"
        cmd = [
            "nikto",
            "-h",
            url,
            "-Format",
            "json",
            "-output",
            str(out_file),
            "-nointeractive",
            "-maxtime",
            "90s",
        ]
        _stdout, error = _run(cmd, timeout=timeout)
        if error:
            return _result("web_server_scan", target, [], error)
        if not out_file.exists() or out_file.stat().st_size == 0:
            return _result("web_server_scan", target, [], "nikto produced no output")
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError as exc:
            return _result("web_server_scan", target, [], f"could not parse nikto output: {exc}")

    hosts = data if isinstance(data, list) else [data]
    findings: list[dict] = []
    for host in hosts:
        if not isinstance(host, dict):
            continue
        for item in host.get("vulnerabilities", []):
            message = str(item.get("msg", "")).strip()
            if not message:
                continue
            nikto_id = str(item.get("id") or item.get("OSVDB") or "")
            url_part = str(item.get("url", "/"))
            method = str(item.get("method", "GET"))
            findings.append(
                normalize_finding(
                    fid=f"nikto-{nikto_id or abs(hash(message)) % 10**8}",
                    title=message[:120],
                    severity=_nikto_severity(message),
                    description=message,
                    remediation="Review the nikto finding and apply the vendor or OWASP remediation guidance.",
                    evidence=f"{method} {url_part} (nikto id {nikto_id})",
                    url=f"{url}{url_part}" if url_part.startswith("/") else url,
                    tool="nikto",
                )
            )
    return _result("web_server_scan", target, findings)


# --------------------------------------------------------------------------- whatweb


def fingerprint(target: str, timeout: int = 60, token: str | None = None, authorized: bool = True) -> dict:
    """Fingerprint web technologies with whatweb."""
    _require_authorized(authorized)
    url = _safe_arg(_normalize_url(target), "target")
    enforce_scope(target, token, "fingerprint")
    with tempfile.TemporaryDirectory() as tmp:
        out_file = Path(tmp) / "whatweb.txt"
        _stdout, error = _run(["whatweb", f"--log-brief={out_file}", url], timeout=timeout)
        if error:
            return _result("fingerprint", target, [], error)
        line = ""
        if out_file.exists():
            lines = out_file.read_text(encoding="utf-8", errors="ignore").strip().splitlines()
            line = " ".join(lines[0].split())[:400] if lines else ""
    if not line:
        return _result("fingerprint", target, [])
    finding = normalize_finding(
        fid="fingerprint",
        title="Technology fingerprint",
        severity="info",
        description="whatweb identified the following technologies. Version details help attackers pick known exploits.",
        remediation="Hide version banners where possible and keep the identified stack patched.",
        evidence=line,
        url=url,
        tool="whatweb",
    )
    return _result("fingerprint", target, [finding])


# --------------------------------------------------------------------------- ffuf


FFUF_LINE = re.compile(r"^(?P<path>\S+)\s+\[Status: (?P<status>\d+), Size: (?P<size>\d+)")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _parse_ffuf(stdout: str, url: str) -> list[dict]:
    findings: list[dict] = []
    for line in stdout.splitlines():
        clean = ANSI_RE.sub("", line).strip()
        match = FFUF_LINE.match(clean)
        if not match:
            continue
        path = match.group("path")
        status = int(match.group("status"))
        size = int(match.group("size"))
        if status in (401, 403):
            severity, label = "low", "exists but is forbidden"
        elif status in (301, 302):
            severity, label = "low", "redirects"
        else:
            severity, label = "medium", "is publicly accessible"
        findings.append(
            normalize_finding(
                fid="ffuf-path-" + path.strip("/").replace("/", "-").replace(".", "_")[:60],
                title=f"Discovered path /{path.strip('/')} ({status})",
                severity=severity,
                description=f"ffuf found that /{path.strip('/')} {label} (HTTP {status}).",
                remediation="Remove or protect unintended public paths, and require authentication where needed.",
                evidence=f"ffuf: /{path.strip('/')} [Status: {status}, Size: {size}]",
                url=f"{url}/{path.strip('/')}",
                tool="ffuf",
            )
        )
    return findings


def content_discovery(target: str, authorized: bool = False, wordlist: str = DEFAULT_WORDLIST, timeout: int = 180, token: str | None = None) -> dict:
    """Brute-force common web paths with ffuf to find hidden content."""
    _require_authorized(authorized)
    url = _safe_arg(_normalize_url(target), "target")
    enforce_scope(target, token, "content_discovery")
    wordlist_path = _safe_arg(wordlist, "wordlist")
    try:
        wordlist_path = str(validate_read_file(wordlist_path))
    except FileSecurityError as exc:
        return _result("content_discovery", target, [], str(exc))

    cmd = [
        "ffuf",
        "-u",
        f"{url}/FUZZ",
        "-w",
        wordlist_path,
        "-mc",
        "200,204,301,302,401,403",
        "-noninteractive",
        "-t",
        "20",
        "-timeout",
        "5",
    ]
    stdout, error = _run(cmd, timeout=timeout)
    if error:
        return _result("content_discovery", target, [], error)

    return _result("content_discovery", target, _parse_ffuf(stdout, url))


# --------------------------------------------------------------------------- subfinder


def subdomain_enum(domain: str, timeout: int = 120, token: str | None = None, authorized: bool = True) -> dict:
    """Passive subdomain enumeration with subfinder."""
    _require_authorized(authorized)
    host = _safe_arg(_clean_host(domain), "domain")
    enforce_scope(domain, token, "subdomain_enum")
    stdout, error = _run(["subfinder", "-d", host, "-silent"], timeout=timeout)
    if error:
        return _result("subdomain_enum", domain, [], error)
    subs = sorted({line.strip().lower() for line in stdout.splitlines() if line.strip()})
    findings = [
        normalize_finding(
            fid=f"subdomain-{sub}",
            title=f"Subdomain discovered: {sub}",
            severity="info",
            description="Passive enumeration found this subdomain. Verify that it is meant to be public.",
            remediation="Remove stale DNS records and keep an inventory of all subdomains.",
            evidence=f"subfinder: {sub}",
            url=f"https://{sub}",
            tool="subfinder",
        )
        for sub in subs
    ]
    return _result("subdomain_enum", domain, findings)


# --------------------------------------------------------------------------- searchsploit


def exploit_search(query: str, timeout: int = 30) -> dict:
    """Search Exploit-DB with searchsploit for public exploits matching a product or CVE."""
    query = _safe_arg(query, "query")
    stdout, error = _run(["searchsploit", "--json", query], timeout=timeout)
    if error:
        return _result("exploit_search", query, [], error)
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return _result("exploit_search", query, [], f"could not parse searchsploit output: {exc}")
    findings: list[dict] = []
    for item in data.get("RESULTS_EXPLOIT", [])[:20]:
        title = str(item.get("Title", "")).strip()
        edb = str(item.get("EDB-ID", "")).strip()
        path = str(item.get("Path", "")).strip()
        findings.append(
            normalize_finding(
                fid=f"exploit-{edb or abs(hash(title)) % 10**8}",
                title=f"Public exploit: {title[:140]}",
                severity="info",
                description="A public exploit exists for this product or version. Treat it as a patch priority.",
                remediation="Upgrade to a fixed version or apply the vendor mitigation.",
                evidence=f"EDB-ID {edb}: {path}",
                url=f"https://www.exploit-db.com/exploits/{edb}" if edb else "",
                tool="searchsploit",
            )
        )
    return _result("exploit_search", query, findings)


# --------------------------------------------------------------------------- sqlmap


SQLMAP_PARAM = re.compile(r"Parameter:\s+(?P<param>\S+)\s+\((?P<place>[^)]+)\)")
SQLMAP_TYPE = re.compile(r"Type:\s+(?P<type>.+)")


def _parse_sqlmap(stdout: str, target: str) -> list[dict]:
    findings: list[dict] = []
    param = ""
    current_type = ""
    for line in stdout.splitlines():
        param_match = SQLMAP_PARAM.search(line)
        if param_match:
            param = f"{param_match.group('param')} ({param_match.group('place')})"
            current_type = ""
        type_match = SQLMAP_TYPE.search(line)
        if type_match:
            current_type = type_match.group("type").strip()
        if param and current_type:
            findings.append(
                normalize_finding(
                    fid=f"sqlmap-injection-{param.split()[0].strip(chr(39))}",
                    title=f"SQL injection in parameter {param}",
                    severity="critical",
                    description=f"sqlmap confirmed a SQL injection of type '{current_type}'.",
                    remediation="Use parameterized queries, validate input and add a WAF as defence in depth.",
                    evidence=f"sqlmap: Parameter: {param} — Type: {current_type}",
                    url=target,
                    tool="sqlmap",
                )
            )
            param = ""
            current_type = ""
    return findings


def sql_injection_scan(url: str, authorized: bool = False, timeout: int = 240, token: str | None = None) -> dict:
    """Active SQL injection check with sqlmap (level 1, risk 1, smart mode)."""
    _require_authorized(authorized)
    target = _safe_arg(_normalize_url(url), "target")
    enforce_scope(target, token, "sql_injection_scan")
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [
            "sqlmap",
            "-u",
            target,
            "--batch",
            "--smart",
            "--level=1",
            "--risk=1",
            "--threads=4",
            "--timeout=10",
            "--retries=0",
            f"--output-dir={tmp}",
        ]
        stdout, error = _run(cmd, timeout=timeout)
        if error:
            return _result("sql_injection_scan", target, [], error)

    return _result("sql_injection_scan", target, _parse_sqlmap(stdout, target))


# --------------------------------------------------------------------------- full audit


def full_audit(target: str, authorized: bool = False, deep: bool = False, cancel_event=None, token: str | None = None) -> dict:
    """Run every white-hat check against a target and return one classified report."""
    _require_authorized(authorized)
    _safe_arg(_normalize_url(target), "target")
    enforce_scope(target, token, "full_audit")
    url = _normalize_url(target)

    findings: list[dict] = []
    status: dict[str, str] = {}
    cancelled = False

    def collect(name: str, runner) -> None:
        nonlocal cancelled
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            return
        try:
            result = runner()
        except Exception as exc:
            status[name] = f"{type(exc).__name__}: {exc}"
            return
        findings.extend(result.get("findings", []))
        error = result.get("error")
        status[name] = error if error else "ok"

    collect("web_audit", lambda: web_audit(url, authorized=True, token=token))
    collect("port_scan", lambda: port_scan(url, authorized=True, token=token))
    collect("vuln_scan", lambda: vuln_scan(url, authorized=True, token=token))
    collect("web_server_scan", lambda: web_server_scan(url, authorized=True, token=token))
    collect("fingerprint", lambda: fingerprint(url, authorized=True, token=token))
    if deep:
        collect("content_discovery", lambda: content_discovery(url, authorized=True, token=token))
        collect("sql_injection_scan", lambda: sql_injection_scan(url, authorized=True, token=token))

    report = summarize(url, findings, status)
    report["cancelled"] = cancelled
    return report
