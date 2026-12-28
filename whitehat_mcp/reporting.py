"""Report renderers: JSON, Markdown, HTML and SARIF 2.1.0."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from . import __version__
from .pdf import render_pdf
from .report import SEVERITIES

SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2) + "\n"


def render_markdown(report: dict) -> str:
    counts = report.get("counts", {})
    lines = [
        "# WhiteHat MCP security assessment report",
        "",
        "## Executive summary",
        "",
        f"- **Target:** {report.get('target', '')}",
        f"- **Generated at:** {report.get('generated_at', '')}",
        f"- **Risk score:** {report.get('score', 0)}/100 (grade **{report.get('grade', 'F')}**)",
        (
            "- **Findings:** "
            + ", ".join(f"{counts.get(severity, 0)} {severity}" for severity in SEVERITIES)
        ),
        "",
        "## Assessment scope",
        "",
        f"Single target: {report.get('target', '')}. No subdomains, hosts or ranges were added by the scanner.",
        "",
        "## Methodology",
        "",
        "Tools run for this report:",
        "",
    ]
    for tool, status in report.get("tools", {}).items():
        lines.append(f"- {tool}: {status}")
    lines.extend(
        [
            "",
            "## Severity distribution",
            "",
            "| Severity | Count |",
            "| --- | ---: |",
        ]
    )
    for severity in SEVERITIES:
        lines.append(f"| {severity} | {counts.get(severity, 0)} |")
    lines.extend(["", "## Findings", ""])
    findings = report.get("findings", [])
    if not findings:
        lines.append("No findings were reported.")
    for index, finding in enumerate(findings, start=1):
        lines.append(
            f"### {index}. [{finding.get('severity', 'info').upper()}] {finding.get('title', '')}"
        )
        lines.append("")
        lines.append(f"- **ID:** {finding.get('id', '')}")
        lines.append(f"- **URL:** {finding.get('url', '')}")
        lines.append(f"- **Tool:** {finding.get('tool', '')} {finding.get('tool_version', '')}".rstrip())
        lines.append(f"- **Confidence:** {finding.get('confidence', 'medium')}")
        lines.append(f"- **Verification:** {finding.get('verification_status', 'detected')}")
        if finding.get("cwe"):
            lines.append(f"- **CWE:** {finding.get('cwe')}")
        if finding.get("cve"):
            lines.append(f"- **CVE:** {finding.get('cve')}")
        if finding.get("cvss") is not None:
            lines.append(f"- **CVSS:** {finding.get('cvss')}")
        lines.append(f"- **Evidence:** {finding.get('evidence', '')}")
        lines.append(f"- **Description:** {finding.get('description', '')}")
        lines.append(f"- **Remediation:** {finding.get('remediation', '')}")
        lines.append("")
    lines.extend(
        [
            "## Limitations",
            "",
            "- Automated scanners can produce false positives and false negatives; every finding needs human review.",
            "- Checks were limited to the tools listed under Methodology; failures are shown there, not hidden.",
            "- Evidence comes from untrusted target output and is sanitized before being included.",
            "",
            "## Timeline",
            "",
            f"- Report generated at {report.get('generated_at', '')} by whitehat-mcp {__version__}.",
            "",
        ]
    )
    return "\n".join(lines)


def render_html(report: dict) -> str:
    counts = report.get("counts", {})
    rows = []
    for finding in report.get("findings", []):
        rows.append(
            "<tr>"
            f"<td class='sev sev-{html.escape(finding.get('severity', 'info'))}'>{html.escape(finding.get('severity', '').upper())}</td>"
            f"<td>{html.escape(str(finding.get('title', '')))}</td>"
            f"<td>{html.escape(str(finding.get('tool', '')))}</td>"
            f"<td>{html.escape(str(finding.get('confidence', '')))}</td>"
            f"<td>{html.escape(str(finding.get('evidence', '')))}</td>"
            f"<td>{html.escape(str(finding.get('remediation', '')))}</td>"
            "</tr>"
        )
    tools = "".join(
        f"<li>{html.escape(str(tool))}: {html.escape(str(status))}</li>"
        for tool, status in report.get("tools", {}).items()
    )
    severity_bars = "".join(
        f"<div class='bar'><span>{severity} ({counts.get(severity, 0)})</span>"
        f"<progress max='50' value='{counts.get(severity, 0)}'></progress></div>"
        for severity in SEVERITIES
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WhiteHat MCP report — {html.escape(str(report.get('target', '')))}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 1100px; line-height: 1.5; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border: 1px solid #8885; padding: .45rem .6rem; text-align: left; vertical-align: top; font-size: .9rem; }}
  .sev {{ font-weight: 700; white-space: nowrap; }}
  .sev-critical {{ color: #b00020; }}
  .sev-high {{ color: #d84315; }}
  .sev-medium {{ color: #b26a00; }}
  .sev-low {{ color: #0277bd; }}
  .sev-info {{ color: #555; }}
  .bar {{ display: flex; gap: .5rem; align-items: center; }}
  .score {{ font-size: 2rem; font-weight: 800; }}
</style>
</head>
<body>
<h1>WhiteHat MCP security assessment report</h1>
<p>Target: <strong>{html.escape(str(report.get('target', '')))}</strong> — generated {html.escape(str(report.get('generated_at', '')))}</p>
<p class="score">Score {report.get('score', 0)}/100 (grade {html.escape(str(report.get('grade', '')))})</p>
<h2>Severity distribution</h2>
{severity_bars}
<h2>Methodology and tool status</h2>
<ul>{tools}</ul>
<h2>Findings</h2>
<table>
<thead><tr><th>Severity</th><th>Title</th><th>Tool</th><th>Confidence</th><th>Evidence</th><th>Remediation</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="6">No findings.</td></tr>'}</tbody>
</table>
<h2>Limitations</h2>
<p>Automated results need human review. Findings are evidence from untrusted target output and were sanitized.</p>
<p>Generated by whitehat-mcp {__version__}.</p>
</body>
</html>
"""


def render_sarif(report: dict) -> str:
    rules = {}
    results = []
    for finding in report.get("findings", []):
        rule_id = str(finding.get("id", "finding"))
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": str(finding.get("title", rule_id))[:120],
                "shortDescription": {"text": str(finding.get("title", rule_id))[:120]},
                "fullDescription": {"text": str(finding.get("description", ""))[:1000]},
                "help": {"text": str(finding.get("remediation", ""))[:1000]},
                "properties": {
                    "severity": finding.get("severity", "info"),
                    "tags": [tag for tag in ("security", finding.get("tool", "")) if tag],
                },
            }
        result = {
            "ruleId": rule_id,
            "level": SARIF_LEVELS.get(finding.get("severity", "info"), "note"),
            "message": {
                "text": f"{finding.get('title', '')}. {finding.get('evidence', '')}".strip()
            },
            "properties": {
                "severity": finding.get("severity", "info"),
                "confidence": finding.get("confidence", "medium"),
                "verification_status": finding.get("verification_status", "detected"),
                "tool": finding.get("tool", ""),
            },
        }
        url = finding.get("url") or report.get("target", "")
        if url:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": str(url)}}}]
        results.append(result)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "whitehat-mcp",
                        "version": __version__,
                        "informationUri": "https://github.com/Sjs72736eu7e7eu/whitehat-mcp",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": f"whitehat-mcp/{datetime.now(timezone.utc).date().isoformat()}"},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.get("generated_at", ""),
                    }
                ],
                "properties": {
                    "target": report.get("target", ""),
                    "score": report.get("score", 0),
                    "grade": report.get("grade", ""),
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


RENDERERS = {
    "json": render_json,
    "markdown": render_markdown,
    "md": render_markdown,
    "html": render_html,
    "sarif": render_sarif,
}


def render_report(report: dict, fmt: str = "json") -> str:
    renderer = RENDERERS.get((fmt or "json").lower())
    if renderer is None:
        raise ValueError(f"unsupported report format: {fmt!r}; choose one of {', '.join(sorted(RENDERERS))}")
    return renderer(report)


def render_report_bytes(report: dict, fmt: str = "json") -> bytes:
    """Render a report as bytes: PDF for 'pdf', otherwise the UTF-8 encoded text format."""
    if (fmt or "").lower() == "pdf":
        return render_pdf(report)
    return render_report(report, fmt).encode("utf-8")
