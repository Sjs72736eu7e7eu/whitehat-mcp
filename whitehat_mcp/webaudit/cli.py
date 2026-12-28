from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, report
from .fetch import FetchBlocked
from .model import Severity
from .scanner import available_checks, scan


def _cli_validator(url: str) -> list[str]:
    """Pin the CLI target to the addresses resolved for it (no allowlist: the operator named it)."""
    from ..dns_security import DNSSecurityError, resolve
    from ..policy import ScopeError, extract_host

    try:
        host = extract_host(url)
        return resolve(host)
    except (ScopeError, DNSSecurityError) as exc:
        raise FetchBlocked(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="weblens",
        description="A dependency-free web security auditor for safe, defensive checks.",
    )
    parser.add_argument("--version", action="version", version=f"weblens {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_cmd = sub.add_parser("scan", help="scan a target URL")
    scan_cmd.add_argument("target", help="target URL, for example https://example.com")
    scan_cmd.add_argument(
        "--checks",
        default="",
        help="comma-separated checks (default: all of " + ", ".join(available_checks()) + ")",
    )
    scan_cmd.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default: 10)")
    scan_cmd.add_argument("--workers", type=int, default=8, help="concurrent requests for file probes (default: 8)")
    scan_cmd.add_argument("--json", dest="json_path", help="write the results as JSON to this path")
    scan_cmd.add_argument("--md", dest="md_path", help="write a Markdown report to this path")
    scan_cmd.add_argument(
        "--fail-on",
        choices=[severity.value for severity in Severity],
        default=None,
        help="exit with code 2 when any finding is at least this severe (useful in CI)",
    )
    scan_cmd.add_argument("--no-color", action="store_true", help="disable ANSI colors in terminal output")
    scan_cmd.add_argument("--quiet", action="store_true", help="print only a one-line summary")

    sub.add_parser("checks", help="list the available checks")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "checks":
        for name in available_checks():
            print(name)
        return 0

    if args.command != "scan":
        parser.print_help()
        return 0

    checks = [name.strip() for name in args.checks.split(",") if name.strip()] or None
    try:
        result = scan(
            args.target,
            checks=checks,
            timeout=args.timeout,
            workers=args.workers,
            url_validator=_cli_validator,
        )
    except ValueError as exc:
        print(f"weblens: {exc}", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(f"weblens: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("weblens: interrupted", file=sys.stderr)
        return 130

    colorize = not args.no_color and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    if args.quiet:
        counts = result.counts()
        print(
            f"{result.target}: score {result.score}/100 (grade {result.grade}) — "
            f"{counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, "
            f"{counts['low']} low, {counts['info']} info"
        )
    else:
        print(report.render_terminal(result, colorize=colorize))

    if args.json_path:
        Path(args.json_path).write_text(report.to_json(result), encoding="utf-8")
        print(f"JSON report written to {args.json_path}", file=sys.stderr)
    if args.md_path:
        Path(args.md_path).write_text(report.render_markdown(result), encoding="utf-8")
        print(f"Markdown report written to {args.md_path}", file=sys.stderr)

    if args.fail_on:
        threshold = Severity(args.fail_on)
        if any(finding.severity.rank <= threshold.rank for finding in result.findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
