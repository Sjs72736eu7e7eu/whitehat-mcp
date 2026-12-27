from __future__ import annotations

import difflib
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin

from ..fetch import FetchResult
from ..model import Finding, Severity


def _contains_git_config(response: FetchResult) -> bool:
    return b"[core]" in response.body


def _contains_git_head(response: FetchResult) -> bool:
    body = response.body.strip()
    return body.startswith(b"ref:") or bool(re.fullmatch(rb"[0-9a-f]{40}", body))


def _contains_env(response: FetchResult) -> bool:
    return bool(re.search(rb"^[A-Za-z_][A-Za-z0-9_]*=", response.body, re.MULTILINE))


def _is_sqlite(response: FetchResult) -> bool:
    return response.body.startswith(b"SQLite format 3\x00")


def _is_zip(response: FetchResult) -> bool:
    return response.body.startswith(b"PK\x03\x04")


def _is_gzip(response: FetchResult) -> bool:
    return response.body.startswith(b"\x1f\x8b")


def _is_sql_dump(response: FetchResult) -> bool:
    return b"CREATE TABLE" in response.body or b"INSERT INTO" in response.body


def _is_phpinfo(response: FetchResult) -> bool:
    lower = response.body.lower()
    return b"phpinfo" in lower or b"php version" in lower


def _is_apache_status(response: FetchResult) -> bool:
    return b"Apache Server Status" in response.body


def _is_spring_env(response: FetchResult) -> bool:
    return b"propertySources" in response.body


def _is_openapi(response: FetchResult) -> bool:
    text = response.text
    return '"openapi"' in text or '"swagger"' in text


def _is_ds_store(response: FetchResult) -> bool:
    return b"Bud1" in response.body[:64]


def _is_docker_compose(response: FetchResult) -> bool:
    return b"services:" in response.body and (b"image:" in response.body or b"container_name:" in response.body)


def _is_aws_credentials(response: FetchResult) -> bool:
    return b"aws_access_key_id" in response.body


@dataclass(frozen=True)
class Probe:
    id: str
    path: str
    severity: Severity
    title: str
    description: str
    remediation: str
    validator: Callable[[FetchResult], bool] | None = None


PROBES = [
    Probe(
        "exposed-git-config",
        "/.git/config",
        Severity.CRITICAL,
        "Exposed Git configuration",
        "The web server returns the repository's .git/config file. It discloses remote URLs and may contain credentials or tokens.",
        "Deny requests to /.git/ at the web server and never deploy the repository into the web root.",
        _contains_git_config,
    ),
    Probe(
        "exposed-git-head",
        "/.git/HEAD",
        Severity.HIGH,
        "Exposed Git repository",
        "The web server returns .git/HEAD, so the full source history can likely be downloaded.",
        "Deny requests to /.git/ at the web server and remove the repository from the web root.",
        _contains_git_head,
    ),
    Probe(
        "exposed-env-file",
        "/.env",
        Severity.CRITICAL,
        "Exposed environment file",
        "The .env file is publicly readable. It usually contains database passwords, API keys and application secrets.",
        "Block dotfiles at the web server, rotate every secret in the file and never ship .env to production web roots.",
        _contains_env,
    ),
    Probe(
        "exposed-svn-metadata",
        "/.svn/wc.db",
        Severity.HIGH,
        "Exposed Subversion metadata",
        "The .svn working copy database is publicly readable, exposing source code.",
        "Block access to .svn directories and do not deploy working copies.",
        _is_sqlite,
    ),
    Probe(
        "exposed-ds-store",
        "/.DS_Store",
        Severity.MEDIUM,
        "Exposed macOS .DS_Store file",
        "The .DS_Store file lists directory contents and file names that may not be linked anywhere.",
        "Block dotfiles at the web server and remove .DS_Store before deploying.",
        _is_ds_store,
    ),
    Probe(
        "exposed-backup-zip",
        "/backup.zip",
        Severity.HIGH,
        "Exposed backup archive",
        "A ZIP backup is publicly downloadable and likely contains source code or data.",
        "Move backups outside the web root and require authentication to download them.",
        _is_zip,
    ),
    Probe(
        "exposed-backup-tar",
        "/backup.tar.gz",
        Severity.HIGH,
        "Exposed backup archive",
        "A compressed backup is publicly downloadable and likely contains source code or data.",
        "Move backups outside the web root and require authentication to download them.",
        _is_gzip,
    ),
    Probe(
        "exposed-sql-dump",
        "/db.sql",
        Severity.HIGH,
        "Exposed SQL dump",
        "A database dump is publicly downloadable, exposing schema and data.",
        "Remove database dumps from the web root.",
        _is_sql_dump,
    ),
    Probe(
        "exposed-sql-dump-alt",
        "/dump.sql",
        Severity.HIGH,
        "Exposed SQL dump",
        "A database dump is publicly downloadable, exposing schema and data.",
        "Remove database dumps from the web root.",
        _is_sql_dump,
    ),
    Probe(
        "exposed-phpinfo",
        "/phpinfo.php",
        Severity.MEDIUM,
        "Exposed phpinfo() page",
        "phpinfo() discloses PHP configuration, module versions, environment variables and paths.",
        "Remove phpinfo scripts from production servers.",
        _is_phpinfo,
    ),
    Probe(
        "exposed-apache-status",
        "/server-status",
        Severity.MEDIUM,
        "Exposed Apache server-status page",
        "mod_status discloses active requests, client addresses and internal URLs.",
        "Restrict /server-status to localhost or disable mod_status.",
        _is_apache_status,
    ),
    Probe(
        "exposed-spring-actuator-env",
        "/actuator/env",
        Severity.HIGH,
        "Exposed Spring Boot actuator environment",
        "The Spring Boot actuator env endpoint exposes configuration properties including secrets.",
        "Restrict actuator endpoints or disable them in production.",
        _is_spring_env,
    ),
    Probe(
        "exposed-docker-compose",
        "/docker-compose.yml",
        Severity.MEDIUM,
        "Exposed docker-compose file",
        "The deployment manifest is publicly readable and reveals services, images and sometimes credentials.",
        "Remove deployment manifests from the web root.",
        _is_docker_compose,
    ),
    Probe(
        "exposed-aws-credentials",
        "/.aws/credentials",
        Severity.CRITICAL,
        "Exposed AWS credentials file",
        "An AWS shared credentials file is publicly readable. Anyone can use those keys.",
        "Revoke the exposed keys immediately, then block paths to credentials files at the web server.",
        _is_aws_credentials,
    ),
    Probe(
        "exposed-api-schema",
        "/openapi.json",
        Severity.LOW,
        "Public API schema",
        "An OpenAPI/Swagger schema is publicly readable, which maps every endpoint for an attacker.",
        "Restrict the schema to authenticated users or keep it on internal documentation only.",
        _is_openapi,
    ),
]

LISTING_PATHS = ("/uploads/", "/files/", "/backup/", "/logs/", "/images/")


def _normalize(text: str, path: str) -> str:
    return text.replace(path, "/").lower()


def _is_soft_404(candidate: FetchResult, baseline: FetchResult, candidate_path: str, baseline_path: str) -> bool:
    if not baseline.ok or baseline.status != 200:
        return False
    candidate_text = _normalize(candidate.text[:4096], candidate_path)
    baseline_text = _normalize(baseline.text[:4096], baseline_path)
    ratio = difflib.SequenceMatcher(None, candidate_text, baseline_text).ratio()
    return ratio >= 0.9


def check(ctx) -> list[Finding]:
    findings: list[Finding] = []
    baseline_path = f"/weblens-not-found-{uuid.uuid4().hex[:12]}"
    baseline = ctx.fetch(urljoin(ctx.target, baseline_path))

    def run_probe(probe: Probe):
        result = ctx.fetch(urljoin(ctx.target, probe.path))
        if not result.ok or result.status != 200:
            return None
        if _is_soft_404(result, baseline, probe.path, baseline_path):
            return None
        if probe.validator is not None and not probe.validator(result):
            return None
        return result

    with ThreadPoolExecutor(max_workers=max(1, ctx.workers)) as pool:
        results = list(pool.map(run_probe, PROBES))

    for probe, result in zip(PROBES, results):
        if result is None:
            continue
        findings.append(
            Finding(
                id=probe.id,
                title=probe.title,
                severity=probe.severity,
                description=probe.description,
                remediation=probe.remediation,
                evidence=f"HTTP 200 for {probe.path} ({len(result.body)} bytes)",
                url=urljoin(ctx.target, probe.path),
                check="files",
            )
        )

    def check_listing(path: str):
        result = ctx.fetch(urljoin(ctx.target, path))
        if result.ok and result.status == 200 and b"Index of /" in result.body[:8192]:
            return result
        return None

    with ThreadPoolExecutor(max_workers=max(1, ctx.workers)) as pool:
        listing_results = list(pool.map(check_listing, LISTING_PATHS))

    for path, result in zip(LISTING_PATHS, listing_results):
        if result is None:
            continue
        findings.append(
            Finding(
                id="directory-listing-enabled",
                title="Directory listing is enabled",
                severity=Severity.MEDIUM,
                description="The server returns an auto-generated index that may expose files not meant to be public.",
                remediation="Disable auto-indexing (Options -Indexes in Apache, autoindex off in nginx).",
                evidence=f"HTTP 200 for {path} contains an 'Index of /' listing",
                url=urljoin(ctx.target, path),
                check="files",
            )
        )

    robots = ctx.fetch(urljoin(ctx.target, "/robots.txt"))
    if robots.ok and robots.status == 200 and b"user-agent" in robots.body.lower():
        disallowed = [
            line.strip()
            for line in robots.text.splitlines()
            if line.strip().lower().startswith(("disallow:", "allow:"))
        ][:8]
        evidence = "robots.txt present"
        if disallowed:
            evidence += "; " + "; ".join(disallowed)
        findings.append(
            Finding(
                id="robots-txt-present",
                title="robots.txt is present",
                severity=Severity.INFO,
                description="robots.txt is readable and can reveal paths the site would rather keep out of search engines.",
                remediation="Do not rely on robots.txt to hide sensitive paths; require authentication instead.",
                evidence=evidence,
                url=urljoin(ctx.target, "/robots.txt"),
                check="files",
            )
        )

    return findings
