"""CVE intelligence via the NIST NVD API 2.0 with local cache, rate limiting, retry and offline mode."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TTL_SECONDS = 24 * 60 * 60
MIN_INTERVAL_WITH_KEY = 0.6
MIN_INTERVAL_WITHOUT_KEY = 6.0

_last_request = 0.0


class CveLookupError(RuntimeError):
    """Raised when a CVE cannot be fetched and no cached copy exists."""


def _cache_path() -> Path:
    return Path(os.environ.get("WHITEHAT_CVE_CACHE", "~/.config/whitehat-mcp/cve-cache.json")).expanduser()


def _load_cache() -> dict:
    path = _cache_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_cache(cache: dict) -> None:
    path = _cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache), encoding="utf-8")
    except OSError:
        pass


def default_fetcher(url: str, params: dict, api_key: str | None, timeout: float = 15.0) -> dict:
    global _last_request
    interval = MIN_INTERVAL_WITH_KEY if api_key else MIN_INTERVAL_WITHOUT_KEY
    wait = interval - (time.monotonic() - _last_request)
    if wait > 0:
        time.sleep(wait)
    request = urllib.request.Request(f"{url}?{urllib.parse.urlencode(params)}", headers={"User-Agent": "whitehat-mcp"})
    if api_key:
        request.add_header("apiKey", api_key)
    _last_request = time.monotonic()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _metric(metrics: dict, key: str) -> dict | None:
    items = metrics.get(key)
    if not isinstance(items, list) or not items:
        return None
    data = items[0].get("cvssData") or {}
    if not data:
        return None
    return {
        "score": data.get("baseScore"),
        "severity": data.get("baseSeverity"),
        "vector": data.get("vectorString"),
    }


def parse_nvd_vulnerability(item: dict) -> dict:
    cve = item.get("cve") or {}
    descriptions = cve.get("descriptions") or []
    description = next((entry.get("value", "") for entry in descriptions if entry.get("lang") == "en"), "")
    metrics = cve.get("metrics") or {}
    weaknesses = cve.get("weaknesses") or []
    cwes: list[str] = []
    for weakness in weaknesses:
        for desc in weakness.get("description") or []:
            value = desc.get("value", "")
            if value and value not in cwes:
                cwes.append(value)
    references = [ref.get("url", "") for ref in cve.get("references") or [] if ref.get("url")]
    return {
        "id": cve.get("id", ""),
        "description": description,
        "cvss_v31": _metric(metrics, "cvssMetricV31"),
        "cvss_v40": _metric(metrics, "cvssMetricV40"),
        "cwes": cwes,
        "references": references,
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
    }


def lookup_cve(
    cve_id: str,
    *,
    offline: bool = False,
    ttl_seconds: int | None = None,
    api_key: str | None = None,
    fetcher: Callable[[str, dict, str | None], dict] | None = None,
    retries: int = 3,
) -> dict:
    """Look up one CVE ID. Uses the cache when fresh, falls back to cache in offline mode, retries transient errors."""
    cve_id = (cve_id or "").strip().upper()
    if not cve_id.startswith("CVE-"):
        raise CveLookupError(f"invalid CVE id: {cve_id!r}")
    ttl = DEFAULT_TTL_SECONDS if ttl_seconds is None else ttl_seconds

    cache = _load_cache()
    entry = cache.get(cve_id)
    if isinstance(entry, dict):
        age = time.time() - float(entry.get("fetched_at", 0))
        if age < ttl:
            result = dict(entry["data"])
            result["cached"] = True
            return result

    if offline:
        if isinstance(entry, dict):
            result = dict(entry["data"])
            result["cached"] = True
            return result
        raise CveLookupError(f"offline mode and {cve_id} is not cached")

    fetch = fetcher or default_fetcher
    key = api_key if api_key is not None else os.environ.get("NVD_API_KEY") or None
    last_error: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            payload = fetch(NVD_URL, {"cveId": cve_id}, key)
            vulnerabilities = payload.get("vulnerabilities") if isinstance(payload, dict) else None
            if not vulnerabilities:
                raise CveLookupError(f"{cve_id} was not found in NVD")
            data = parse_nvd_vulnerability(vulnerabilities[0])
            cache[cve_id] = {"fetched_at": time.time(), "data": data}
            _save_cache(cache)
            result = dict(data)
            result["cached"] = False
            return result
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code == 429:
                time.sleep(min(2 ** attempt, 8))
                continue
            if exc.code >= 500:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise CveLookupError(f"NVD HTTP error {exc.code} for {cve_id}") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_error = exc
            time.sleep(min(2 ** attempt, 8))
        except CveLookupError:
            raise
    if isinstance(entry, dict):
        result = dict(entry["data"])
        result["cached"] = True
        return result
    raise CveLookupError(f"could not fetch {cve_id}: {last_error}")


def match_product(text: str, product: str, version: str = "") -> str:
    """Classify a loose product/version match. Never returns 'confirmed'."""
    haystack = (text or "").lower()
    if not product or product.lower() not in haystack:
        return "no_match"
    if version and version not in haystack:
        return "possible"
    return "possible"
