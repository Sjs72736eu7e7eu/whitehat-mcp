from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

DEFAULT_USER_AGENT = "WebLens/0.1 (+https://github.com/Sjs72736eu7e7eu/weblens)"
MAX_BODY = 256 * 1024


@dataclass
class FetchResult:
    ok: bool
    url: str
    status: int = 0
    headers: dict[str, list[str]] = field(default_factory=dict)
    body: bytes = b""
    error: str = ""
    elapsed_ms: float = 0.0

    def header(self, name: str, default: str = "") -> str:
        values = self.headers.get(name.lower())
        return values[0] if values else default

    def headers_all(self, name: str) -> list[str]:
        return list(self.headers.get(name.lower(), []))

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def _normalize_headers(headers) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for key, value in headers.items():
        out.setdefault(key.lower(), []).append(value)
    return out


def fetch(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_body: int = MAX_BODY,
) -> FetchResult:
    request_headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*"}
    if headers:
        request_headers.update(headers)
    request = Request(url, method=method, headers=request_headers)
    started = time.monotonic()
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read(max_body)
            elapsed = (time.monotonic() - started) * 1000
            return FetchResult(
                ok=True,
                url=response.geturl(),
                status=response.status,
                headers=_normalize_headers(response.headers),
                body=body,
                elapsed_ms=elapsed,
            )
    except HTTPError as exc:
        try:
            body = exc.read(max_body)
        except Exception:
            body = b""
        elapsed = (time.monotonic() - started) * 1000
        return FetchResult(
            ok=True,
            url=exc.geturl() or url,
            status=exc.code,
            headers=_normalize_headers(exc.headers),
            body=body,
            elapsed_ms=elapsed,
        )
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        elapsed = (time.monotonic() - started) * 1000
        return FetchResult(ok=False, url=url, error=str(exc), elapsed_ms=elapsed)
