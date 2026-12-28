"""HTTP client that only ever connects to addresses approved by an explicit validator.

Every request (including each redirect hop) goes through a caller-supplied validator that
returns the IP addresses it authorised. The connection is pinned to one of those addresses:
a second DNS answer cannot change where the packet goes, so DNS rebinding and redirect-based
SSRF are decided by the validator instead of by whoever answers the next lookup.

There is deliberately no module-level "current validator" state: worker threads receive the
validator as a plain argument, so a thread pool cannot lose the security context.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

DEFAULT_USER_AGENT = "WebLens/0.1 (+https://github.com/Sjs72736eu7e7eu/weblens)"
MAX_BODY = 256 * 1024
MAX_REDIRECTS = 5
REDIRECT_STATUSES = (301, 302, 303, 307, 308)

UrlValidator = Callable[[str], list[str]]


class FetchBlocked(ValueError):
    """Raised when a URL cannot be authorised or has no validated destination."""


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


def _normalize_headers(pairs) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for key, value in pairs:
        out.setdefault(key.lower(), []).append(value)
    return out


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection whose socket is opened to a pre-validated IP address."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a validated IP while keeping SNI and certificate hostname checks."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


@dataclass(frozen=True)
class _Destination:
    scheme: str
    host: str
    port: int
    path: str
    addresses: tuple[str, ...]


def _parse_destination(url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise FetchBlocked(f"unsupported scheme: {parts.scheme!r}")
    host = parts.hostname or ""
    if not host:
        raise FetchBlocked("missing host")
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return scheme, host, port, path


def _authorize(url: str, validator: UrlValidator | None) -> _Destination:
    if validator is None:
        raise FetchBlocked("refused: no URL validation context was provided for this request")
    scheme, host, port, path = _parse_destination(url)
    addresses = validator(url)
    if not isinstance(addresses, (list, tuple)) or not addresses:
        raise FetchBlocked("refused: target validation returned no approved address")
    clean = tuple(str(address) for address in addresses if str(address).strip())
    if not clean:
        raise FetchBlocked("refused: target validation returned no approved address")
    return _Destination(scheme=scheme, host=host, port=port, path=path, addresses=clean)


def _host_header(host: str, port: int, scheme: str) -> str:
    name = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80
    return name if port == default_port else f"{name}:{port}"


def _request_once(
    destination: _Destination,
    method: str,
    headers: dict[str, str],
    timeout: float,
    max_body: int,
) -> FetchResult:
    request_headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*", "Connection": "close"}
    request_headers["Host"] = _host_header(destination.host, destination.port, destination.scheme)
    request_headers.update(headers or {})
    last_error: Exception | None = None
    for address in destination.addresses:
        connection: http.client.HTTPConnection | None = None
        try:
            if destination.scheme == "https":
                context = ssl.create_default_context()
                connection = _PinnedHTTPSConnection(
                    destination.host, destination.port, address, timeout, context
                )
            else:
                connection = _PinnedHTTPConnection(destination.host, destination.port, address, timeout)
            connection.request(method, destination.path, headers=request_headers)
            response = connection.getresponse()
            body = response.read(max_body)
            return FetchResult(
                ok=True,
                url=f"{destination.scheme}://{_host_header(destination.host, destination.port, destination.scheme)}{destination.path}",
                status=response.status,
                headers=_normalize_headers(response.getheaders()),
                body=body,
            )
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
    return FetchResult(ok=False, url="", error=str(last_error) if last_error else "connection failed")


def fetch(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_body: int = MAX_BODY,
    validator: UrlValidator | None = None,
    max_redirects: int = MAX_REDIRECTS,
) -> FetchResult:
    """Fetch a URL, validating and pinning every hop through `validator`."""
    started = time.monotonic()
    current_url = url
    for _hop in range(max_redirects + 1):
        try:
            destination = _authorize(current_url, validator)
        except Exception as exc:  # noqa: BLE001 - every authorisation failure is reported as data
            return FetchResult(
                ok=False,
                url=current_url,
                error=str(exc),
                elapsed_ms=(time.monotonic() - started) * 1000,
            )
        result = _request_once(destination, method, headers or {}, timeout, max_body)
        result.elapsed_ms = (time.monotonic() - started) * 1000
        if not result.ok:
            return result
        location = result.header("location")
        if result.status in REDIRECT_STATUSES and location:
            current_url = urljoin(current_url, location)
            continue
        return result
    return FetchResult(
        ok=False,
        url=current_url,
        error=f"too many redirects (max {max_redirects})",
        elapsed_ms=(time.monotonic() - started) * 1000,
    )
