from __future__ import annotations

from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from ..fetch import FetchResult, fetch


@dataclass
class ScanContext:
    target: str
    response: FetchResult
    timeout: float = 10.0
    workers: int = 8
    fetch_fn: Callable[..., FetchResult] | None = None

    @property
    def scheme(self) -> str:
        return urlsplit(self.target).scheme.lower()

    def fetch(self, url: str, **kwargs) -> FetchResult:
        fn = self.fetch_fn or fetch
        kwargs.setdefault("timeout", self.timeout)
        return fn(url, **kwargs)
