"""Centralized scan job orchestration: queueing, concurrency limits, cancellation and persistence."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

TERMINAL_STATES = ("completed", "failed", "cancelled")
JOB_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def is_valid_job_id(value) -> bool:
    """A job id is a short opaque token; anything else is untrusted input."""
    return isinstance(value, str) and bool(JOB_ID_PATTERN.fullmatch(value))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class ScanJob:
    id: str
    target: str
    options: dict = field(default_factory=dict)
    principal: str = "local"
    status: str = "queued"
    created_at: str = ""
    started_at: str = ""
    finished_at: str = ""
    error: str = ""
    report: dict | None = None

    def summary(self) -> dict:
        summary = {
            "id": self.id,
            "target": self.target,
            "options": self.options,
            "principal": self.principal,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error": self.error,
        }
        if self.report:
            summary["score"] = self.report.get("score")
            summary["grade"] = self.report.get("grade")
            summary["counts"] = self.report.get("counts")
        return summary

    def to_dict(self) -> dict:
        data = self.summary()
        data["report"] = self.report
        return data


class ScanManager:
    """Runs scan jobs on a bounded thread pool and persists their metadata as JSON files."""

    def __init__(
        self,
        max_concurrent: int | None = None,
        scan_dir: str | Path | None = None,
        max_jobs: int = 100,
        max_per_principal: int | None = None,
    ) -> None:
        if max_concurrent is None:
            max_concurrent = int(os.environ.get("WHITEHAT_MAX_CONCURRENT", "2") or 2)
        self.max_concurrent = max(1, int(max_concurrent))
        if max_per_principal is None:
            raw = os.environ.get("WHITEHAT_MAX_PER_PRINCIPAL", "").strip()
            max_per_principal = int(raw) if raw.isdigit() else None
        self.max_per_principal = max_per_principal
        self.max_jobs = max(1, max_jobs)
        self.scan_dir = Path(
            scan_dir or os.environ.get("WHITEHAT_SCAN_DIR", "~/.config/whitehat-mcp/scans")
        ).expanduser()
        self.scan_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] = {}
        self._futures: dict[str, Future] = {}
        self._cancels: dict[str, threading.Event] = {}
        self._pool = ThreadPoolExecutor(max_workers=self.max_concurrent, thread_name_prefix="whitehat-scan")
        self._recover()

    # ------------------------------------------------------------------ persistence

    def _path(self, job_id: str) -> Path:
        """Return the metadata path for a job id after proving it stays inside the scan directory."""
        if not is_valid_job_id(job_id):
            raise ValueError(f"invalid job id: {job_id!r}")
        base = self.scan_dir.resolve()
        candidate = (base / f"{job_id}.json").resolve()
        if candidate.parent != base:
            raise ValueError(f"invalid job id: {job_id!r}")
        return candidate

    def _save(self, job: ScanJob) -> None:
        try:
            target = self._path(job.id)
        except ValueError:
            return
        temp = target.with_name(f"{target.name}.{threading.get_ident()}.tmp")
        try:
            temp.write_text(json.dumps(job.to_dict(), indent=2), encoding="utf-8")
            os.replace(temp, target)
        except OSError:
            pass

    def _recover(self) -> None:
        """Load persisted jobs and mark interrupted ones as failed.

        Persisted files are untrusted input: symlinks, files outside the scan directory, malformed
        metadata and job ids that are not plain identifiers are skipped instead of being loaded or
        written back.
        """
        base = self.scan_dir.resolve()
        for path in sorted(base.glob("*.json")):
            if path.is_symlink():
                continue
            try:
                resolved = path.resolve()
                if resolved.parent != base:
                    continue
                data = json.loads(resolved.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            job_id = data.get("id") or path.stem
            if not is_valid_job_id(job_id):
                continue
            job = ScanJob(
                id=job_id,
                target=str(data.get("target", "")),
                options=dict(data.get("options") or {}),
                principal=str(data.get("principal", "local")),
                status=str(data.get("status", "failed")),
                created_at=str(data.get("created_at", "")),
                started_at=str(data.get("started_at", "")),
                finished_at=str(data.get("finished_at", "")),
                error=str(data.get("error", "")),
                report=data.get("report"),
            )
            if job.status not in TERMINAL_STATES:
                job.status = "failed"
                job.error = "interrupted before completion; recovered on restart"
                job.finished_at = _now()
                self._save(job)
            self._jobs[job.id] = job

    # ------------------------------------------------------------------ lifecycle

    def submit(
        self,
        target: str,
        runner: Callable[[threading.Event], dict],
        options: dict | None = None,
        job_id: str | None = None,
        principal: str = "local",
    ) -> ScanJob:
        """Queue a new scan job. `runner` receives a cancel event and returns the report dict."""
        if self.max_per_principal is not None:
            with self._lock:
                active = [
                    existing
                    for existing in self._jobs.values()
                    if existing.principal == principal and existing.status in ("queued", "running")
                ]
            if len(active) >= self.max_per_principal:
                raise RuntimeError(
                    f"principal {principal} reached its concurrent scan quota ({self.max_per_principal})"
                )
        if job_id is not None and not is_valid_job_id(job_id):
            raise ValueError(f"invalid job id: {job_id!r}")
        job = ScanJob(
            id=job_id or uuid.uuid4().hex[:12],
            target=target,
            options=dict(options or {}),
            principal=principal,
            created_at=_now(),
        )
        cancel_event = threading.Event()
        with self._lock:
            self._jobs[job.id] = job
            self._cancels[job.id] = cancel_event
            self._evict_old_jobs()
            self._save(job)
            future = self._pool.submit(self._execute, job, runner, cancel_event)
            self._futures[job.id] = future
        return job

    def _execute(self, job: ScanJob, runner: Callable[[threading.Event], dict], cancel_event: threading.Event) -> None:
        with self._lock:
            if cancel_event.is_set():
                job.status = "cancelled"
                job.finished_at = _now()
                self._save(job)
                return
            job.status = "running"
            job.started_at = _now()
            self._save(job)
        try:
            report = runner(cancel_event)
            job.report = report
            final_status = "cancelled" if cancel_event.is_set() else "completed"
        except Exception as exc:  # noqa: BLE001 - report every failure instead of crashing the worker
            final_status = "failed"
            job.error = f"{type(exc).__name__}: {exc}"
        with self._lock:
            job.status = final_status
            job.finished_at = _now()
            self._save(job)

    def _evict_old_jobs(self) -> None:
        finished = [job for job in self._jobs.values() if job.status in TERMINAL_STATES]
        finished.sort(key=lambda item: item.finished_at or item.created_at)
        while len(self._jobs) > self.max_jobs and finished:
            victim = finished.pop(0)
            self._jobs.pop(victim.id, None)
            self._futures.pop(victim.id, None)
            self._cancels.pop(victim.id, None)
            try:
                self._path(victim.id).unlink(missing_ok=True)
            except (OSError, ValueError):
                pass

    # ------------------------------------------------------------------ queries

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def status(self, job_id: str) -> dict | None:
        job = self.get(job_id)
        return job.summary() if job else None

    def result(self, job_id: str) -> dict | None:
        job = self.get(job_id)
        return job.report if job else None

    def list_jobs(self, limit: int = 50) -> list[dict]:
        with self._lock:
            jobs = sorted(self._jobs.values(), key=lambda item: item.created_at, reverse=True)
        return [job.summary() for job in jobs[:limit]]

    def wait(self, job_id: str, timeout: float | None = None) -> dict | None:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            with self._lock:
                job = self._jobs.get(job_id)
                if job is None:
                    return None
                if job.status in TERMINAL_STATES:
                    return job.summary()
                if deadline is not None and time.monotonic() >= deadline:
                    return job.summary()
            time.sleep(0.05)

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            cancel_event = self._cancels.get(job_id)
            job = self._jobs.get(job_id)
            if cancel_event is None or job is None or job.status in TERMINAL_STATES:
                return False
            cancel_event.set()
            future = self._futures.get(job_id)
            if future is not None:
                future.cancel()
            if job.status == "queued":
                job.status = "cancelled"
                job.finished_at = _now()
                self._save(job)
            return True

    def shutdown(self, wait: bool = False) -> None:
        for event in list(self._cancels.values()):
            event.set()
        self._pool.shutdown(wait=wait, cancel_futures=True)


_manager: ScanManager | None = None
_manager_lock = threading.Lock()


def get_manager() -> ScanManager:
    """Return the process-wide ScanManager, creating it on first use."""
    global _manager
    with _manager_lock:
        if _manager is None:
            _manager = ScanManager()
        return _manager


def reset_manager() -> None:
    """Drop the process-wide manager (used by tests)."""
    global _manager
    with _manager_lock:
        if _manager is not None:
            _manager.shutdown(wait=False)
        _manager = None
