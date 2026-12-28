"""Regression tests for the ten findings of the hard security assessment.

Every test exercises the real code path (no mocked security decisions except DNS answers and
socket creation where noted) against local fixtures only.
"""

from __future__ import annotations

import inspect
import json
import os
import socket
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from whitehat_mcp import dashboard, dns_security, scan_manager, server, tools
from whitehat_mcp.auth import resolve_principal
from whitehat_mcp.policy import ScopeError, ScopePolicy
from whitehat_mcp.sanitize import sanitize_text
from whitehat_mcp.scan_manager import ScanManager
from whitehat_mcp.webaudit.checks import files as files_check
from whitehat_mcp.webaudit.checks.base import ScanContext
from whitehat_mcp.webaudit.fetch import fetch

TOKENS = {
    "tok-alice": {"name": "alice", "targets": ["127.0.0.1"], "allow_localhost": True, "tools": ["web_audit"]},
    "tok-bob": {"name": "bob", "targets": ["127.0.0.1"], "allow_localhost": True, "tools": ["web_audit"]},
    "tok-admin": {"name": "root", "admin": True, "targets": ["127.0.0.1"], "allow_localhost": True},
}


def _policy_validator(policy: ScopePolicy):
    def validate(url: str) -> list[str]:
        _host, addresses = policy.enforce_resolved(url)
        return addresses

    return validate


class _LocalServer:
    def __init__(self, handler_cls):
        self.handler_cls = handler_cls
        self.httpd = None
        self.thread = None

    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.handler_cls)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _handler(routes):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def _send(self, status, headers, body=b""):
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            status, headers, body = routes.get(self.path, (404, [], b"not found"))
            self._send(status, headers, body)

        do_OPTIONS = do_GET

    return Handler


PRIVATE_URL = "http://10.255.255.1:9/loot"


class Finding1WorkerThreadRedirectTests(unittest.TestCase):
    """Finding 1: redirect validation must not depend on ContextVar propagation into worker threads."""

    def test_worker_thread_probe_redirect_to_private_ip_is_blocked(self):
        routes = {"/.env": (302, [("Location", PRIVATE_URL)], b"")}
        policy = ScopePolicy(allowed=("127.0.0.1",), allow_localhost=True)
        validate = _policy_validator(policy)
        with _LocalServer(_handler(routes)) as site:
            initial = fetch(site.url, validator=validate)
            self.assertTrue(initial.ok)
            ctx = ScanContext(target=site.url, response=initial, workers=4, url_validator=validate)
            findings = files_check.check(ctx)
        ids = [finding.id for finding in findings]
        self.assertNotIn("exposed-env-file", ids)

    def test_worker_thread_fetch_gets_the_validator_explicitly(self):
        def probe() -> str:
            return fetch(PRIVATE_URL, validator=_policy_validator(ScopePolicy(allowed=("127.0.0.1",)))).error

        with ThreadPoolExecutor(max_workers=2) as pool:
            errors = list(pool.map(lambda _i: probe(), range(2)))
        for error in errors:
            self.assertIn("private or reserved", error)

    def test_fetch_without_a_validator_fails_closed(self):
        result = fetch("http://127.0.0.1/")
        self.assertFalse(result.ok)
        self.assertIn("no URL validation context", result.error)


class Finding2DnsRebindingTests(unittest.TestCase):
    """Finding 2: the connection must be pinned to the address that was validated."""

    def test_second_dns_answer_cannot_change_the_destination(self):
        policy = ScopePolicy(allowed=("rebind.test",))
        validate = _policy_validator(policy)
        answers = {"n": 0}
        real_getaddrinfo = socket.getaddrinfo
        connected: list[tuple[str, int]] = []

        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host == "rebind.test":
                answers["n"] += 1
                address = "93.184.216.34" if answers["n"] == 1 else "127.0.0.1"
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))]
            return real_getaddrinfo(host, port, *args, **kwargs)

        def fake_create_connection(address, *args, **kwargs):
            connected.append((address[0], address[1]))
            raise OSError("connection refused in test")

        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", side_effect=fake_getaddrinfo), \
                mock.patch("whitehat_mcp.webaudit.fetch.socket.create_connection", side_effect=fake_create_connection):
            result = fetch("http://rebind.test:8443/", validator=validate, timeout=1.0)

        self.assertFalse(result.ok)
        self.assertTrue(connected, "the pinned connection attempt should have been made")
        self.assertEqual({address for address, _port in connected}, {"93.184.216.34"})

    def test_rebinding_to_loopback_is_blocked_before_connecting(self):
        policy = ScopePolicy(allowed=("rebind.test",))
        with mock.patch(
            "whitehat_mcp.dns_security.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
        ):
            with self.assertRaises(ScopeError):
                policy.enforce_resolved("http://rebind.test/")


class Finding3CgnatClassificationTests(unittest.TestCase):
    """Finding 3: RFC 6598 shared address space must not be treated as global."""

    def test_boundaries(self):
        for address in ("100.64.0.0", "100.64.0.1", "100.100.100.200", "100.127.255.255"):
            self.assertEqual(dns_security.classify(address), "cgnat", address)
        self.assertEqual(dns_security.classify("100.128.0.0"), "global")

    def test_policy_blocks_cgnat_by_default(self):
        policy = ScopePolicy(allowed=("cgnat.example",))
        with mock.patch(
            "whitehat_mcp.dns_security.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.10.20", 0))],
        ):
            with self.assertRaises(ScopeError) as context:
                policy.enforce("http://cgnat.example/")
        self.assertIn("cgnat", str(context.exception))

    def test_documentation_ranges_are_reserved(self):
        self.assertEqual(dns_security.classify("192.0.2.10"), "reserved")
        self.assertEqual(dns_security.classify("198.51.100.10"), "reserved")
        self.assertEqual(dns_security.classify("2001:db8::1"), "reserved")


class Finding4EmptyTokenTests(unittest.TestCase):
    """Finding 4: an empty token must never fall back to the unrestricted local principal."""

    def test_empty_and_whitespace_tokens_are_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(TOKENS), "WHITEHAT_ALLOWED_TARGETS": "127.0.0.1", "WHITEHAT_ALLOW_LOCALHOST": "1"}, clear=False):
            for bad in ("", "   ", "\t", None):
                if bad is None:
                    with self.assertRaises(PermissionError):
                        resolve_principal(None)
                else:
                    with self.assertRaises(PermissionError):
                        resolve_principal(bad)

    def test_empty_token_cannot_bypass_tool_policy(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(TOKENS), "WHITEHAT_ALLOWED_TARGETS": "127.0.0.1", "WHITEHAT_ALLOW_LOCALHOST": "1"}, clear=False):
            with self.assertRaises((PermissionError, ScopeError)):
                tools.enforce_scope("http://127.0.0.1/", token="", tool="sql_injection_scan")

    def test_local_principal_requires_explicit_opt_in_when_tokens_exist(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(TOKENS), "WHITEHAT_ALLOW_LOCAL": "1"}, clear=False):
            principal = resolve_principal(None)
        self.assertEqual(principal.name, "local")

    def test_invalid_token_is_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(TOKENS)}, clear=False):
            with self.assertRaises(PermissionError):
                resolve_principal("tok-wrong")


class Finding5JobOwnershipTests(unittest.TestCase):
    """Finding 5: every job operation must be authorised against the calling principal."""

    def setUp(self):
        scan_manager.reset_manager()
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(
            os.environ,
            {
                "WHITEHAT_TOKENS": json.dumps(TOKENS),
                "WHITEHAT_SCAN_DIR": self.tmp.name,
                "WHITEHAT_DNS_LOG": os.path.join(self.tmp.name, "dns.jsonl"),
            },
            clear=False,
        )
        self.env.start()
        manager = scan_manager.get_manager()
        self.job = manager.submit(
            "http://127.0.0.1/",
            lambda _ev: {"target": "http://127.0.0.1/", "score": 100, "grade": "A", "counts": {}, "findings": []},
            principal="bob",
        )
        manager.wait(self.job.id, timeout=5)

    def tearDown(self):
        scan_manager.reset_manager()
        self.env.stop()
        self.tmp.cleanup()

    def test_other_principal_cannot_list_read_cancel_or_export(self):
        listed = server.scan_list(token="tok-alice")
        self.assertEqual([job for job in listed["jobs"] if job["id"] == self.job.id], [])
        for response in (
            server.scan_result(self.job.id, token="tok-alice"),
            server.scan_cancel(self.job.id, token="tok-alice"),
            server.export_report(self.job.id, token="tok-alice"),
            server.scan_status(self.job.id, token="tok-alice"),
        ):
            payload = response if isinstance(response, dict) else {"text": response}
            self.assertNotIn("127.0.0.1", json.dumps(payload))
            self.assertIn("error", payload)

    def test_unauthenticated_callers_get_no_job_data(self):
        self.assertIn("error", server.scan_list())
        response = server.scan_result(self.job.id)
        self.assertIsInstance(response, dict)
        self.assertIn("error", response)

    def test_owner_and_admin_can_access(self):
        listed = server.scan_list(token="tok-bob")
        self.assertTrue(any(job["id"] == self.job.id for job in listed["jobs"]))
        self.assertIn("score", server.scan_result(self.job.id, token="tok-bob"))
        admin_list = server.scan_list(token="tok-admin")
        self.assertTrue(any(job["id"] == self.job.id for job in admin_list["jobs"]))


class Finding6TokenConfigurationTests(unittest.TestCase):
    """Finding 6: a string in 'previous' must not become a set of one-character tokens."""

    def test_string_previous_is_rejected(self):
        config = {"tok-main-1": {"name": "main", "targets": ["127.0.0.1"], "previous": "abcdef"}}
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(config)}, clear=False):
            for guess in "abcdef":
                with self.assertRaises(PermissionError):
                    resolve_principal(guess)

    def test_short_previous_tokens_are_never_accepted(self):
        config = {"tok-main-1": {"name": "main", "targets": ["127.0.0.1"], "previous": ["abc"]}}
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(config)}, clear=False):
            with self.assertRaises(PermissionError):
                resolve_principal("abc")

    def test_list_previous_still_supports_rotation(self):
        config = {"tok-main-1": {"name": "main", "targets": ["127.0.0.1"], "previous": ["tok-previous"]}}
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(config)}, clear=False):
            principal = resolve_principal("tok-previous")
        self.assertEqual(principal.name, "main")

    def test_non_list_previous_types_are_rejected(self):
        for bad in (123, {"a": "b"}, ["short"]):
            config = {"tok-main-1": {"name": "main", "targets": ["127.0.0.1"], "previous": bad}}
            with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(config)}, clear=False):
                with self.assertRaises(PermissionError):
                    resolve_principal("tok-main-1")


class Finding7RecoveryTraversalTests(unittest.TestCase):
    """Finding 7: persisted job metadata is untrusted input during recovery."""

    def test_traversal_id_is_not_written_outside(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scan_dir = base / "scans"
            scan_dir.mkdir()
            (scan_dir / "persisted.json").write_text(
                json.dumps({"id": "../escaped", "status": "running", "target": "x"}), encoding="utf-8"
            )
            manager = ScanManager(scan_dir=scan_dir, max_concurrent=1)
            manager.shutdown(wait=False)
            self.assertFalse((base / "escaped.json").exists())

    def test_absolute_and_nested_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scan_dir = base / "scans"
            scan_dir.mkdir()
            (scan_dir / "a.json").write_text(
                json.dumps({"id": "/tmp/absolute", "status": "running", "target": "x"}), encoding="utf-8"
            )
            (scan_dir / "b.json").write_text(
                json.dumps({"id": "sub/dir", "status": "running", "target": "x"}), encoding="utf-8"
            )
            manager = ScanManager(scan_dir=scan_dir, max_concurrent=1)
            self.assertEqual(manager.list_jobs(), [])
            manager.shutdown(wait=False)

    def test_symlinked_metadata_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scan_dir = base / "scans"
            scan_dir.mkdir()
            outside = base / "outside.json"
            outside.write_text(json.dumps({"id": "outside-job", "status": "running", "target": "x"}), encoding="utf-8")
            os.symlink(outside, scan_dir / "linked.json")
            manager = ScanManager(scan_dir=scan_dir, max_concurrent=1)
            self.assertEqual(manager.list_jobs(), [])
            manager.shutdown(wait=False)

    def test_valid_persisted_jobs_are_recovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            scan_dir = Path(tmp) / "scans"
            scan_dir.mkdir()
            (scan_dir / "job-1.json").write_text(
                json.dumps({"id": "job-1", "status": "running", "target": "http://127.0.0.1/"}), encoding="utf-8"
            )
            manager = ScanManager(scan_dir=scan_dir, max_concurrent=1)
            job = manager.get("job-1")
            self.assertIsNotNone(job)
            self.assertEqual(job.status, "failed")
            manager.shutdown(wait=False)

    def test_submit_rejects_invalid_job_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager = ScanManager(scan_dir=Path(tmp) / "scans", max_concurrent=1)
            with self.assertRaises(ValueError):
                manager.submit("http://127.0.0.1/", lambda _ev: {}, job_id="../evil")
            manager.shutdown(wait=False)


class Finding8AuthorizationGateTests(unittest.TestCase):
    """Finding 8: every network tool must expose and enforce authorized=true."""

    def test_mcp_tools_expose_authorized_parameter(self):
        for name in ("web_audit", "fingerprint", "subdomain_enum"):
            signature = inspect.signature(getattr(server, name))
            self.assertIn("authorized", signature.parameters, name)

    def test_tools_refuse_without_authorization(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_TARGETS": "127.0.0.1", "WHITEHAT_ALLOW_LOCALHOST": "1"}, clear=False):
            for call in (
                lambda: tools.web_audit("http://127.0.0.1/", authorized=False),
                lambda: tools.fingerprint("http://127.0.0.1/", authorized=False),
                lambda: tools.subdomain_enum("127.0.0.1", authorized=False),
            ):
                with self.assertRaises(tools.AuthorizationError):
                    call()

    def test_mcp_wrapper_refuses_without_authorization(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_TARGETS": "127.0.0.1", "WHITEHAT_ALLOW_LOCALHOST": "1"}, clear=False):
            for call in (
                lambda: server.web_audit("http://127.0.0.1/"),
                lambda: server.fingerprint("http://127.0.0.1/"),
                lambda: server.subdomain_enum("127.0.0.1"),
            ):
                with self.assertRaises(tools.AuthorizationError):
                    call()


class Finding9SanitizeTests(unittest.TestCase):
    """Finding 9: C1 escapes, bidi overrides and invisible controls must be stripped."""

    def test_c1_csi_is_stripped(self):
        cleaned = sanitize_text("\x9b31mC1-escape\u202eBIDI")
        self.assertNotIn("\x9b", cleaned)
        self.assertNotIn("\u202e", cleaned)

    def test_bidi_and_invisible_controls_are_stripped(self):
        for control in ("\u202e", "\u202a", "\u2066", "\u2069", "\u200f", "\u200b", "\ufeff"):
            self.assertNotIn(control, sanitize_text(f"left{control}right"))

    def test_legitimate_multilingual_text_is_preserved(self):
        original = "سلام دنیا — 日本語 текст"
        self.assertEqual(sanitize_text(original), original)


class Finding10DashboardHostTests(unittest.TestCase):
    """Finding 10: the dashboard must reject foreign Host/Origin headers."""

    def _request(self, port: int, raw: bytes) -> bytes:
        connection = socket.create_connection(("127.0.0.1", port), timeout=3)
        connection.sendall(raw)
        chunks = []
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        connection.close()
        return b"".join(chunks)

    def test_foreign_host_is_rejected_and_data_is_not_leaked(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "job.json").write_text(
                json.dumps({"id": "abc", "target": "http://secret.internal/", "status": "completed"}),
                encoding="utf-8",
            )
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.make_handler(Path(tmp)))
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                port = httpd.server_address[1]
                response = self._request(
                    port, b"GET /api/jobs HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n"
                )
                self.assertIn(b"403", response.split(b"\r\n", 1)[0])
                self.assertNotIn(b"secret.internal", response)
                allowed = self._request(
                    port,
                    f"GET /api/jobs HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode(),
                )
                self.assertIn(b"200", allowed.split(b"\r\n", 1)[0])
                self.assertIn(b"secret.internal", allowed)
                bad_origin = self._request(
                    port,
                    (
                        f"GET /api/jobs HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        "Origin: http://attacker.example\r\nConnection: close\r\n\r\n"
                    ).encode(),
                )
                self.assertIn(b"403", bad_origin.split(b"\r\n", 1)[0])
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
