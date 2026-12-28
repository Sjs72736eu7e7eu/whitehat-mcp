import json
import os
import socket
import tempfile
import unittest
from unittest import mock

from tests.helpers import TestServer, make_handler
from whitehat_mcp import dns_security, tools
from whitehat_mcp.policy import ScopeError, ScopePolicy


def answer(*addresses):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses]


class CanonicalIpTests(unittest.TestCase):
    def test_ipv4_mapped_ipv6_is_normalized(self):
        self.assertEqual(dns_security.canonical_ip("::ffff:127.0.0.1"), "127.0.0.1")
        self.assertEqual(dns_security.canonical_ip("::ffff:169.254.169.254"), "169.254.169.254")

    def test_zone_id_is_stripped(self):
        self.assertEqual(dns_security.canonical_ip("fe80::1%eth0"), "fe80::1")


class ClassifyTests(unittest.TestCase):
    def test_known_ranges(self):
        self.assertEqual(dns_security.classify("127.0.0.1"), "loopback")
        self.assertEqual(dns_security.classify("::1"), "loopback")
        self.assertEqual(dns_security.classify("10.0.0.1"), "private")
        self.assertEqual(dns_security.classify("169.254.169.254"), "link_local")
        self.assertEqual(dns_security.classify("224.0.0.1"), "multicast")
        self.assertEqual(dns_security.classify("0.0.0.0"), "unspecified")
        self.assertEqual(dns_security.classify("93.184.216.34"), "global")


class DnsPolicyTests(unittest.TestCase):
    def test_ipv4_mapped_loopback_is_blocked(self):
        policy = ScopePolicy(allowed=("evil.example",))
        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", return_value=answer("::ffff:127.0.0.1")):
            with self.assertRaises(ScopeError) as ctx:
                policy.enforce("http://evil.example/")
        self.assertIn("localhost", str(ctx.exception))

    def test_ipv6_link_local_is_blocked(self):
        policy = ScopePolicy(allowed=("evil.example",))
        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", return_value=answer("fe80::1")):
            with self.assertRaises(ScopeError):
                policy.enforce("http://evil.example/")

    def test_mixed_public_private_answer_is_blocked(self):
        policy = ScopePolicy(allowed=("rebind.example",))
        with mock.patch(
            "whitehat_mcp.dns_security.socket.getaddrinfo",
            return_value=answer("93.184.216.34", "10.0.0.9"),
        ):
            with self.assertRaises(ScopeError):
                policy.enforce("http://rebind.example/")

    def test_dns_answer_change_is_revalidated_on_every_call(self):
        policy = ScopePolicy(allowed=("rebind.example",))
        answers = [answer("93.184.216.34"), answer("127.0.0.1")]
        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", side_effect=answers):
            self.assertEqual(policy.enforce("http://rebind.example/"), "rebind.example")
            with self.assertRaises(ScopeError):
                policy.enforce("http://rebind.example/")

    def test_dns_failure_blocks(self):
        policy = ScopePolicy(allowed=("*",))
        with mock.patch(
            "whitehat_mcp.dns_security.socket.getaddrinfo",
            side_effect=socket.gaierror("dns down"),
        ):
            with self.assertRaises(ScopeError):
                policy.enforce("http://does-not-resolve.example/")

    def test_ip_allowlist_permits_resolved_address(self):
        policy = ScopePolicy(allowed=(), allowed_ips=("93.184.216.0/24",))
        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", return_value=answer("93.184.216.34")):
            self.assertEqual(policy.enforce("http://allowed.example/"), "allowed.example")

    def test_decision_log_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "dns.jsonl")
            policy = ScopePolicy(allowed=("93.184.216.34",))
            with mock.patch.dict(os.environ, {"WHITEHAT_DNS_LOG": log_path}, clear=False):
                with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", return_value=answer("93.184.216.34")):
                    policy.enforce("http://93.184.216.34/")
                with self.assertRaises(ScopeError):
                    policy.enforce("http://10.0.0.1/")
            entries = [json.loads(line) for line in open(log_path, encoding="utf-8").read().splitlines()]
            decisions = [entry["decision"] for entry in entries]
            self.assertIn("allowed", decisions)
            self.assertIn("blocked", decisions)
            self.assertEqual(entries[0]["host"], "93.184.216.34")

    def test_redirect_to_blocked_host_is_refused(self):
        handler = make_handler({"/": (302, [("Location", "http://10.0.0.1/")], "")})
        env = {"WHITEHAT_ALLOW_LOCALHOST": "1", "WHITEHAT_ALLOWED_TARGETS": "127.0.0.1"}
        with tempfile.TemporaryDirectory() as tmp:
            env["WHITEHAT_DNS_LOG"] = os.path.join(tmp, "dns.jsonl")
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("WHITEHAT_ALLOW_PRIVATE", None)
                with TestServer(handler) as server:
                    result = tools.web_audit(server.url)
        self.assertEqual(result["findings"], [])
        self.assertIn("private or reserved", result["error"])

    def test_redirect_to_allowed_localhost_is_followed(self):
        hardened = [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
        ]
        handler = make_handler(
            {
                "/": (302, [("Location", "/landing")], ""),
                "/landing": (200, hardened, "<html><body>ok</body></html>"),
            }
        )
        env = {"WHITEHAT_ALLOW_LOCALHOST": "1", "WHITEHAT_ALLOWED_TARGETS": "127.0.0.1"}
        with tempfile.TemporaryDirectory() as tmp:
            env["WHITEHAT_DNS_LOG"] = os.path.join(tmp, "dns.jsonl")
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("WHITEHAT_ALLOW_PRIVATE", None)
                with TestServer(handler) as server:
                    result = tools.web_audit(server.url)
        self.assertIsNone(result["error"])
