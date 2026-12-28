import os
import socket
import unittest
from unittest import mock

from whitehat_mcp.policy import ScopeError, ScopePolicy, extract_host


class ExtractHostTests(unittest.TestCase):
    def test_extracts_from_urls_and_hosts(self):
        self.assertEqual(extract_host("https://example.com/path?x=1"), "example.com")
        self.assertEqual(extract_host("example.com:8080"), "example.com")
        self.assertEqual(extract_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(extract_host("[::1]:8000"), "::1")

    def test_rejects_non_http_scheme_and_garbage(self):
        with self.assertRaises(ScopeError):
            extract_host("ftp://example.com")
        with self.assertRaises(ScopeError):
            extract_host("")
        with self.assertRaises(ScopeError):
            extract_host("exa mple.com")


class PolicyTests(unittest.TestCase):
    def test_default_deny_without_allowlist(self):
        policy = ScopePolicy(allowed=(), allow_private=True, allow_localhost=True)
        with self.assertRaises(ScopeError):
            policy.enforce("http://127.0.0.1/")

    def test_localhost_blocked_unless_allowed(self):
        policy = ScopePolicy(allowed=("127.0.0.1",), allow_localhost=False)
        with self.assertRaises(ScopeError) as ctx:
            policy.enforce("http://127.0.0.1:8080/")
        self.assertIn("localhost", str(ctx.exception))

    def test_localhost_allowed_when_configured(self):
        policy = ScopePolicy(allowed=("127.0.0.1",), allow_localhost=True)
        self.assertEqual(policy.enforce("http://127.0.0.1:8080/"), "127.0.0.1")

    def test_private_addresses_blocked_by_default(self):
        policy = ScopePolicy(allowed=("10.0.0.0/8",), allow_private=False)
        with self.assertRaises(ScopeError):
            policy.enforce("http://10.1.2.3/")

    def test_private_addresses_allowed_when_configured(self):
        policy = ScopePolicy(allowed=("10.0.0.0/8",), allow_private=True)
        self.assertEqual(policy.enforce("http://10.1.2.3/"), "10.1.2.3")

    def test_allowlist_wildcard_and_cidr(self):
        policy = ScopePolicy(allowed=("*.example.com", "203.0.113.0/24"))
        self.assertTrue(policy.allows_host("api.example.com"))
        self.assertTrue(policy.allows_host("203.0.113.7"))
        self.assertFalse(policy.allows_host("evil.com"))

    def test_dns_resolution_is_validated_for_ssrf(self):
        policy = ScopePolicy(allowed=("evil.example",), allow_private=False)
        fake = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))]
        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", return_value=fake):
            with self.assertRaises(ScopeError) as ctx:
                policy.enforce("http://evil.example/")
        self.assertIn("private", str(ctx.exception))

    def test_rebinding_mixed_answer_is_blocked(self):
        policy = ScopePolicy(allowed=("rebind.example",), allow_private=False)
        fake = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", return_value=fake):
            with self.assertRaises(ScopeError):
                policy.enforce("http://rebind.example/")

    def test_unresolvable_host_is_rejected(self):
        policy = ScopePolicy(allowed=("*",), allow_private=True, allow_localhost=True)
        with mock.patch("whitehat_mcp.dns_security.socket.getaddrinfo", side_effect=socket.gaierror("no dns")):
            with self.assertRaises(ScopeError):
                policy.enforce("http://does-not-resolve.example/")

    def test_from_env_reads_all_variables(self):
        env = {
            "WHITEHAT_ALLOWED_TARGETS": "a.com, b.com",
            "WHITEHAT_ALLOW_PRIVATE": "1",
            "WHITEHAT_ALLOW_LOCALHOST": "true",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            policy = ScopePolicy.from_env()
        self.assertEqual(policy.allowed, ("a.com", "b.com"))
        self.assertTrue(policy.allow_private)
        self.assertTrue(policy.allow_localhost)

    def test_public_ip_allowed_by_cidr(self):
        policy = ScopePolicy(allowed=("93.184.216.0/24",))
        self.assertEqual(policy.enforce("http://93.184.216.34/"), "93.184.216.34")
