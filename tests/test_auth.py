import json
import os
import unittest
from unittest import mock

from whitehat_mcp.auth import resolve_principal
from whitehat_mcp.policy import ScopeError
from whitehat_mcp import tools

TOKENS = {
    "token-alice": {"name": "alice", "targets": ["alice.example.com"], "allow_private": False, "allow_localhost": False},
    "token-bob": {"name": "bob", "targets": "bob.example.com, *.bob.example.com", "allow_private": True},
}


class AuthTests(unittest.TestCase):
    def test_local_principal_without_token(self):
        env = {"WHITEHAT_ALLOWED_TARGETS": "example.com", "WHITEHAT_PRINCIPAL": "tester"}
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("WHITEHAT_TOKENS", None)
            principal = resolve_principal(None)
        self.assertEqual(principal.name, "tester")
        self.assertTrue(principal.policy.allows_host("example.com"))

    def test_explicit_empty_token_is_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_TARGETS": "example.com"}, clear=False):
            with self.assertRaises(PermissionError):
                resolve_principal("")

    def test_token_principal_has_its_own_policy(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(TOKENS)}, clear=False):
            alice = resolve_principal("token-alice")
        self.assertEqual(alice.name, "alice")
        self.assertTrue(alice.policy.allows_host("alice.example.com"))
        self.assertFalse(alice.policy.allows_host("other.example.com"))

    def test_unknown_token_is_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(TOKENS)}, clear=False):
            with self.assertRaises(PermissionError):
                resolve_principal("wrong-token")

    def test_comma_separated_targets_are_parsed(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(TOKENS)}, clear=False):
            bob = resolve_principal("token-bob")
        self.assertTrue(bob.policy.allows_host("api.bob.example.com"))
        self.assertTrue(bob.policy.allow_private)

    def test_tool_enforces_token_policy(self):
        env = {"WHITEHAT_TOKENS": json.dumps(TOKENS), "WHITEHAT_ALLOWED_TARGETS": "alice.example.com"}
        with mock.patch.dict(os.environ, env, clear=False):
            with self.assertRaises(ScopeError):
                tools.web_audit("http://93.184.216.34/", token="token-alice")
            with self.assertRaises(ScopeError):
                tools.port_scan("http://93.184.216.34/", authorized=True, token="token-alice")
            with self.assertRaises(PermissionError):
                tools.web_audit("http://alice.example.com/", token="bad-token")
