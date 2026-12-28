import json
import os
import unittest
from unittest import mock

from whitehat_mcp import auth, tools


class TokenHardeningTests(unittest.TestCase):
    def test_expired_token_is_rejected(self):
        data = json.dumps(
            {"tok-expired": {"name": "a", "targets": ["127.0.0.1"], "allow_localhost": True, "expires_at": "2000-01-01T00:00:00Z"}}
        )
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": data}, clear=False):
            with self.assertRaises(PermissionError):
                auth.resolve_principal("tok-expired")

    def test_revoked_token_is_rejected(self):
        data = json.dumps({"tok-rev": {"name": "a", "targets": ["127.0.0.1"], "allow_localhost": True, "revoked": True}})
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": data}, clear=False):
            with self.assertRaises(PermissionError):
                auth.resolve_principal("tok-rev")

    def test_invalid_expiry_configuration_is_rejected(self):
        data = json.dumps({"tok-bad": {"name": "a", "expires_at": "not-a-date"}})
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": data}, clear=False):
            with self.assertRaises(PermissionError):
                auth.resolve_principal("tok-bad")

    def test_future_expiry_is_accepted(self):
        data = json.dumps(
            {"tok-future": {"name": "a", "targets": ["127.0.0.1"], "allow_localhost": True, "expires_at": "2999-01-01T00:00:00Z"}}
        )
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": data}, clear=False):
            self.assertEqual(auth.resolve_principal("tok-future").name, "a")

    def test_rotation_keeps_old_token_working(self):
        initial = {"tok-old": {"name": "alice", "targets": ["127.0.0.1"], "allow_localhost": True}}
        rotated = auth.rotate_token(initial, "tok-old", "tok-new")
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": json.dumps(rotated)}, clear=False):
            self.assertEqual(auth.resolve_principal("tok-new").name, "alice")
            self.assertEqual(auth.resolve_principal("tok-old").name, "alice")
            with self.assertRaises(PermissionError):
                auth.resolve_principal("tok-unknown")
        self.assertIn("tok-old", rotated["tok-new"]["previous"])

    def test_per_principal_tool_permissions(self):
        data = json.dumps(
            {
                "tok-live": {
                    "name": "alice",
                    "targets": ["127.0.0.1"],
                    "allow_localhost": True,
                    "allow_private": True,
                    "tools": ["web_audit"],
                }
            }
        )
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": data}, clear=False):
            with self.assertRaises(PermissionError):
                tools.enforce_scope("http://127.0.0.1/", token="tok-live", tool="sql_injection_scan")
            self.assertEqual(tools.enforce_scope("http://127.0.0.1/", token="tok-live", tool="web_audit"), "127.0.0.1")

    def test_principal_ip_allowlist(self):
        data = json.dumps({"tok-ip": {"name": "ip", "allow_private": True, "ips": ["93.184.216.0/24"]}})
        with mock.patch.dict(os.environ, {"WHITEHAT_TOKENS": data}, clear=False):
            policy = auth.resolve_principal("tok-ip").policy
        self.assertTrue(policy.allows_ip("93.184.216.34"))
        self.assertFalse(policy.allows_ip("198.51.100.7"))
