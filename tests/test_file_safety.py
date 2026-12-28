import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from whitehat_mcp.file_safety import FileSecurityError, validate_read_file, validate_write_path


class FileSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.allowed = self.base / "allowed"
        self.allowed.mkdir()
        self.outside = self.base / "outside.txt"
        self.outside.write_text("secret", encoding="utf-8")
        self.inside = self.allowed / "words.txt"
        self.inside.write_text("x", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_file_inside_allowed_dir(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_WORDLIST_DIRS": str(self.allowed)}, clear=False):
            self.assertEqual(validate_read_file(str(self.inside)), self.inside.resolve())

    def test_read_file_outside_allowed_dir_is_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_WORDLIST_DIRS": str(self.allowed)}, clear=False):
            with self.assertRaises(FileSecurityError):
                validate_read_file(str(self.outside))

    def test_symlink_escaping_the_allowed_dir_is_rejected(self):
        link = self.allowed / "link.txt"
        link.symlink_to(self.outside)
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_WORDLIST_DIRS": str(self.allowed)}, clear=False):
            with self.assertRaises(FileSecurityError):
                validate_read_file(str(link))

    def test_directory_is_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_WORDLIST_DIRS": str(self.allowed)}, clear=False):
            with self.assertRaises(FileSecurityError):
                validate_read_file(str(self.allowed))

    def test_missing_file_is_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_WORDLIST_DIRS": str(self.allowed)}, clear=False):
            with self.assertRaises(FileSecurityError):
                validate_read_file(str(self.allowed / "missing.txt"))

    def test_write_path_inside_allowed_dir(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_REPORT_DIRS": str(self.allowed)}, clear=False):
            target = validate_write_path(str(self.allowed / "report.html"))
        self.assertEqual(target, (self.allowed / "report.html").resolve())

    def test_write_path_outside_allowed_dir_is_rejected(self):
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_REPORT_DIRS": str(self.allowed)}, clear=False):
            with self.assertRaises(FileSecurityError):
                validate_write_path(str(self.base / "evil.html"))

    def test_write_through_symlink_is_rejected(self):
        link = self.allowed / "evil.html"
        link.symlink_to(self.outside)
        with mock.patch.dict(os.environ, {"WHITEHAT_ALLOWED_REPORT_DIRS": str(self.allowed)}, clear=False):
            with self.assertRaises(FileSecurityError):
                validate_write_path(str(link))
