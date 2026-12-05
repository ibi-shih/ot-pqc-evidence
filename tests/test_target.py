"""Lab target preflight must fail before any socket is opened."""

import tempfile
import unittest
from pathlib import Path

from ot_pqc.scanner import ProbeError
from ot_pqc.target import approved_lab_ip


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.file = Path(self.folder.name) / "allowlist.txt"
        self.file.write_text("# Authorized local fixture\n127.0.0.1\nfc00::1\n", encoding="utf-8")

    def test_only_exact_literal_non_public_ips_are_accepted(self):
        self.assertEqual(approved_lab_ip("127.0.0.1", self.file), "127.0.0.1")
        self.assertEqual(approved_lab_ip("fc00::1", self.file), "fc00::1")
        for host in ("127.0.0.2", "example.com", "8.8.8.8", "0.0.0.0",
                     "255.255.255.255", "127.0.0.1/32", "fe80::1%eth0"):
            with self.subTest(host=host), self.assertRaises(ProbeError):
                approved_lab_ip(host, self.file)

    def test_invalid_or_missing_allowlist_is_rejected(self):
        for contents in ("", "127.0.0.0/8\n", "127.0.0.1\nnot-an-ip\n", "x" * 4097):
            self.file.write_text(contents)
            with self.subTest(contents=contents[:20]), self.assertRaises(ProbeError):
                approved_lab_ip("127.0.0.1", self.file)
        self.file.unlink()
        with self.assertRaises(ProbeError):
            approved_lab_ip("127.0.0.1", self.file)


if __name__ == "__main__":
    unittest.main()
