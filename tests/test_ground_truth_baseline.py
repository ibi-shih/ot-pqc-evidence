"""Synthetic fixtures: no vendor firmware or executable payloads."""
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from ot_pqc.firmware import scan_firmware_file

class GroundTruthBaseline(unittest.TestCase):
    def test_negative(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "negative.bin"
            p.write_bytes(b"ordinary synthetic test data")
            r = scan_firmware_file(p)
            self.assertEqual(r["candidate_crypto_strings"], [])
            self.assertEqual(r["embedded_certificates"], [])
            self.assertEqual(r["file_sha256"], hashlib.sha256(p.read_bytes()).hexdigest())

    def test_string_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "strings.bin"
            p.write_bytes(b"documentation only: ML-KEM ecdsa openssl")
            r = scan_firmware_file(p)
            self.assertTrue({"ml-kem", "ecdsa", "openssl"} <=
                            {x["marker"] for x in r["candidate_crypto_strings"]})
            self.assertEqual(r["embedded_certificates"], [])
            self.assertIn("not proof", r["interpretation"])

    def test_zip_member_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "fixture.zip"
            payload = b"synthetic ordinary data"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("data.bin", payload)
            r = scan_firmware_file(p)
            self.assertEqual(r["member_inventory"][0]["sha256"],
                             hashlib.sha256(payload).hexdigest())

    def test_high_ratio_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "ratio.zip"
            with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr("zeros.bin", b"0" * 65536)
            r = scan_firmware_file(p)
            self.assertTrue(any(x["reason"] == "compression_ratio_over_100"
                                for x in r["skipped_members"]))

if __name__ == "__main__":
    unittest.main()
