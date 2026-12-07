"""End-to-end offline firmware inspection and evidence-boundary checks."""

import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ot_pqc.cli import main
from tests.test_scanner import make_certificate


def props(component):
    result = {}
    for prop in component["properties"]:
        result.setdefault(prop["name"], []).append(prop["value"])
    return result


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pem, _ = make_certificate()

    def cmd(self, source, output, *extra):
        return main(["firmware", str(source), "--asset-id", "LAB-01", "--model", "Gateway-A",
                     "--firmware", "1.2.3", "--output", str(output), *extra])

    def test_raw_image_gives_hash_and_candidate_leads_without_ready_claim(self):
        source = self.root / "update.bin"
        source.write_bytes(b"header\x00OpenSSL libcrypto ML-KEM\n" + self.pem)
        output = self.root / "firmware.json"
        with patch("socket.create_connection", side_effect=AssertionError("unexpected network")):
            self.assertEqual(self.cmd(source, output, "--source-url", "https://vendor.example/update.bin",
                                      "--expected-sha256", hashlib.sha256(source.read_bytes()).hexdigest()), 0)
        report = json.loads(output.read_text())
        finding = report["observations"][0]
        self.assertEqual(report["overall_pqc_readiness"], "unknown")
        self.assertEqual(finding["file_sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertTrue(finding["operator_supplied_hash_matches"]["sha256"])
        self.assertFalse(finding["source_url_verified"])
        self.assertEqual(finding["file_format"], "raw_or_opaque_binary")
        self.assertIn("ml-kem", [item["marker"] for item in finding["candidate_crypto_strings"]])
        self.assertEqual(finding["embedded_certificates"][0]["public_key"]["family"], "RSA")
        self.assertEqual(finding["embedded_certificates"][0]["kind"], "embedded_x509_certificate")

        pack, cbom = self.root / "pack.json", self.root / "cbom.json"
        self.assertEqual(main(["pack", str(output), "--output", str(pack)]), 0)
        self.assertEqual(main(["export-cbom", str(pack), "--output", str(cbom)]), 0)
        doc = json.loads(cbom.read_text())
        firmware = doc["components"][0]
        self.assertEqual(firmware["hashes"][0]["content"], finding["file_sha256"])
        self.assertEqual(props(firmware)["ot-pqc:candidate-string-only"],
                         ["libcrypto @ update.bin", "ml-kem @ update.bin", "openssl @ update.bin"])
        self.assertEqual(props(firmware)["ot-pqc:file-hash-authenticity-and-deployment"],
                         ["not verified"])
        self.assertEqual([part["cryptoProperties"]["assetType"] for part in doc["components"][1:]],
                         ["certificate"])
        self.assertEqual(props(doc["metadata"])["ot-pqc:overall-pqc-readiness"], ["unknown"])

    def test_zip_inspects_bounded_members_and_reports_skips(self):
        source, output = self.root / "vendor.zip", self.root / "report.json"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("certs/device.pem", self.pem)
            z.writestr("huge.bin", b"x" * (8 * 1024 * 1024 + 1))
        self.assertEqual(self.cmd(source, output), 0)
        finding = json.loads(output.read_text())["observations"][0]
        self.assertEqual(finding["file_format"], "zip")
        self.assertEqual(finding["inspected_regions"], 1)
        self.assertEqual(finding["skipped_members"],
                         [{"member": "huge.bin", "reason": "member_over_8_MiB"}])
        self.assertEqual(finding["embedded_certificates"][0]["source"], "certs/device.pem")

    def test_mismatch_and_bad_zip_reject_without_output(self):
        source, output = self.root / "update.bin", self.root / "report.json"
        source.write_bytes(b"firmware")
        self.assertEqual(self.cmd(source, output, "--expected-sha512", "0" * 128), 2)
        self.assertFalse(output.exists())
        source.write_bytes(b"PK\x03\x04broken zip")
        self.assertEqual(self.cmd(source, output), 2)
        self.assertFalse(output.exists())

    def test_short_rsa_bytes_in_opaque_blob_are_not_reported_as_crypto(self):
        source, output = self.root / "opaque.bin", self.root / "report.json"
        source.write_bytes(b"\x80Rsa\xff\x00\xfeOther bytes")
        self.assertEqual(self.cmd(source, output), 0)
        self.assertEqual(json.loads(output.read_text())["observations"][0]
                         ["candidate_crypto_strings"], [])

    def test_many_incomplete_pem_headers_are_bounded(self):
        source, output = self.root / "headers.bin", self.root / "report.json"
        source.write_bytes(b"-----BEGIN CERTIFICATE-----" * 100)
        self.assertEqual(self.cmd(source, output), 0)
        result = json.loads(output.read_text())["observations"][0]
        self.assertTrue(result["certificates_truncated"])
        self.assertEqual(result["invalid_pem_candidates"], 64)

    def test_no_source_overwrite_or_token_url_or_unbounded_file(self):
        source = self.root / "update.bin"
        source.write_bytes(b"sample")
        self.assertEqual(self.cmd(source, source), 2)
        self.assertEqual(source.read_bytes(), b"sample")
        output = self.root / "report.json"
        self.assertEqual(self.cmd(source, output, "--source-url", "https://vendor.example/a?token=secret"), 2)
        self.assertFalse(output.exists())
        with patch("ot_pqc.firmware.FILE_LIMIT", 4):
            self.assertEqual(self.cmd(source, output), 2)
        self.assertFalse(output.exists())

    def test_tampered_firmware_report_cannot_claim_verified_vendor_or_readiness(self):
        source, report_path = self.root / "update.bin", self.root / "report.json"
        source.write_bytes(b"ML-KEM")
        self.assertEqual(self.cmd(source, report_path), 0)
        report = json.loads(report_path.read_text())
        report["observations"][0]["source_url_verified"] = True
        report_path.write_text(json.dumps(report))
        pack, cbom = self.root / "pack.json", self.root / "cbom.json"
        self.assertEqual(main(["pack", str(report_path), "--output", str(pack)]), 0)
        self.assertEqual(main(["export-cbom", str(pack), "--output", str(cbom)]), 2)
        self.assertFalse(cbom.exists())
        report["overall_pqc_readiness"] = "ready"
        report_path.write_text(json.dumps(report))
        self.assertEqual(main(["pack", str(report_path), "--output", str(pack)]), 2)

    def test_pack_rejects_two_firmware_files_for_one_version(self):
        source = self.root / "update.bin"
        source.write_bytes(b"first")
        first, second, pack = (self.root / name for name in ("first.json", "second.json", "pack.json"))
        self.assertEqual(self.cmd(source, first), 0)
        source.write_bytes(b"second")
        self.assertEqual(self.cmd(source, second), 0)
        self.assertEqual(main(["pack", str(first), str(second), "--output", str(pack)]), 2)
        self.assertFalse(pack.exists())


if __name__ == "__main__":
    unittest.main()
