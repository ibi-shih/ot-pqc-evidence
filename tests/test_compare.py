"""End-to-end version comparison with explicit evidence limits."""

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ot_pqc.cli import main
from tests.test_scanner import make_certificate


class CompareTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def scan(self, name, payload, version, *, model="Gateway-A", asset="LAB-01"):
        firmware = self.root / name
        firmware.write_bytes(payload)
        report = self.root / (name + ".json")
        self.assertEqual(main(["firmware", str(firmware), "--asset-id", asset,
                               "--model", model, "--firmware", version,
                               "--output", str(report)]), 0)
        return report

    def compare(self, before, after, output):
        return main(["compare-firmware", str(before), str(after), "--output", str(output)])

    def test_compares_findings_without_treating_missing_as_removed(self):
        first_pem, _ = make_certificate()
        second_pem, _ = make_certificate()
        old = self.scan("old.bin", b"OpenSSL\n" + first_pem, "1.0")
        new = self.scan("new.bin", b"liboqs ML-KEM\n" + second_pem, "1.1")
        output = self.root / "comparison.json"
        with patch("socket.create_connection", side_effect=AssertionError("unexpected network")):
            self.assertEqual(self.compare(old, new, output), 0)
        result = json.loads(output.read_text())
        self.assertEqual(result["overall_pqc_readiness"], "unknown")
        self.assertEqual(result["comparison_type"], "firmware_report_observations")
        self.assertEqual(result["before"]["firmware_version_label"], "1.0")
        self.assertEqual(result["after"]["firmware_version_label"], "1.1")
        self.assertEqual([m["marker"] for m in result["observed_differences"]
                          ["candidate_marker_names"]["only_before"]], ["openssl"])
        self.assertEqual([m["marker"] for m in result["observed_differences"]
                          ["candidate_marker_names"]["only_after"]], ["liboqs", "ml-kem"])
        self.assertEqual(len(result["observed_differences"]["certificate_der_sha256"]
                             ["only_before"]), 1)
        self.assertEqual(len(result["observed_differences"]["certificate_der_sha256"]
                             ["only_after"]), 1)
        self.assertEqual(result["coverage_warnings"], [])
        self.assertIn("does not prove an algorithm was added or removed", result["interpretation"])
        self.assertEqual(len(result["before"]["source_report"]["sha256"]), 64)

    def test_partial_coverage_and_identical_reported_file_hash_are_visible(self):
        archive = self.root / "old.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("skipped.bin", b"x" * (8 * 1024 * 1024 + 1))
            z.writestr("small.txt", "OpenSSL")
        old = self.scan("old.bin", archive.read_bytes(), "1.0")
        new = self.scan("new.bin", archive.read_bytes(), "1.1")
        output = self.root / "comparison.json"
        self.assertEqual(self.compare(old, new, output), 0)
        result = json.loads(output.read_text())
        self.assertTrue(result["same_reported_firmware_file_sha256"])
        self.assertEqual(len(result["before"]["coverage"]["skipped_members"]), 1)
        self.assertTrue(any("before report skipped" in text for text in result["coverage_warnings"]))
        self.assertTrue(any("identical" in text for text in result["coverage_warnings"]))
        self.assertEqual(result["observed_differences"]["candidate_marker_names"]
                         ["only_after"], [])

    def test_zip_inventory_changes_are_declared_sizes_not_content_hashes(self):
        a, b = self.root / "a.zip", self.root / "b.zip"
        with zipfile.ZipFile(a, "w") as z:
            z.writestr("firmware.bin", b"old")
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("firmware.bin", b"newer")
        old = self.scan("a.bin", a.read_bytes(), "1.0")
        new = self.scan("b.bin", b.read_bytes(), "1.1")
        output = self.root / "comparison.json"
        self.assertEqual(self.compare(old, new, output), 0)
        members = json.loads(output.read_text())["observed_differences"]
        self.assertEqual(members["zip_member_name_and_declared_size"], {
            "only_before": [{"member": "firmware.bin", "size_bytes": 3}],
            "only_after": [{"member": "firmware.bin", "size_bytes": 5}],
        })

    def test_marker_observed_only_before_may_be_hidden_in_skipped_after_member(self):
        old = self.scan("old.bin", b"OpenSSL", "1.0")
        archive = self.root / "update.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("too-large.bin", b"OpenSSL" + b"x" * (8 * 1024 * 1024))
        new = self.scan("new.bin", archive.read_bytes(), "1.1")
        output = self.root / "comparison.json"
        self.assertEqual(self.compare(old, new, output), 0)
        result = json.loads(output.read_text())
        self.assertEqual(result["observed_differences"]["candidate_marker_names"]
                         ["only_before"][0]["marker"], "openssl")
        self.assertTrue(any("after report skipped members" in warning
                            for warning in result["coverage_warnings"]))
        self.assertIn("does not prove an algorithm was added or removed",
                      result["interpretation"])

    def test_rejects_wrong_asset_version_kind_and_forged_claim(self):
        old = self.scan("old.bin", b"OpenSSL", "1.0")
        other_model = self.scan("new.bin", b"liboqs", "1.1", model="Different")
        output = self.root / "comparison.json"
        self.assertEqual(self.compare(old, other_model, output), 2)
        self.assertFalse(output.exists())
        same_version = self.scan("same.bin", b"liboqs", "1.0")
        self.assertEqual(self.compare(old, same_version, output), 2)
        self.assertEqual(self.compare(old, old, output), 2)
        self.assertEqual(self.compare(old, same_version, old), 2)
        self.assertFalse(output.exists())
        forged = json.loads(other_model.read_text())
        forged["asset"]["model"] = "Gateway-A"
        forged["observations"][0]["cms_objects"] = [{
            "location": "new.bin", "certificates_carried": 0, "signature_verified": True}]
        other_model.write_text(json.dumps(forged))
        self.assertEqual(self.compare(old, other_model, output), 2)
        self.assertFalse(output.exists())

    def test_legacy_firmware_report_without_v06_fields(self):
        old = self.scan("old.bin", b"OpenSSL", "1.0")
        new = self.scan("new.bin", b"liboqs", "1.1")
        report = json.loads(old.read_text())
        for key in ("member_inventory", "cms_objects", "package_metadata_claims", "selected_member"):
            del report["observations"][0][key]
        old.write_text(json.dumps(report))
        output = self.root / "comparison.json"
        self.assertEqual(self.compare(old, new, output), 0)
        self.assertEqual(json.loads(output.read_text())["before"]["package_metadata_claims"], [])

    def test_legacy_zip_without_inventory_reports_missing_coverage(self):
        archive = self.root / "firmware.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("image.bin", b"abc")
        old = self.scan("old.bin", archive.read_bytes(), "1.0")
        new = self.scan("new.bin", archive.read_bytes(), "1.1")
        report = json.loads(old.read_text())
        del report["observations"][0]["member_inventory"]
        old.write_text(json.dumps(report))
        output = self.root / "comparison.json"
        self.assertEqual(self.compare(old, new, output), 0)
        result = json.loads(output.read_text())
        self.assertTrue(any("predates ZIP inventory" in warning
                            for warning in result["coverage_warnings"]))

    def test_deeply_nested_untrusted_json_is_rejected(self):
        old = self.root / "deep.json"
        old.write_text("[" * 1500 + "0" + "]" * 1500)
        new = self.scan("new.bin", b"OpenSSL", "1.1")
        output = self.root / "comparison.json"
        self.assertEqual(self.compare(old, new, output), 2)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
