"""End-to-end checks for the offline evidence-pack command."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from ot_pqc.cli import main
from ot_pqc.scanner import report


class EvidencePackTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)

    def write_report(self, filename, kind, *, firmware="1.2.3", readiness="unknown"):
        path = self.root / filename
        value = report("LAB-01", "Gateway-A", firmware, {"kind": kind, "source": "fixture"})
        value["overall_pqc_readiness"] = readiness
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_cli_combines_three_observations_and_separates_vendor_sources(self):
        files = [
            self.write_report("cert.json", "x509_leaf_certificate"),
            self.write_report("tls.json", "tls_handshake"),
            self.write_report("ssh.json", "ssh_advertisement"),
        ]
        statement = self.root / "vendor-note.txt"
        statement.write_text("The vendor states firmware updates are signed.\n", encoding="utf-8")
        document = self.root / "manual.pdf"
        document.write_bytes(b"PDF fixture; not parsed")
        output = self.root / "evidence-pack.json"

        self.assertEqual(main(["pack", *(str(path) for path in files),
                               "--vendor-statement", str(statement),
                               "--vendor-document", str(document),
                               "--output", str(output)]), 0)
        packed = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(packed["schema_version"], "0.2")
        self.assertEqual(packed["asset"], {"id": "LAB-01", "model": "Gateway-A",
                                           "firmware": "1.2.3"})
        self.assertEqual([entry["observation"]["kind"] for entry in packed["observations"]],
                         ["x509_leaf_certificate", "tls_handshake", "ssh_advertisement"])
        self.assertEqual(packed["observations"][0]["source_report"]["sha256"],
                         hashlib.sha256(files[0].read_bytes()).hexdigest())
        self.assertEqual(packed["vendor_statements"][0]["verification_status"], "unverified")
        self.assertEqual(packed["vendor_documents"][0]["verification_status"], "not_interpreted")
        self.assertEqual(packed["vendor_documents"][0]["source"]["sha256"],
                         hashlib.sha256(document.read_bytes()).hexdigest())
        self.assertEqual(packed["missing_observations"], ["firmware_file_inspection"])
        self.assertEqual(packed["overall_pqc_readiness"], "unknown")

    def test_one_observation_keeps_missing_areas_unknown(self):
        cert = self.write_report("cert.json", "x509_leaf_certificate")
        output = self.root / "pack.json"
        self.assertEqual(main(["pack", str(cert), "--output", str(output)]), 0)
        packed = json.loads(output.read_text())
        self.assertEqual(packed["missing_observations"],
                         ["tls_handshake", "ssh_advertisement", "firmware_file_inspection"])
        self.assertIn("firmware_signing_and_update_process", packed["unverified_areas"])
        self.assertEqual(packed["overall_pqc_readiness"], "unknown")

    def test_mismatched_firmware_rejects_pack_without_writing_output(self):
        cert = self.write_report("cert.json", "x509_leaf_certificate")
        tls = self.write_report("tls.json", "tls_handshake", firmware="1.2.4")
        output = self.root / "pack.json"
        self.assertEqual(main(["pack", str(cert), str(tls), "--output", str(output)]), 2)
        self.assertFalse(output.exists())

    def test_duplicate_report_and_readiness_claim_are_rejected(self):
        cert = self.write_report("cert.json", "x509_leaf_certificate")
        duplicate = self.root / "duplicate.json"
        duplicate.write_bytes(cert.read_bytes())
        output = self.root / "pack.json"
        self.assertEqual(main(["pack", str(cert), str(duplicate), "--output", str(output)]), 2)
        claimed = self.write_report("claimed.json", "tls_handshake", readiness="ready")
        self.assertEqual(main(["pack", str(cert), str(claimed), "--output", str(output)]), 2)
        self.assertFalse(output.exists())

    def test_malformed_report_or_vendor_text_does_not_write_pack(self):
        cert = self.write_report("cert.json", "x509_leaf_certificate")
        malformed = self.root / "bad.json"
        malformed.write_text("{", encoding="utf-8")
        output = self.root / "pack.json"
        self.assertEqual(main(["pack", str(cert), str(malformed), "--output", str(output)]), 2)
        statement = self.root / "empty.txt"
        statement.write_text("  \n", encoding="utf-8")
        self.assertEqual(main(["pack", str(cert), "--vendor-statement", str(statement),
                               "--output", str(output)]), 2)
        self.assertFalse(output.exists())

    def test_output_cannot_overwrite_source(self):
        cert = self.write_report("cert.json", "x509_leaf_certificate")
        original = cert.read_bytes()
        self.assertEqual(main(["pack", str(cert), "--output", str(cert)]), 2)
        self.assertEqual(cert.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
