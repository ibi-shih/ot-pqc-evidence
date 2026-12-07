"""End-to-end coverage of the partial CBOM exporter and its evidence limits."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from ot_pqc.cli import main
from ot_pqc.scanner import report


CERT = {
    "kind": "x509_leaf_certificate", "source": "fixture.pem",
    "sha256_der": "a" * 64, "subject": "CN=lab-device.local",
    "public_key": {"family": "RSA", "bits": 2048},
    "signature_algorithm_oid": "1.2.840.113549.1.1.11",
}


def properties(component):
    result = {}
    for item in component["properties"]:
        result.setdefault(item["name"], []).append(item["value"])
    return result


class CBOMExportTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)

    def pack(self, observations, *, vendor=False):
        reports = []
        for i, observation in enumerate(observations):
            path = self.root / f"report-{i}.json"
            path.write_text(json.dumps(report("LAB-01", "Gateway-A", "1.2.3", observation)),
                            encoding="utf-8")
            reports.append(path)
        args = ["pack", *(str(path) for path in reports)]
        if vendor:
            note = self.root / "vendor.txt"
            note.write_text("Vendor says PQC-ready; unverified.", encoding="utf-8")
            args.extend(("--vendor-statement", str(note)))
        path = self.root / "pack.json"
        self.assertEqual(main([*args, "--output", str(path)]), 0)
        return path

    def test_export_maps_observations_and_keeps_advertisement_unverified(self):
        tls_cert = {**CERT, "source": "TLS leaf at lab-device.local:443"}
        packed = self.pack([
            CERT,
            {
                "kind": "tls_handshake", "source": "lab-device.local:443",
                "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                "key_exchange_status": "unknown", "certificate_trust_checked": False,
                "leaf_certificate": tls_cert,
            },
            {
                "kind": "ssh_advertisement", "source": "lab-device.local:22",
                "server_banner": "SSH-2.0-fixture",
                "advertised_kex_algorithms": ["curve25519-sha256", "mlkem768x25519-sha256"],
                "advertised_host_key_algorithms": ["ssh-ed25519"],
                "pqc_kex_status": "advertised",
            },
        ], vendor=True)
        output = self.root / "cbom.json"
        self.assertEqual(main(["export-cbom", str(packed), "--output", str(output)]), 0)
        result = json.loads(output.read_text())
        self.assertEqual((result["bomFormat"], result["specVersion"]), ("CycloneDX", "1.7"))
        self.assertEqual(result["metadata"]["component"]["type"], "device")
        self.assertEqual(result["components"][0]["type"], "firmware")
        self.assertEqual(result["components"][0]["version"], "1.2.3")
        self.assertEqual(result["dependencies"][0]["dependsOn"],
                         [result["components"][0]["bom-ref"]])
        crypto = [c for c in result["components"] if c["type"] == "cryptographic-asset"]
        self.assertEqual(len(crypto), 3)  # local certificate and TLS leaf deduplicated
        cert, tls, ssh = crypto
        self.assertEqual(cert["cryptoProperties"]["assetType"], "certificate")
        self.assertEqual(cert["hashes"], [{"alg": "SHA-256", "content": "a" * 64}])
        self.assertNotIn("fingerprint", cert["cryptoProperties"]["certificateProperties"])
        self.assertEqual(properties(cert)["ot-pqc:observation-role"],
                         ["operator-supplied-local-certificate", "tls-presented-leaf-untrusted"])
        self.assertEqual(tls["cryptoProperties"]["protocolProperties"]["cipherSuites"],
                         [{"name": "TLS_AES_256_GCM_SHA384"}])
        self.assertEqual(tls["cryptoProperties"]["protocolProperties"]["version"], "1.3")
        self.assertEqual(tls["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"],
                         [{"ref": cert["bom-ref"]}])
        self.assertEqual(properties(tls)["ot-pqc:negotiated-tls-kem-or-group"], ["unknown"])
        self.assertEqual(ssh["cryptoProperties"]["protocolProperties"]["type"], "ssh")
        self.assertEqual(properties(ssh)["ot-pqc:ssh-advertised-kex"],
                         ["curve25519-sha256", "mlkem768x25519-sha256"])
        self.assertEqual(properties(ssh)["ot-pqc:negotiated-ssh-key-exchange"], ["unknown"])
        self.assertEqual([c["cryptoProperties"]["assetType"] for c in crypto],
                         ["certificate", "protocol", "protocol"])
        metadata = properties(result["metadata"])
        self.assertEqual(metadata["ot-pqc:evidence-pack-sha256"],
                         [hashlib.sha256(packed.read_bytes()).hexdigest()])
        self.assertEqual(metadata["ot-pqc:overall-pqc-readiness"], ["unknown"])
        self.assertIn("ot-pqc:unverified-vendor-statement-sha256", metadata)
        self.assertNotIn("Vendor says PQC-ready", output.read_text())

    def test_single_local_certificate_is_explicitly_only_operator_supplied(self):
        packed = self.pack([CERT])
        output = self.root / "cbom.json"
        self.assertEqual(main(["export-cbom", str(packed), "--output", str(output)]), 0)
        result = json.loads(output.read_text())
        self.assertEqual(properties(result["components"][1])["ot-pqc:observation-role"],
                         ["operator-supplied-local-certificate"])
        self.assertEqual(properties(result["metadata"])["ot-pqc:missing-observation"],
                         ["tls_handshake", "ssh_advertisement", "firmware_file_inspection"])

    def test_legacy_pack_without_firmware_field_remains_readable(self):
        packed = self.pack([CERT])
        old = json.loads(packed.read_text())
        old["missing_observations"] = ["tls_handshake", "ssh_advertisement"]
        packed.write_text(json.dumps(old))
        output = self.root / "cbom.json"
        self.assertEqual(main(["export-cbom", str(packed), "--output", str(output)]), 0)
        result = json.loads(output.read_text())
        self.assertIn("firmware_file_inspection",
                      properties(result["metadata"])["ot-pqc:missing-observation"])

    def test_rejects_invalid_claims_and_protects_input(self):
        packed = self.pack([CERT])
        original = packed.read_bytes()
        self.assertEqual(main(["export-cbom", str(packed), "--output", str(packed)]), 2)
        self.assertEqual(packed.read_bytes(), original)
        output = self.root / "cbom.json"
        for change in (
            lambda p: p.update(overall_pqc_readiness="ready"),
            lambda p: p.update(missing_observations=[]),
            lambda p: p["observations"][0]["observation"].pop("sha256_der"),
        ):
            value = json.loads(original)
            change(value)
            packed.write_text(json.dumps(value))
            self.assertEqual(main(["export-cbom", str(packed), "--output", str(output)]), 2)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
