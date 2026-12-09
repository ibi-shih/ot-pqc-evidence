import base64
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from desktop import pqc_core as p


class PQCCoreTests(unittest.TestCase):
    password = "Test-only-long-passphrase-2026"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.keys, self.receipt = p.generate_keyset(self.root, self.password)
        self.source = self.root / "original.dat"
        self.source.write_bytes(b"Real crypto over synthetic data\x00\xff" * 100)

    def test_encrypted_keys_and_public_receipt(self):
        self.assertEqual(len(list(self.keys.iterdir())), 4)
        self.assertTrue((self.keys/"kem.private.pem").read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertNotIn(self.password, json.dumps(self.receipt))
        self.assertEqual(set(self.receipt["public_key_fingerprints"]), {"ML-KEM-768", "ML-DSA-65"})

    def test_weak_password_and_wrong_key_password_rejected(self):
        with self.assertRaises(p.PQCError): p.generate_keyset(self.root, "short")
        with self.assertRaises(p.PQCError): p.load_private(self.keys/"kem.private.pem", "wrong-password-long", "ML-KEM-768")
        with self.assertRaises(p.PQCError): p.load_private(self.keys/"sign.private.pem", self.password, "ML-KEM-768")

    def test_actual_pqc_file_migration_roundtrip(self):
        sealed = self.root/"sealed.json"; restored = self.root/"restored.dat"
        before = self.source.read_bytes()
        receipt = p.seal_file(self.source, sealed, self.keys/"kem.public.json")
        verified = p.restore_file(sealed, restored, self.keys/"kem.private.pem", self.password, original=self.source)
        self.assertEqual(verified["result"], "migration_verified")
        self.assertEqual(verified["original_comparison"], "matched")
        self.assertEqual(restored.read_bytes(), before)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(receipt["result"], "encryption_completed")
        self.assertNotIn(before[:30], sealed.read_bytes())

    def test_modified_ciphertext_writes_no_plaintext(self):
        sealed = self.root/"sealed.json"; target = self.root/"rejected.dat"
        p.seal_file(self.source, sealed, self.keys/"kem.public.json")
        envelope = json.loads(sealed.read_bytes()); ct = base64.b64decode(envelope["ciphertext_b64"])
        envelope["ciphertext_b64"] = base64.b64encode(ct[:-1]+bytes([ct[-1]^1])).decode()
        sealed.write_text(json.dumps(envelope))
        with self.assertRaises(p.PQCError): p.restore_file(sealed, target, self.keys/"kem.private.pem", self.password)
        self.assertFalse(target.exists())

    def test_wrong_recipient_and_downgrade_rejected(self):
        other, _ = p.generate_keyset(self.root, self.password)
        sealed = self.root/"sealed.json"; target = self.root/"rejected.dat"
        p.seal_file(self.source, sealed, self.keys/"kem.public.json")
        with self.assertRaises(p.PQCError): p.restore_file(sealed, target, other/"kem.private.pem", self.password)
        envelope = json.loads(sealed.read_bytes()); envelope["profile"] = "RSA"
        sealed.write_text(json.dumps(envelope))
        with self.assertRaises(p.PQCError): p.restore_file(sealed, target, self.keys/"kem.private.pem", self.password)
        self.assertFalse(target.exists())

    def test_original_mismatch_does_not_claim_migration_complete(self):
        sealed = self.root/"sealed.json"; target = self.root/"rejected.dat"
        p.seal_file(self.source, sealed, self.keys/"kem.public.json")
        self.source.write_bytes(b"changed original")
        with self.assertRaises(p.PQCError): p.restore_file(sealed, target, self.keys/"kem.private.pem", self.password, original=self.source)
        self.assertFalse(target.exists())

    def test_mldsa_file_signature_and_external_public_key(self):
        signature = self.root/"signature.json"
        p.sign_file(self.source, signature, self.keys/"sign.private.pem", self.password)
        self.assertEqual(p.verify_file(self.source, signature, self.keys/"sign.public.json")["result"], "signature_valid")
        other, _ = p.generate_keyset(self.root, self.password)
        with self.assertRaises(p.PQCError): p.verify_file(self.source, signature, other/"sign.public.json")
        self.source.write_bytes(b"changed")
        with self.assertRaises(p.PQCError): p.verify_file(self.source, signature, self.keys/"sign.public.json")

    def test_modified_signature_and_manifest_fail(self):
        signature = self.root/"signature.json"
        p.sign_file(self.source, signature, self.keys/"sign.private.pem", self.password)
        doc = json.loads(signature.read_bytes()); sig = base64.b64decode(doc["signature_b64"])
        doc["signature_b64"] = base64.b64encode(bytes([sig[0]^1])+sig[1:]).decode()
        signature.write_text(json.dumps(doc))
        with self.assertRaises(p.PQCError): p.verify_file(self.source, signature, self.keys/"sign.public.json")
        doc["extra"] = "not signed"
        signature.write_text(json.dumps(doc))
        with self.assertRaises(p.PQCError): p.verify_file(self.source, signature, self.keys/"sign.public.json")

    def test_duplicate_json_and_public_key_fingerprint_rejected(self):
        public = self.root/"bad-key.json"; public.write_text('{"schema": "a", "schema": "b"}')
        with self.assertRaises(p.PQCError): p.load_public(public, "ML-KEM-768")
        doc = json.loads((self.keys/"kem.public.json").read_bytes()); doc["fingerprint_sha256"] = "0"*64
        public.write_text(json.dumps(doc))
        with self.assertRaises(p.PQCError): p.load_public(public, "ML-KEM-768")

    def test_existing_outputs_preserved(self):
        target = self.root/"existing.dat"; target.write_bytes(b"KEEP")
        with self.assertRaises(ValueError): p.seal_file(self.source, target, self.keys/"kem.public.json")
        with self.assertRaises(ValueError): p.sign_file(self.source, target, self.keys/"sign.private.pem", self.password)
        self.assertEqual(target.read_bytes(), b"KEEP")

    def test_real_algorithm_capability_selftest(self):
        result = p.capability_selftest()
        self.assertEqual(result["result"], "passed")
        self.assertGreaterEqual(len(result["checks"]), 13)
        self.assertFalse(result["device_migration_assessed"])
        self.assertFalse(result["private_keys_saved"])

    def test_bounded_input_rejected_before_output(self):
        with patch.object(p, "FILE_LIMIT", 10):
            with self.assertRaises(ValueError):
                p.seal_file(self.source, self.root/"too-large.json", self.keys/"kem.public.json")
        self.assertFalse((self.root/"too-large.json").exists())

    def test_unsupported_algorithm_rejected(self):
        with self.assertRaises(p.PQCError): p.load_public(self.keys/"sign.public.json", "RSA")
        with self.assertRaises(p.PQCError): p.load_private(self.keys/"sign.private.pem", self.password, "RSA")


if __name__ == "__main__": unittest.main()
