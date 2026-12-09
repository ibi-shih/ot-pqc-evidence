"""Generated test certificates, not production keys or firmware."""
import datetime
import tempfile
import unittest
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID
from ot_pqc.firmware import scan_firmware_file

class CertificateGroundTruth(unittest.TestCase):
    def test_generated_certificates(self):
        for key in (rsa.generate_private_key(public_exponent=65537, key_size=2048),
                    ec.generate_private_key(ec.SECP256R1())):
            with self.subTest(key=type(key).__name__), tempfile.TemporaryDirectory() as d:
                name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic lab fixture")])
                now = datetime.datetime.now(datetime.timezone.utc)
                cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                        .public_key(key.public_key()).serial_number(x509.random_serial_number())
                        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                        .sign(key, hashes.SHA256()))
                p = Path(d) / "fixture.bin"
                p.write_bytes(b"synthetic fixture\n" + cert.public_bytes(serialization.Encoding.PEM))
                result = scan_firmware_file(p)
                self.assertEqual(len(result["embedded_certificates"]), 1)
                self.assertEqual(result["embedded_certificates"][0]["kind"], "embedded_x509_certificate")
                self.assertIn("not verified", result["embedded_certificates"][0]["interpretation"])
                self.assertEqual(result["invalid_pem_candidates"], 0)

if __name__ == "__main__":
    unittest.main()
