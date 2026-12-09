import hashlib
import json
import socket
import ssl
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ot_pqc.cli import main
from ot_pqc.scanner import (
    ProbeError, certificate_observation, parse_ssh_kexinit,
    report,
)


def make_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab-device.local")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def kex_packet(names):
    fields = [",".join(names), "ssh-ed25519", "aes128-ctr", "aes128-ctr",
              "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
    payload = b"\x14" + b"a" * 16
    for field in fields:
        encoded = field.encode("ascii")
        payload += struct.pack(">I", len(encoded)) + encoded
    payload += b"\x00" + b"\x00" * 4
    padding = (8 - (5 + len(payload)) % 8) % 8
    if padding < 4:
        padding += 8
    return (struct.pack(">I", len(payload) + padding + 1) +
            bytes([padding]) + payload + b"p" * padding)


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_pem, cls.key_pem = make_certificate()

    def test_certificate_reports_classical_key_without_readiness_claim(self):
        finding = certificate_observation(self.cert_pem, "fixture.pem")
        self.assertEqual(finding["public_key"], {"family": "RSA", "bits": 2048})
        self.assertEqual(finding["finding"], "classical_public_key_observed")
        self.assertEqual(report("LAB", "Gateway", "1.0", finding)["overall_pqc_readiness"], "unknown")

    def test_invalid_kexinit_is_rejected(self):
        with self.assertRaises(ProbeError):
            parse_ssh_kexinit(b"\x14" + b"a" * 16 + b"\xff\xff\xff\xff")

    def test_ssh_probe_reads_local_server_advertisement(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        errors = []

        def serve():
            try:
                with server:
                    conn, _ = server.accept()
                    with conn:
                        self.assertTrue(conn.recv(255).startswith(b"SSH-2.0-"))
                        conn.sendall(b"SSH-2.0-lab-fixture\r\n" +
                                     kex_packet(["curve25519-sha256", "mlkem768x25519-sha256"]))
            except Exception as exc:
                errors.append(exc)

        with tempfile.TemporaryDirectory() as folder:
            allowlist = Path(folder) / "allowlist.txt"
            output = Path(folder) / "ssh.json"
            allowlist.write_text("127.0.0.1\n")
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            self.assertEqual(main(["probe", "ssh", "127.0.0.1", "--port", str(port),
                                   "--active-lab", "--allowlist", str(allowlist),
                                   "--asset-id", "LAB-1", "--model", "Gateway-A",
                                   "--firmware", "1.2.3", "--output", str(output)]), 0)
            thread.join(5)
            finding = json.loads(output.read_text())["observations"][0]
        self.assertFalse(errors)
        self.assertFalse(thread.is_alive())
        self.assertEqual(finding["connected_ip"], "127.0.0.1")
        self.assertEqual(finding["pqc_kex_status"], "advertised")
        self.assertEqual(finding["pqc_named_kex_algorithms"], ["mlkem768x25519-sha256"])

    def test_tls_probe_reports_unknown_kex_with_local_tls(self):
        with tempfile.TemporaryDirectory() as folder:
            cert_path, key_path = Path(folder) / "cert.pem", Path(folder) / "key.pem"
            cert_path.write_bytes(self.cert_pem)
            key_path.write_bytes(self.key_pem)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert_path), str(key_path))
            # This fixture tests observation, not session resumption. Avoid
            # post-handshake ticket writes racing the observation-only client.
            context.num_tickets = 0
            server = socket.socket()
            server.settimeout(5)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port = server.getsockname()[1]
            errors = []

            handshake_done = threading.Event()

            def serve():
                stage = "accept"
                try:
                    with server:
                        conn, _ = server.accept()
                        with conn:
                            conn.settimeout(5)
                            stage = "handshake"
                            with context.wrap_socket(conn, server_side=True):
                                handshake_done.set()
                                stage = "close"
                except Exception as exc:
                    errors.append((stage, repr(exc)))

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            allowlist = Path(folder) / "lab-allowlist.txt"
            output = Path(folder) / "tls.json"
            allowlist.write_text("127.0.0.1\n")
            self.assertEqual(main(["probe", "tls", "127.0.0.1", "--port", str(port),
                                   "--active-lab", "--allowlist", str(allowlist),
                                   "--sni", "lab-device.local", "--asset-id", "LAB-1",
                                   "--model", "Gateway-A", "--firmware", "1.2.3",
                                   "--output", str(output)]), 0)
            thread.join(5)
            finding = json.loads(output.read_text())["observations"][0]
            self.assertFalse(errors)
            self.assertFalse(thread.is_alive())
            self.assertTrue(handshake_done.is_set())
            self.assertEqual(finding["key_exchange_status"], "unknown")
            self.assertEqual(finding["connected_ip"], "127.0.0.1")
            self.assertEqual(finding["server_name"], "lab-device.local")
            self.assertEqual(finding["leaf_certificate"]["public_key"]["family"], "RSA")
            self.assertFalse(finding["certificate_trust_checked"])

    def test_cli_requires_lab_flag_and_offline_path_works(self):
        with tempfile.TemporaryDirectory() as folder:
            path, output = Path(folder) / "cert.pem", Path(folder) / "report.json"
            path.write_bytes(self.cert_pem)
            common = ["--asset-id", "LAB-1", "--model", "Gateway-A",
                      "--firmware", "1.2.3", "--output", str(output)]
            with patch("socket.create_connection", side_effect=AssertionError("unexpected network")):
                self.assertEqual(main(["probe", "tls", "127.0.0.1", *common]), 2)
                self.assertEqual(main(["probe", "tls", "127.0.0.1", "--active-lab",
                                       *common]), 2)
            allowlist = Path(folder) / "lab-allowlist.txt"
            allowlist.write_text("127.0.0.2\n")
            with patch("socket.create_connection", side_effect=AssertionError("unexpected network")):
                self.assertEqual(main(["probe", "tls", "127.0.0.1", "--active-lab",
                                       "--allowlist", str(allowlist), *common]), 2)
            self.assertFalse(output.exists())
            self.assertEqual(main(["cert", str(path), *common[:-2],
                                   "--output", str(path)]), 2)
            self.assertEqual(path.read_bytes(), self.cert_pem)
            self.assertEqual(main(["cert", str(path), *common]), 0)
            result = json.loads(output.read_text())
            self.assertEqual(result["asset"]["firmware"], "1.2.3")
            self.assertEqual(result["overall_pqc_readiness"], "unknown")
            packed_path = Path(folder) / "evidence-pack.json"
            self.assertEqual(main(["pack", str(output), "--output", str(packed_path)]), 0)
            packed = json.loads(packed_path.read_text())
            self.assertEqual(packed["schema_version"], "0.2")
            self.assertEqual(packed["observations"][0]["source_report"]["sha256"],
                             hashlib.sha256(output.read_bytes()).hexdigest())
            self.assertEqual(packed["overall_pqc_readiness"], "unknown")
            cbom_path = Path(folder) / "cbom.json"
            self.assertEqual(main(["export-cbom", str(packed_path),
                                   "--output", str(cbom_path)]), 0)
            cbom = json.loads(cbom_path.read_text())
            self.assertEqual(cbom["specVersion"], "1.7")
            self.assertEqual(cbom["components"][1]["cryptoProperties"]["assetType"],
                             "certificate")


if __name__ == "__main__":
    unittest.main()
