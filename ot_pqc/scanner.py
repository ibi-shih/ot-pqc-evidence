"""Bounded, observational probes for an explicitly authorized lab device."""

from __future__ import annotations

import hashlib
import socket
import ssl
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from . import __version__


class ProbeError(Exception):
    """An observation cannot be completed or decoded."""


def certificate_observation(data: bytes, source: str) -> dict[str, Any]:
    """Describe one X.509 certificate without validating its trust chain."""
    try:
        cert = (x509.load_pem_x509_certificate(data) if data.lstrip().startswith(b"-----BEGIN CERTIFICATE-----")
                else x509.load_der_x509_certificate(data))
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            family, detail = "RSA", {"bits": key.key_size}
        elif isinstance(key, ec.EllipticCurvePublicKey):
            family, detail = "EC", {"curve": key.curve.name, "bits": key.key_size}
        elif isinstance(key, dsa.DSAPublicKey):
            family, detail = "DSA", {"bits": key.key_size}
        elif isinstance(key, ed25519.Ed25519PublicKey):
            family, detail = "Ed25519", {}
        elif isinstance(key, ed448.Ed448PublicKey):
            family, detail = "Ed448", {}
        else:
            family, detail = "unclassified", {"type": type(key).__name__}
        der = cert.public_bytes(Encoding.DER)
    except (ValueError, TypeError) as exc:
        raise ProbeError(f"Cannot decode certificate: {exc}") from exc
    return {
        "kind": "x509_leaf_certificate", "source": source,
        "sha256_der": hashlib.sha256(der).hexdigest(),
        "subject": cert.subject.rfc4514_string(),
        "public_key": {"family": family, **detail},
        "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
        "finding": ("classical_public_key_observed" if family != "unclassified"
                    else "unclassified_public_key"),
        "interpretation": "This is one certificate, not an assessment of the whole device.",
    }


def scan_certificate_file(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        data = handle.read(1_000_001)
    if len(data) > 1_000_000:
        raise ProbeError("Certificate file exceeds the 1 MB limit")
    return certificate_observation(data, str(path))


def probe_tls(host: str, port: int = 443, timeout: float = 5, *, sni: str | None = None) -> dict[str, Any]:
    """Make one TLS connection. Trust and hostname validation are not performed."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with context.wrap_socket(raw, server_hostname=sni or host) as conn:
                cert = conn.getpeercert(binary_form=True)
                return {
                    "kind": "tls_handshake", "source": f"{host}:{port}",
                    "connected_ip": conn.getpeername()[0],
                    "server_name": sni,
                    "tls_version": conn.version(),
                    "cipher": conn.cipher()[0] if conn.cipher() else None,
                    "key_exchange_status": "unknown",
                    "key_exchange_note": "Python ssl does not expose the negotiated TLS KEM/group.",
                    "certificate_trust_checked": False,
                    "leaf_certificate": (certificate_observation(cert, f"TLS leaf at {host}:{port}")
                                         if cert else None),
                }
    except (OSError, ssl.SSLError) as exc:
        raise ProbeError(f"TLS observation failed: {exc}") from exc


def _read_exact(conn: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = conn.recv(size - len(result))
        if not chunk:
            raise ProbeError("SSH server closed the connection during handshake")
        result.extend(chunk)
    return bytes(result)


def _ssh_banner(conn: socket.socket) -> str:
    for _ in range(20):
        line = bytearray()
        while len(line) < 255:
            ch = _read_exact(conn, 1)
            line.extend(ch)
            if ch == b"\n":
                break
        if not line.endswith(b"\n"):
            raise ProbeError("SSH identification line exceeds 255 bytes")
        if line.startswith(b"SSH-"):
            try:
                return line.strip().decode("ascii")
            except UnicodeDecodeError as exc:
                raise ProbeError("SSH identification is not ASCII") from exc
    raise ProbeError("No SSH identification after 20 lines")


def parse_ssh_kexinit(payload: bytes) -> dict[str, list[str]]:
    """Parse the ten name-lists of RFC 4253 SSH_MSG_KEXINIT."""
    if len(payload) < 17 or payload[0] != 20:
        raise ProbeError("Expected SSH_MSG_KEXINIT")
    fields = ["kex_algorithms", "server_host_key_algorithms", "enc_c2s", "enc_s2c",
              "mac_c2s", "mac_s2c", "compression_c2s", "compression_s2c",
              "languages_c2s", "languages_s2c"]
    offset = 17  # message type and 16-byte cookie
    result = {}
    for field in fields:
        if offset + 4 > len(payload):
            raise ProbeError("Truncated SSH name-list length")
        count = struct.unpack_from(">I", payload, offset)[0]
        offset += 4
        if count > 32768 or offset + count > len(payload):
            raise ProbeError("Invalid SSH name-list length")
        try:
            value = payload[offset:offset + count].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ProbeError("Non-ASCII SSH algorithm name") from exc
        result[field] = value.split(",") if value else []
        offset += count
    if len(payload) - offset != 5:
        raise ProbeError("Invalid SSH KEXINIT trailing fields")
    return result


def probe_ssh(host: str, port: int = 22, timeout: float = 5) -> dict[str, Any]:
    """Read a server's banner and KEXINIT without completing key exchange."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            conn.settimeout(timeout)
            conn.sendall(f"SSH-2.0-ot-pqc-evidence_{__version__}\r\n".encode("ascii"))
            banner = _ssh_banner(conn)
            for _ in range(8):
                packet_length = struct.unpack(">I", _read_exact(conn, 4))[0]
                if not 2 <= packet_length <= 262_144:
                    raise ProbeError("SSH packet size outside allowed range")
                padding = _read_exact(conn, 1)[0]
                if padding + 1 > packet_length:
                    raise ProbeError("SSH packet padding exceeds packet length")
                payload = _read_exact(conn, packet_length - 1)
                payload = payload[:packet_length - padding - 1]
                if payload and payload[0] == 20:
                    fields = parse_ssh_kexinit(payload)
                    names = fields["kex_algorithms"]
                    pqc = [name for name in names if any(
                        word in name.lower() for word in ("mlkem", "ml-kem", "sntrup", "kyber"))]
                    return {
                        "kind": "ssh_advertisement", "source": f"{host}:{port}",
                        "connected_ip": conn.getpeername()[0],
                        "server_banner": banner,
                        "advertised_kex_algorithms": names,
                        "advertised_host_key_algorithms": fields["server_host_key_algorithms"],
                        "pqc_named_kex_algorithms": pqc,
                        "pqc_kex_status": ("advertised" if pqc else "not_advertised_in_observed_handshake"),
                        "interpretation": "Advertisement only; no key exchange or authentication completed.",
                    }
            raise ProbeError("SSH KEXINIT not received within eight packets")
    except OSError as exc:
        raise ProbeError(f"SSH observation failed: {exc}") from exc


def report(asset_id: str, model: str, firmware: str, observation: dict[str, Any]) -> dict[str, Any]:
    firmware_limitations = ([
        "The firmware version and model are operator supplied; package-to-device match is not verified.",
        "Static inspection cannot establish whether candidate code runs on a device.",
    ] if observation["kind"] == "firmware_file_inspection" else [])
    return {
        "schema_version": "0.1", "generated_at": datetime.now(timezone.utc).isoformat(),
        "asset": {"id": asset_id, "model": model, "firmware": firmware},
        "observations": [observation], "overall_pqc_readiness": "unknown",
        "limitations": [
            "One observed endpoint or certificate does not represent every device interface.",
            "TLS key exchange group is not identified by this probe.",
            "SSH algorithms are advertised, not negotiated or authenticated.",
            "Firmware signing, updates, private keys, and proprietary protocols are not inspected.",
            "This is not regulatory conformity, vulnerability assessment, or a security rating.",
        ] + firmware_limitations,
    }
