"""Bounded, offline inspection of an operator-supplied firmware/update file.

Only exact file hashes, parseable PEM certificates, and candidate ASCII strings
are reported. No code from the input is run, and no ZIP member is extracted.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import re
import stat
import zlib
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .scanner import ProbeError, certificate_observation


FILE_LIMIT = 64 * 1024 * 1024
MEMBER_LIMIT = 8 * 1024 * 1024
EXPANDED_LIMIT = 64 * 1024 * 1024
MEMBER_COUNT_LIMIT = 128
RATIO_LIMIT = 100
CERT_LIMIT = 16
PEM_CANDIDATE_LIMIT = 64
CERT_BYTES_LIMIT = 1024 * 1024
MARKER_HIT_LIMIT = 64
MARKERS = re.compile(
    rb"(?<![A-Za-z0-9_])(?:openssl|libcrypto|mbedtls|wolfssl|liboqs|"
    rb"ml[-_]?kem|ml[-_]?dsa|kyber|dilithium|ecdsa|ed25519|rsa-pss|rsaencryption)"
    rb"(?![A-Za-z0-9_])", re.IGNORECASE,
)
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{5,512}")
PEM_START = b"-----BEGIN CERTIFICATE-----"
PEM_END = b"-----END CERTIFICATE-----"


def _source_url(url: str | None) -> str | None:
    if url is None:
        return None
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username
            or parts.password or parts.query or parts.fragment):
        raise ProbeError("Source URL must be HTTPS without credentials, query, or fragment")
    return url


def _check_expected(value: str | None, actual: str, length: int, label: str) -> bool:
    if value is None:
        return False
    if not re.fullmatch(r"[0-9a-fA-F]{" + str(length) + r"}", value):
        raise ProbeError(f"Expected {label} must be {length} hex characters")
    if not hmac.compare_digest(value.lower(), actual):
        raise ProbeError(f"Firmware {label} does not match operator-supplied expected hash")
    return True


def _display_name(name: str) -> str:
    """Avoid control characters and overly long member names in a JSON report."""
    clean = "".join(c if c.isprintable() else "?" for c in name)
    return clean[:200] + ("..." if len(clean) > 200 else "")


def scan_firmware_file(
    path: Path, *, source_url: str | None = None,
    expected_sha256: str | None = None, expected_sha512: str | None = None,
) -> dict[str, Any]:
    """Inspect supplied bytes without network access, execution, or disk extraction."""
    source_url = _source_url(source_url)
    with path.open("rb") as handle:
        data = handle.read(FILE_LIMIT + 1)
    if not data or len(data) > FILE_LIMIT:
        raise ProbeError("Firmware file must be nonempty and at most 64 MiB")
    sha256 = hashlib.sha256(data).hexdigest()
    sha512 = hashlib.sha512(data).hexdigest()
    matched = {
        "sha256": _check_expected(expected_sha256, sha256, 64, "SHA-256"),
        "sha512": _check_expected(expected_sha512, sha512, 128, "SHA-512"),
    }

    markers: set[tuple[str, str]] = set()
    certificates: list[dict[str, Any]] = []
    invalid_pem_count = 0
    markers_truncated = False
    certificates_truncated = False
    pem_candidates = 0
    inspected = 0
    skipped: list[dict[str, str]] = []

    def inspect(payload: bytes, location: str) -> None:
        nonlocal inspected, invalid_pem_count, markers_truncated, certificates_truncated
        nonlocal pem_candidates
        inspected += 1
        for run in PRINTABLE_RUN.finditer(payload):
            for found in MARKERS.finditer(run.group()):
                if len(markers) >= MARKER_HIT_LIMIT:
                    markers_truncated = True
                    break
                markers.add((found.group().decode("ascii").lower(), location))
            if markers_truncated:
                break
        offset = 0
        while (start := payload.find(PEM_START, offset)) != -1:
            if pem_candidates >= PEM_CANDIDATE_LIMIT:
                certificates_truncated = True
                break
            pem_candidates += 1
            end = payload.find(PEM_END, start, min(len(payload), start + CERT_BYTES_LIMIT))
            if end < 0:
                invalid_pem_count += 1
                offset = start + len(PEM_START)
                continue
            end += len(PEM_END)
            if len(certificates) == CERT_LIMIT:
                certificates_truncated = True
                break
            try:
                cert = certificate_observation(payload[start:end], location)
                cert["kind"] = "embedded_x509_certificate"
                cert["interpretation"] = (
                    "Found in supplied file bytes; installation, trust and use are not verified.")
                certificates.append(cert)
            except ProbeError:
                invalid_pem_count += 1
            offset = end

    is_zip = data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
    if is_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                members = archive.infolist()
                if len(members) > MEMBER_COUNT_LIMIT:
                    raise ProbeError("ZIP has more than 128 members; no data was inspected")
                total = 0
                for info in members:
                    location = _display_name(info.filename)
                    if info.is_dir():
                        continue
                    reason = None
                    if stat.S_ISLNK(info.external_attr >> 16):
                        reason = "symlink"
                    elif info.flag_bits & 1:
                        reason = "encrypted_member"
                    elif info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        reason = "unsupported_compression"
                    elif info.file_size < 0:
                        reason = "invalid_member_size"
                    elif info.file_size > MEMBER_LIMIT:
                        reason = "member_over_8_MiB"
                    elif info.file_size > RATIO_LIMIT * max(1, info.compress_size):
                        reason = "compression_ratio_over_100"
                    elif total + info.file_size > EXPANDED_LIMIT:
                        reason = "total_expansion_over_64_MiB"
                    if reason:
                        skipped.append({"member": location, "reason": reason})
                        continue
                    with archive.open(info) as handle:
                        payload = handle.read(MEMBER_LIMIT + 1)
                    if len(payload) > MEMBER_LIMIT or len(payload) != info.file_size:
                        raise ProbeError("ZIP member size differs from bounded read")
                    total += len(payload)
                    inspect(payload, location)
        except (zipfile.BadZipFile, RuntimeError, EOFError, OSError, ValueError,
                NotImplementedError, zlib.error) as exc:
            raise ProbeError(f"Cannot safely inspect ZIP: {exc}") from exc
    else:
        inspect(data, path.name)

    return {
        "kind": "firmware_file_inspection", "source": path.name,
        "source_url": source_url, "source_url_verified": False,
        "file_sha256": sha256, "file_sha512": sha512, "size_bytes": len(data),
        "operator_supplied_hash_matches": matched,
        "file_format": "zip" if is_zip else "raw_or_opaque_binary",
        "inspected_regions": inspected, "skipped_members": skipped,
        "candidate_crypto_strings": [
            {"marker": marker, "location": location} for marker, location in sorted(markers)
        ],
        "candidate_strings_truncated": markers_truncated,
        "embedded_certificates": certificates,
        "certificates_truncated": certificates_truncated,
        "invalid_pem_candidates": invalid_pem_count,
        "interpretation": (
            "Offline bytes only. Strings are leads, not proof of an implemented or used "
            "algorithm. A certificate in a supplied package is not proof it is installed. "
            "No signature, vendor identity, malware absence, or PQC readiness is verified."
        ),
    }
