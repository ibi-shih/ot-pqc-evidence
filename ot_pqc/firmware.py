"""Bounded, offline inspection of an operator-supplied firmware/update file.

Only file hashes, bounded archive/metadata observations, parseable certificates,
and candidate ASCII strings are reported. Input code is never run or extracted.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import re
import stat
import struct
import zlib
import zipfile
from contextlib import nullcontext
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from .formats import detect_header
from .input_snapshot import InputSnapshot, capture_input
from .embedded_material import locate_pqc_material
from .pqc_material import recognize_mlkem_spki, recognize_mldsa_spki, recognize_slhdsa_spki
from .scanner import ProbeError, certificate_observation


FILE_LIMIT = 1024 * 1024 * 1024
BUFFER_LIMIT = 64 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
MEMBER_LIMIT = 256 * 1024 * 1024
EXPANDED_LIMIT = 512 * 1024 * 1024
MEMBER_COUNT_LIMIT = 128
RATIO_LIMIT = 100
CERT_LIMIT = 16
PEM_CANDIDATE_LIMIT = 64
CERT_BYTES_LIMIT = 1024 * 1024
MARKER_HIT_LIMIT = 64
METADATA_LIMIT = 1024 * 1024
METADATA_CLAIMS_LIMIT = 16
CMS_OID = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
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


def _zip_directory_preflight(handle, *, allow_trailing=False):
    """Conservative classic ZIP check; ZIP64 and ambiguous layouts are deferred."""
    handle.seek(0, 2)
    length = handle.tell()
    handle.seek(max(0, length - 65557))
    tail = handle.read(65557)
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        return "archive_directory_layout_unsupported"
    disk, cd_disk, local_count, count, cd_size, cd_offset, comment = struct.unpack_from("<4H2IH", tail, pos+4)
    if (pos + 22 + comment > len(tail) or
            (not allow_trailing and pos + 22 + comment != len(tail)) or
            disk or cd_disk or local_count != count):
        return "archive_directory_layout_unsupported"
    if count == 65535 or cd_size == 0xffffffff or cd_offset == 0xffffffff or tail[max(0,pos-20):pos-16] == b"PK\x06\x07":
        return "archive_zip64_preflight_unsupported"
    if cd_size > 1024 * 1024:
        return "archive_directory_over_1_MiB"
    end = length - len(tail) + pos
    if cd_size > end or cd_offset > end - cd_size:
        return "archive_directory_layout_unsupported"
    handle.seek(end - cd_size)
    directory = handle.read(cd_size)
    cursor = entries = 0
    while cursor < len(directory):
        if len(directory)-cursor < 46 or directory[cursor:cursor+4] != b"PK\x01\x02":
            return "archive_directory_layout_unsupported"
        name, extra, comment = struct.unpack_from("<3H", directory, cursor+28)
        cursor += 46 + name + extra + comment
        entries += 1
        if entries > MEMBER_COUNT_LIMIT:
            return "archive_member_count_over_128"
    if cursor != len(directory) or entries != count:
        return "archive_directory_layout_unsupported"
    return None


def scan_firmware_file(
    path: Path, *, source_url: str | None = None,
    expected_sha256: str | None = None, expected_sha512: str | None = None,
    select_member: str | None = None,
) -> dict[str, Any]:
    """Inspect a private copy without network access, execution, or member extraction."""
    source_url = _source_url(source_url)
    with capture_input(path, file_limit=FILE_LIMIT, buffer_limit=BUFFER_LIMIT,
                       chunk_size=CHUNK_SIZE) as snapshot:
        return _scan_snapshot(snapshot, path, source_url=source_url,
                              expected_sha256=expected_sha256,
                              expected_sha512=expected_sha512,
                              select_member=select_member)


def _scan_snapshot(
    snapshot: InputSnapshot, path: Path, *, source_url: str | None,
    expected_sha256: str | None, expected_sha512: str | None,
    select_member: str | None,
) -> dict[str, Any]:
    data, size = snapshot.head, snapshot.size
    sha256, sha512 = snapshot.sha256, snapshot.sha512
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
    member_inventory: list[dict[str, Any]] = []
    cms_objects: list[dict[str, Any]] = []
    metadata_claims: list[dict[str, Any]] = []
    total_expanded = 0
    member_count = 0
    archive_member_limit_reached = False

    def inspect_cms(payload: bytes, location: str) -> bool:
        """Read CMS-carried certificates; this does not check a signer or signature."""
        nonlocal certificates_truncated
        if not (payload.startswith(b"\x30") and CMS_OID in payload[:64]):
            return False
        try:
            carried = pkcs7.load_der_pkcs7_certificates(payload)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            skipped.append({"member": location, "reason": "cms_signeddata_not_decoded"})
            return True
        cms_objects.append({
            "location": location, "certificates_carried": len(carried),
            "signature_verified": False,
        })
        for cert in carried:
            if len(certificates) >= CERT_LIMIT:
                certificates_truncated = True
                break
            observed = certificate_observation(cert.public_bytes(Encoding.DER), location)
            observed["kind"] = "embedded_x509_certificate"
            observed["evidence_role"] = "cms_carried_certificate_unverified"
            observed["interpretation"] = (
                "Carried in supplied CMS bytes; signer, signature, trust, "
                "installation and use are not verified.")
            certificates.append(observed)
        return True

    def inspect_metadata(payload: bytes, location: str) -> None:
        """Copy small, explicitly unverified claims from recognizable JSON metadata."""
        if not location.lower().endswith(".json") or len(payload) > METADATA_LIMIT:
            return
        try:
            obj = json.loads(payload)
        except (ValueError, RecursionError, UnicodeError):
            return
        if not isinstance(obj, dict):
            return
        for key in ("firmwareMetadata", "dataPackage"):
            detail = obj.get(key)
            if not isinstance(detail, dict) or len(metadata_claims) >= METADATA_CLAIMS_LIMIT:
                continue
            product = detail.get("productInfo") if key == "dataPackage" else detail
            if not isinstance(product, dict):
                product = detail
            version = product.get("version")
            ids = product.get("productId")
            product_ids = (
                [x["id"][:100] for x in ids[:16]
                 if isinstance(x, dict) and isinstance(x.get("id"), str)
                 and x["id"][:100] and x["id"][:100].isprintable()]
                if isinstance(ids, list) else []
            )
            if not isinstance(version, str) or not version or not version[:100].isprintable():
                continue
            metadata_claims.append({
                "location": location, "version": version[:100],
                "product_ids": product_ids,
                "verification_status": "unverified_package_metadata",
            })

    def inspect(payload: bytes, location: str) -> None:
        nonlocal inspected, invalid_pem_count, markers_truncated, certificates_truncated
        nonlocal pem_candidates
        inspected += 1
        inspect_cms(payload, location)
        inspect_metadata(payload, location)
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
                cert["evidence_role"] = "embedded_pem_certificate_unverified"
                cert["interpretation"] = (
                    "Found in supplied file bytes; installation, trust and use are not verified.")
                certificates.append(cert)
            except ProbeError:
                invalid_pem_count += 1
            offset = end

    def inspect_archive(payload: Any, prefix: str, *, selected: str | None = None) -> None:
        nonlocal total_expanded, member_count, archive_member_limit_reached
        # Preflight and parser use the same open handle.
        with (io.BytesIO(payload) if isinstance(payload, bytes) else nullcontext(payload)) as handle:
            reason = _zip_directory_preflight(handle, allow_trailing=(not prefix and cms_candidate))
            if reason:
                if select_member is not None:
                    raise ProbeError("Selected archive rejected by preflight: " + reason)
                archive_member_limit_reached = reason == "archive_member_count_over_128"
                skipped.append({"member": prefix or _display_name(path.name), "reason": reason})
                return
            handle.seek(0)
            with zipfile.ZipFile(handle) as archive:
                members = archive.infolist()
                member_count += len(members)
                if member_count > MEMBER_COUNT_LIMIT:
                    if selected is not None or select_member is not None:
                        raise ProbeError("ZIP layers exceed 128 total members")
                    archive_member_limit_reached = True
                    skipped.append({"member": prefix or _display_name(path.name), "reason": "archive_member_count_over_128"})
                    return
                if selected is not None and sum(info.filename == selected and not info.is_dir()
                                                for info in members) != 1:
                    raise ProbeError("Selected member must name exactly one top-level ZIP file")
                for info in members:
                    if info.is_dir():
                        continue
                    location = _display_name(prefix + info.filename)
                    member_inventory.append({"member": location, "size_bytes": info.file_size})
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
                        reason = "member_over_256_MiB"
                    elif info.file_size > RATIO_LIMIT * max(1, info.compress_size):
                        reason = "compression_ratio_over_100"
                    elif total_expanded + info.file_size > EXPANDED_LIMIT:
                        reason = "total_expansion_over_512_MiB"
                    if reason:
                        if selected == info.filename:
                            raise ProbeError(f"Selected ZIP member cannot be inspected: {reason}")
                        skipped.append({"member": location, "reason": reason})
                        continue
                    if info.file_size > BUFFER_LIMIT:
                        mh256, mh512 = hashlib.sha256(), hashlib.sha512()
                        count = 0
                        with archive.open(info) as handle:
                            while chunk := handle.read(CHUNK_SIZE):
                                count += len(chunk)
                                if count > info.file_size or count > MEMBER_LIMIT:
                                    raise ProbeError("ZIP member exceeds bounded size")
                                mh256.update(chunk)
                                mh512.update(chunk)
                        if count != info.file_size:
                            raise ProbeError("ZIP member size differs from bounded read")
                        total_expanded += count
                        member_inventory[-1].update(sha256=mh256.hexdigest(), sha512=mh512.hexdigest(), inspection_mode="hash_only")
                        skipped.append({"member": location, "reason": "large_member_hash_only_parser_pending"})
                        continue
                    with archive.open(info) as handle:
                        member_bytes = handle.read(BUFFER_LIMIT + 1)
                    if len(member_bytes) > MEMBER_LIMIT or len(member_bytes) != info.file_size:
                        raise ProbeError("ZIP member size differs from bounded read")
                    member_inventory[-1].update(sha256=hashlib.sha256(member_bytes).hexdigest(), sha512=hashlib.sha512(member_bytes).hexdigest(), header_format_hint=detect_header(member_bytes[:4096]))
                    total_expanded += len(member_bytes)
                    nested = zipfile.is_zipfile(io.BytesIO(member_bytes))
                    if selected == info.filename:
                        if not nested:
                            raise ProbeError("Selected ZIP member is not a readable nested ZIP")
                        inspect_archive(member_bytes, location + "!/")
                    elif nested or member_bytes.startswith(b"PK\x03\x04"):
                        skipped.append({"member": location, "reason": "nested_archive_not_inspected"})
                    else:
                        inspect(member_bytes, location)


    cms_candidate = size <= BUFFER_LIMIT and data.startswith(b"\x30") and CMS_OID in data[:64]
    is_zip = zipfile.is_zipfile(snapshot.stream) if size > BUFFER_LIMIT else zipfile.is_zipfile(io.BytesIO(data))
    if size <= BUFFER_LIMIT and data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")) and not is_zip:
        raise ProbeError("Cannot safely inspect ZIP: invalid archive")
    if size > BUFFER_LIMIT and not is_zip:
        skipped.append({"member": _display_name(path.name), "reason": "large_file_hash_only_parser_pending"})
    if select_member is not None and not is_zip:
        raise ProbeError("--select-member requires a ZIP container")
    try:
        if is_zip:
            if cms_candidate:
                inspect_cms(data, _display_name(path.name))
            inspect_archive(snapshot.stream if size > BUFFER_LIMIT else data, "", selected=select_member)
        elif size <= BUFFER_LIMIT:
            inspect(data, _display_name(path.name))
    except (zipfile.BadZipFile, RuntimeError, EOFError, OSError, ValueError,
            NotImplementedError, zlib.error) as exc:
        raise ProbeError(f"Cannot safely inspect ZIP: {exc}") from exc

    is_cms = bool(cms_candidate and any(
        item["location"] == _display_name(path.name) for item in cms_objects))
    return {
        "kind": "firmware_file_inspection", "source": path.name,
        "source_url": source_url, "source_url_verified": False,
        "file_sha256": sha256, "file_sha512": sha512, "size_bytes": size,
        "input_consistency": {
            "mode": "private_temporary_snapshot",
            "hash_and_inspection_same_capture": True,
            "source_metadata_checks": "passed",
            "source_authenticity": "unknown",
        },
        "operator_supplied_hash_matches": matched,
        "file_format": ("cms_signeddata_with_zip" if is_cms else "zip") if is_zip
                       else ("cms_signeddata" if is_cms else "raw_or_opaque_binary"),
        "header_format_hint": detect_header(data[:4096]),
        "header_hint_verified": False,
        "pqc_embedded_material": {**locate_pqc_material(data), "firmware_bytes": size, "input_is_full_firmware": len(data) == size},
        "pqc_public_key_structure": (recognize_mlkem_spki(data) or recognize_mldsa_spki(data) or recognize_slhdsa_spki(data)) if size <= 4096 else None,
        "hash_bytes_read": size,
        "inspection_mode": "hash_only" if size > BUFFER_LIMIT and not is_zip else "bounded_static",
        "file_extension": path.suffix.lower(),
        "inspected_regions": inspected, "skipped_members": skipped,
        "archive_member_limit_reached": archive_member_limit_reached,
        "archive_member_entries_seen": member_count if not archive_member_limit_reached else None,
        "archive_member_scan_status": "partial_member_limit" if archive_member_limit_reached else "limit_not_triggered",
        "selected_member": _display_name(select_member) if select_member is not None else None,
        "member_inventory": member_inventory, "cms_objects": cms_objects,
        "package_metadata_claims": metadata_claims,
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
            "CMS-carried certificates do not establish a valid signer or signature. "
            "No signature, vendor identity, malware absence, or PQC readiness is verified."
        ),
    }
