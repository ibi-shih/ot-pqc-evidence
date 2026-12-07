"""Offline comparison of two operator-supplied firmware observation reports.

Compares what the reports say was observed, not the underlying firmware or a
device's security. Input reports retain their independent provenance.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .cbom import _firmware
from .pack import _report_entry
from .scanner import ProbeError


def _read_firmware_report(path: Path) -> tuple[dict[str, str], dict[str, Any]]:
    identity, entry = _report_entry(path)
    if entry["observation"]["kind"] != "firmware_file_inspection":
        raise ProbeError(f"{path} is not a firmware observation report")
    # Reuse the CBOM export's validation of file hashes, bounded findings, and
    # unverified CMS/metadata status. The throwaway component is never exported.
    _firmware(entry, {"properties": []}, {})
    if any(not isinstance(cert.get("source"), str)
           or not 0 < len(cert["source"]) <= 203
           or not cert["source"].isprintable()
           for cert in entry["observation"]["embedded_certificates"]):
        raise ProbeError(f"{path} has an invalid embedded certificate location")
    return identity, entry


def _marker_map(observation: dict[str, Any]) -> dict[str, list[str]]:
    markers: dict[str, set[str]] = {}
    for item in observation["candidate_crypto_strings"]:
        markers.setdefault(item["marker"].lower(), set()).add(item["location"])
    return {key: sorted(locations) for key, locations in markers.items()}


def _certificate_map(observation: dict[str, Any]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for cert in observation["embedded_certificates"]:
        fingerprint = cert["sha256_der"].lower()
        item = found.setdefault(fingerprint, {
            "sha256_der": fingerprint, "subject": cert["subject"],
            "public_key_family": cert["public_key"]["family"],
            "evidence_roles": set(), "locations": set(),
        })
        item["evidence_roles"].add(cert.get("evidence_role", "embedded_pem_certificate_unverified"))
        item["locations"].add(cert["source"])
    return {
        key: {**item, "evidence_roles": sorted(item["evidence_roles"]),
              "locations": sorted(item["locations"])}
        for key, item in found.items()
    }


def _member_set(observation: dict[str, Any]) -> set[tuple[str, int]]:
    return {(item["member"], item["size_bytes"])
            for item in observation.get("member_inventory", [])}


def _coverage(observation: dict[str, Any]) -> dict[str, Any]:
    return {
        "file_format": observation["file_format"],
        "selected_member": observation.get("selected_member"),
        "zip_member_inventory_recorded": "member_inventory" in observation,
        "inspected_regions": observation["inspected_regions"],
        "skipped_members": observation["skipped_members"],
        "candidate_strings_truncated": observation["candidate_strings_truncated"],
        "certificates_truncated": observation["certificates_truncated"],
    }


def compare_firmware_reports(before: Path, after: Path) -> dict[str, Any]:
    """Compare findings from two versions of one operator-identified asset."""
    if before.resolve() == after.resolve():
        raise ProbeError("Choose two distinct firmware observation reports")
    old_id, old_entry = _read_firmware_report(before)
    new_id, new_entry = _read_firmware_report(after)
    if (old_id["id"], old_id["model"]) != (new_id["id"], new_id["model"]):
        raise ProbeError("Reports must have the same operator-supplied asset ID and model")
    if old_id["firmware"] == new_id["firmware"]:
        raise ProbeError("Reports must have different operator-supplied firmware version labels")
    old, new = old_entry["observation"], new_entry["observation"]
    old_markers, new_markers = _marker_map(old), _marker_map(new)
    old_certs, new_certs = _certificate_map(old), _certificate_map(new)
    old_members, new_members = _member_set(old), _member_set(new)
    coverage_old, coverage_new = _coverage(old), _coverage(new)
    warnings = []
    if coverage_old["selected_member"] != coverage_new["selected_member"]:
        warnings.append("Different nested ZIP selections limit comparable inspection scope.")
    if coverage_old["file_format"] != coverage_new["file_format"]:
        warnings.append("Different recognized file formats limit comparable inspection scope.")
    for label, coverage in (("before", coverage_old), ("after", coverage_new)):
        if (coverage["file_format"] in ("zip", "cms_signeddata_with_zip")
                and not coverage["zip_member_inventory_recorded"]):
            warnings.append(f"{label} report predates ZIP inventory; member differences are incomplete.")
        if coverage["inspected_regions"] == 0:
            warnings.append(f"{label} report inspected no file regions.")
        if coverage["skipped_members"]:
            warnings.append(f"{label} report skipped members; their contents are unobserved.")
        if coverage["candidate_strings_truncated"] or coverage["certificates_truncated"]:
            warnings.append(f"{label} report truncated some findings.")
    same_hash = old["file_sha256"].lower() == new["file_sha256"].lower()
    if same_hash:
        warnings.append("Version labels differ, but reported file SHA-256 hashes are identical; check the inputs.")

    return {
        "schema_version": "0.1", "comparison_type": "firmware_report_observations",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "asset": {"id": old_id["id"], "model": old_id["model"],
                  "identity_verification": "operator_supplied"},
        "before": {
            "firmware_version_label": old_id["firmware"],
            "source_report": old_entry["source_report"],
            "reported_at": old_entry["reported_at"],
            "reported_firmware_file_sha256": old["file_sha256"].lower(),
            "package_metadata_claims": old.get("package_metadata_claims", []),
            "coverage": coverage_old,
        },
        "after": {
            "firmware_version_label": new_id["firmware"],
            "source_report": new_entry["source_report"],
            "reported_at": new_entry["reported_at"],
            "reported_firmware_file_sha256": new["file_sha256"].lower(),
            "package_metadata_claims": new.get("package_metadata_claims", []),
            "coverage": coverage_new,
        },
        "same_reported_firmware_file_sha256": same_hash,
        "observed_differences": {
            "candidate_marker_names": {
                "only_before": [{"marker": key, "locations": old_markers[key]}
                                for key in sorted(old_markers.keys() - new_markers.keys())],
                "only_after": [{"marker": key, "locations": new_markers[key]}
                               for key in sorted(new_markers.keys() - old_markers.keys())],
            },
            "certificate_der_sha256": {
                "only_before": [old_certs[key] for key in sorted(old_certs.keys() - new_certs.keys())],
                "only_after": [new_certs[key] for key in sorted(new_certs.keys() - old_certs.keys())],
            },
            "zip_member_name_and_declared_size": {
                "only_before": [{"member": name, "size_bytes": size}
                                for name, size in sorted(old_members - new_members)],
                "only_after": [{"member": name, "size_bytes": size}
                               for name, size in sorted(new_members - old_members)],
            },
        },
        "coverage_warnings": warnings,
        "overall_pqc_readiness": "unknown",
        "interpretation": (
            "Only differences in supplied reports are shown. A finding observed in only one report "
            "does not prove an algorithm was added or removed, nor that a certificate is installed, "
            "a signature is valid, or a device is PQC-ready. Version and asset labels are "
            "operator supplied; report and firmware hashes do not independently authenticate the files."
        ),
    }
