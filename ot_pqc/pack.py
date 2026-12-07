"""Offline evidence pack for one asset and one firmware version."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .scanner import ProbeError


REPORT_LIMIT = 2_000_000
STATEMENT_LIMIT = 65_536
DOCUMENT_LIMIT = 20_000_000
OBSERVATION_KINDS = (
    "x509_leaf_certificate", "tls_handshake", "ssh_advertisement",
    "firmware_file_inspection",
)
UNVERIFIED_AREAS = (
    "negotiated_tls_kem_or_group",
    "negotiated_ssh_key_exchange",
    "firmware_signing_and_update_process",
    "private_keys_and_proprietary_protocols",
    "other_device_interfaces",
)


def _read_bounded(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise ProbeError(f"Cannot read {path}: {exc}") from exc
    if len(data) > limit:
        raise ProbeError(f"{path} exceeds the {limit} byte limit")
    return data


def _source(path: Path, data: bytes) -> dict[str, Any]:
    return {
        "filename": path.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
    }


def _report_entry(path: Path) -> tuple[dict[str, str], dict[str, Any]]:
    data = _read_bounded(path, REPORT_LIMIT)
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ProbeError(f"Invalid UTF-8 JSON report {path}: {exc}") from exc
    if not isinstance(document, dict) or document.get("schema_version") != "0.1":
        raise ProbeError(f"{path} must be a v0.1 observation report")
    asset = document.get("asset")
    if not isinstance(asset, dict) or any(
        not isinstance(asset.get(field), str) or not asset[field].strip()
        for field in ("id", "model", "firmware")
    ):
        raise ProbeError(f"{path} has incomplete asset identity")
    observations = document.get("observations")
    if (not isinstance(observations, list) or len(observations) != 1
            or not isinstance(observations[0], dict)
            or observations[0].get("kind") not in OBSERVATION_KINDS):
        raise ProbeError(f"{path} must contain one supported observation")
    if document.get("overall_pqc_readiness") != "unknown":
        raise ProbeError(f"{path} has an unsupported readiness claim")
    if not isinstance(document.get("generated_at"), str) or not document["generated_at"]:
        raise ProbeError(f"{path} is missing its reported timestamp")
    limitations = document.get("limitations")
    if (not isinstance(limitations, list) or not limitations
            or any(not isinstance(item, str) for item in limitations)):
        raise ProbeError(f"{path} is missing its observation limitations")
    identity = {field: asset[field] for field in ("id", "model", "firmware")}
    entry = {
        "evidence_class": "local_report_observation",
        "source_report": _source(path, data),
        "reported_at": document["generated_at"],
        "observation": observations[0],
        "source_report_limitations": limitations,
    }
    return identity, entry


def build_pack(
    reports: list[Path],
    vendor_statements: list[Path] | None = None,
    vendor_documents: list[Path] | None = None,
) -> dict[str, Any]:
    """Combine local v0.1 reports; never interpret vendor files as scan results."""
    if not reports:
        raise ProbeError("At least one observation report is required")
    asset = None
    observations = []
    seen_reports = set()
    firmware_count = 0
    for path in reports:
        identity, entry = _report_entry(path)
        if entry["observation"]["kind"] == "firmware_file_inspection":
            firmware_count += 1
            if firmware_count > 1:
                raise ProbeError("One evidence pack accepts only one firmware file inspection")
        if asset is None:
            asset = identity
        elif identity != asset:
            raise ProbeError(f"{path} has a different asset ID, model, or firmware")
        digest = entry["source_report"]["sha256"]
        if digest in seen_reports:
            raise ProbeError(f"Duplicate observation report: {path}")
        seen_reports.add(digest)
        observations.append(entry)

    statements = []
    for path in vendor_statements or []:
        data = _read_bounded(path, STATEMENT_LIMIT)
        try:
            text = data.decode("utf-8-sig")
        except UnicodeError as exc:
            raise ProbeError(f"Vendor statement must be UTF-8 text: {path}") from exc
        if not text.strip():
            raise ProbeError(f"Vendor statement is empty: {path}")
        statements.append({
            "evidence_class": "operator_supplied_vendor_statement",
            "verification_status": "unverified",
            "source": _source(path, data),
            "text": text,
        })

    documents = []
    for path in vendor_documents or []:
        data = _read_bounded(path, DOCUMENT_LIMIT)
        if not data:
            raise ProbeError(f"Vendor document is empty: {path}")
        documents.append({
            "evidence_class": "vendor_document_reference",
            "verification_status": "not_interpreted",
            "source": _source(path, data),
        })

    observed = {item["observation"]["kind"] for item in observations}
    return {
        "schema_version": "0.2",
        "pack_type": "single_asset_pqc_evidence",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "asset": asset,
        "observations": observations,
        "vendor_statements": statements,
        "vendor_documents": documents,
        "missing_observations": [kind for kind in OBSERVATION_KINDS if kind not in observed],
        "unverified_areas": list(UNVERIFIED_AREAS),
        "overall_pqc_readiness": "unknown",
        "limitations": [
            "File hashes identify input bytes, not their authenticity or accuracy.",
            "Operator-supplied vendor statements are not independently verified.",
            "A missing observation does not mean the device lacks that interface.",
            "This pack does not establish device-wide PQC readiness or compliance.",
        ],
    }
