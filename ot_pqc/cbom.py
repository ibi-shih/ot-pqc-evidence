"""Export a partial CycloneDX 1.7 CBOM from one offline evidence pack.

The pack is an operator-supplied record, not an authenticated attestation. Only
fields directly supported by its observations become cryptographic assets.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import __version__
from .firmware import FILE_LIMIT, MARKERS, _source_url
from .pack import OBSERVATION_KINDS, _read_bounded
from .scanner import ProbeError


PACK_LIMIT = 16_000_000
SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
PREFIX = "ot-pqc:"


def _property(name: str, value: str) -> dict[str, str]:
    return {"name": PREFIX + name, "value": value}


def _required_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProbeError(f"Evidence pack has missing or invalid {label}")
    return value


def _source(value: Any, label: str) -> dict[str, Any]:
    if (not isinstance(value, dict) or not isinstance(value.get("filename"), str)
            or not value["filename"] or not isinstance(value.get("sha256"), str)
            or not SHA256.fullmatch(value["sha256"])
            or type(value.get("size_bytes")) is not int or value["size_bytes"] < 0):
        raise ProbeError(f"Evidence pack has invalid {label} source reference")
    return value


def load_pack(path: Path) -> tuple[dict[str, Any], str]:
    """Read a bounded v0.2 pack, checking the fields the exporter relies on."""
    data = _read_bounded(path, PACK_LIMIT)
    try:
        pack = json.loads(data.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProbeError(f"Invalid UTF-8 JSON evidence pack {path}: {exc}") from exc
    if (not isinstance(pack, dict) or pack.get("schema_version") != "0.2"
            or pack.get("pack_type") != "single_asset_pqc_evidence"):
        raise ProbeError("CBOM export requires a v0.2 single-asset evidence pack")
    if pack.get("overall_pqc_readiness") != "unknown":
        raise ProbeError("Cannot export a pack with a PQC readiness claim")
    asset = pack.get("asset")
    if not isinstance(asset, dict):
        raise ProbeError("Evidence pack has no asset identity")
    for field in ("id", "model", "firmware"):
        _required_string(asset.get(field), f"asset.{field}")
    observations = pack.get("observations")
    if not isinstance(observations, list) or not observations:
        raise ProbeError("Evidence pack has no observations")
    for index, entry in enumerate(observations):
        if not isinstance(entry, dict) or entry.get("evidence_class") != "local_report_observation":
            raise ProbeError(f"Observation {index} has an unsupported evidence class")
        _source(entry.get("source_report"), f"observation {index}")
        _required_string(entry.get("reported_at"), f"observation {index} timestamp")
        observation = entry.get("observation")
        if not isinstance(observation, dict) or observation.get("kind") not in OBSERVATION_KINDS:
            raise ProbeError(f"Observation {index} has an unsupported kind")
        _required_string(observation.get("source"), f"observation {index} source")
    observed = {item["observation"]["kind"] for item in observations}
    expected_missing = [kind for kind in OBSERVATION_KINDS if kind not in observed]
    missing = pack.get("missing_observations")
    legacy_missing = [kind for kind in expected_missing if kind != "firmware_file_inspection"]
    if missing != expected_missing and not (
        "firmware_file_inspection" not in observed and missing == legacy_missing
    ):
        raise ProbeError("Evidence pack has inconsistent missing observations")
    # Older v0.2 packs predate firmware inspection. Their omission means not
    # observed, not evidence that a firmware file was inspected.
    pack["missing_observations"] = expected_missing
    if (not isinstance(pack.get("unverified_areas"), list)
            or any(not isinstance(v, str) for v in pack["unverified_areas"])):
        raise ProbeError("Evidence pack has invalid unverified areas")
    for field, status in (("vendor_statements", "unverified"),
                          ("vendor_documents", "not_interpreted")):
        entries = pack.get(field)
        if not isinstance(entries, list):
            raise ProbeError(f"Evidence pack has invalid {field}")
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict) or entry.get("verification_status") != status:
                raise ProbeError(f"{field} entry {index} has an unsupported verification status")
            _source(entry.get("source"), f"{field} entry {index}")
    return pack, hashlib.sha256(data).hexdigest()


def _provenance(entry: dict[str, Any], role: str) -> list[dict[str, str]]:
    source = entry["source_report"]
    observation = entry["observation"]
    return [
        _property("observation-role", role),
        _property("report-sha256", source["sha256"]),
        _property("report-filename", source["filename"]),
        _property("reported-at", entry["reported_at"]),
        _property("observation-source", observation["source"]),
    ]


def _certificate(
    observation: Any, entry: dict[str, Any], role: str,
    certificates: dict[str, dict[str, Any]],
) -> None:
    if (not isinstance(observation, dict) or observation.get("kind") not in
            ("x509_leaf_certificate", "embedded_x509_certificate")):
        raise ProbeError("CBOM requires a supported X.509 certificate observation")
    digest = observation.get("sha256_der")
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ProbeError("Certificate observation has no DER SHA-256")
    subject = _required_string(observation.get("subject"), "certificate subject")
    public_key = observation.get("public_key")
    if not isinstance(public_key, dict):
        raise ProbeError("Certificate observation has no public key details")
    family = _required_string(public_key.get("family"), "certificate key family")
    signature_oid = _required_string(observation.get("signature_algorithm_oid"),
                                     "certificate signature OID")
    props = _provenance(entry, role) + [
        _property("public-key-family", family),
        _property("certificate-signature-algorithm-oid", signature_oid),
    ]
    if type(public_key.get("bits")) is int and public_key["bits"] > 0:
        props.append(_property("public-key-bits", str(public_key["bits"])))
    if isinstance(public_key.get("curve"), str) and public_key["curve"]:
        props.append(_property("public-key-curve", public_key["curve"]))
    digest = digest.lower()
    previous = certificates.get(digest)
    if previous:
        if previous["cryptoProperties"]["certificateProperties"]["subjectName"] != subject:
            raise ProbeError("Conflicting subjects for the same certificate DER SHA-256")
        for prop in props:
            if prop not in previous["properties"]:
                previous["properties"].append(prop)
        return
    certificates[digest] = {
        "type": "cryptographic-asset",
        "name": subject,
        "bom-ref": f"crypto/certificate/der-sha256/{digest}",
        # This hashes the whole DER certificate. CycloneDX's certificateProperties
        # fingerprint has different semantics, so do not populate that field.
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {"subjectName": subject, "certificateFormat": "X.509"},
        },
        "properties": props,
    }


def _tls(entry: dict[str, Any], certificates: dict[str, dict[str, Any]]) -> dict[str, Any]:
    observation = entry["observation"]
    version = _required_string(observation.get("tls_version"), "TLS version")
    cipher = _required_string(observation.get("cipher"), "TLS cipher")
    if (observation.get("key_exchange_status") != "unknown"
            or observation.get("certificate_trust_checked") is not False):
        raise ProbeError("TLS observation makes an unsupported key-exchange or trust claim")
    leaf = observation.get("leaf_certificate")
    if leaf is not None:
        _certificate(leaf, entry, "tls-presented-leaf-untrusted", certificates)
    protocol = {
        "type": "tls", "version": version.removeprefix("TLSv"),
        "cipherSuites": [{"name": cipher}],
    }
    if leaf is not None:
        protocol["relatedCryptographicAssets"] = [{
            "ref": f"crypto/certificate/der-sha256/{leaf['sha256_der'].lower()}",
        }]
    props = _provenance(entry, "single-tls-handshake") + [
        _property("negotiated-tls-kem-or-group", "unknown"),
        _property("certificate-trust-checked", "false"),
    ]
    if isinstance(observation.get("connected_ip"), str):
        props.append(_property("connected-ip", observation["connected_ip"]))
    if isinstance(observation.get("server_name"), str) and observation["server_name"]:
        props.append(_property("tls-server-name", observation["server_name"]))
    return {
        "type": "cryptographic-asset",
        "name": f"TLS observation at {observation['source']}",
        "bom-ref": f"crypto/protocol/tls/observation/{entry['source_report']['sha256']}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": protocol,
        },
        "properties": props,
    }


def _ssh(entry: dict[str, Any]) -> dict[str, Any]:
    observation = entry["observation"]
    banner = _required_string(observation.get("server_banner"), "SSH banner")
    if not banner.startswith(("SSH-2.0-", "SSH-1.99-")):
        raise ProbeError("SSH observation has an unsupported banner")
    for field in ("advertised_kex_algorithms", "advertised_host_key_algorithms"):
        names = observation.get(field)
        if not isinstance(names, list) or any(not isinstance(v, str) or not v for v in names):
            raise ProbeError(f"SSH observation has invalid {field}")
    props = _provenance(entry, "ssh-server-advertisement-only") + [
        _property("ssh-server-banner", banner),
        _property("negotiated-ssh-key-exchange", "unknown"),
    ]
    if isinstance(observation.get("connected_ip"), str):
        props.append(_property("connected-ip", observation["connected_ip"]))
    for field, key in (("advertised_kex_algorithms", "ssh-advertised-kex"),
                       ("advertised_host_key_algorithms", "ssh-advertised-host-key")):
        props.extend(_property(key, name) for name in observation[field])
    return {
        "type": "cryptographic-asset",
        "name": f"SSH advertisement at {observation['source']}",
        "bom-ref": f"crypto/protocol/ssh/observation/{entry['source_report']['sha256']}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "ssh", "version": banner.split("-", 2)[1]},
        },
        "properties": props,
    }


def _firmware(
    entry: dict[str, Any], component: dict[str, Any],
    certificates: dict[str, dict[str, Any]],
) -> None:
    """Attach a supplied package hash and leads without claiming device deployment."""
    observed = entry["observation"]
    if "worker_execution" in observed and (
            not isinstance(observed["worker_execution"], dict)
            or observed["worker_execution"].get("status") != "completed"
            or observed["worker_execution"].get("os_limits_applied") is not True):
        raise ProbeError("Incomplete worker inspection cannot be exported or compared as completed firmware evidence")
    sha256, sha512 = observed.get("file_sha256"), observed.get("file_sha512")
    if (not isinstance(sha256, str) or not SHA256.fullmatch(sha256)
            or not isinstance(sha512, str) or not re.fullmatch(r"[0-9a-fA-F]{128}", sha512)):
        raise ProbeError("Firmware observation has invalid file hashes")
    size = observed.get("size_bytes")
    if type(size) is not int or not 0 < size <= FILE_LIMIT:
        raise ProbeError("Firmware observation has invalid size")
    if observed.get("file_format") not in (
        "zip", "raw_or_opaque_binary", "cms_signeddata", "cms_signeddata_with_zip"
    ):
        raise ProbeError("Firmware observation has invalid file format")
    if observed.get("source_url_verified") is not False:
        raise ProbeError("Firmware source URL cannot be asserted verified")
    source_url = observed.get("source_url")
    if source_url is not None:
        if not isinstance(source_url, str) or _source_url(source_url) != source_url:
            raise ProbeError("Firmware observation has invalid source URL")
    matches = observed.get("operator_supplied_hash_matches")
    if (not isinstance(matches, dict) or type(matches.get("sha256")) is not bool
            or type(matches.get("sha512")) is not bool):
        raise ProbeError("Firmware observation has invalid operator hash comparison")
    if (type(observed.get("inspected_regions")) is not int
            or not 0 <= observed["inspected_regions"] <= 129):
        raise ProbeError("Firmware observation has invalid inspection count")
    if (type(observed.get("candidate_strings_truncated")) is not bool
            or type(observed.get("certificates_truncated")) is not bool
            or type(observed.get("invalid_pem_candidates")) is not int
            or not 0 <= observed["invalid_pem_candidates"] <= 64):
        raise ProbeError("Firmware observation has invalid coverage details")
    skipped = observed.get("skipped_members")
    if not isinstance(skipped, list) or len(skipped) > 129 or any(
        not isinstance(item, dict) or not isinstance(item.get("member"), str)
        or not isinstance(item.get("reason"), str) for item in skipped
    ):
        raise ProbeError("Firmware observation has invalid skipped members")
    markers = observed.get("candidate_crypto_strings")
    if not isinstance(markers, list) or len(markers) > 64:
        raise ProbeError("Firmware observation has invalid candidate strings")
    for item in markers:
        if (not isinstance(item, dict) or not isinstance(item.get("marker"), str)
                or not MARKERS.fullmatch(item["marker"].encode("utf-8"))
                or not isinstance(item.get("location"), str)
                or not 0 < len(item["location"]) <= 203):
            raise ProbeError("Firmware observation has invalid candidate marker")
    embedded = observed.get("embedded_certificates")
    if not isinstance(embedded, list) or len(embedded) > 16:
        raise ProbeError("Firmware observation has invalid certificate list")
    for cert in embedded:
        if not isinstance(cert, dict) or cert.get("kind") != "embedded_x509_certificate":
            raise ProbeError("Firmware observation has an unsupported certificate kind")
        role = cert.get("evidence_role", "embedded_pem_certificate_unverified")
        if role not in ("embedded_pem_certificate_unverified",
                        "cms_carried_certificate_unverified"):
            raise ProbeError("Firmware certificate has an unsupported evidence role")
        _certificate(cert, entry, role, certificates)
    inventory = observed.get("member_inventory", [])
    if not isinstance(inventory, list) or len(inventory) > 128 or any(
        not isinstance(item, dict) or not isinstance(item.get("member"), str)
        or not 0 < len(item["member"]) <= 203
        or type(item.get("size_bytes")) is not int or item["size_bytes"] < 0
        for item in inventory
    ):
        raise ProbeError("Firmware observation has invalid ZIP member inventory")
    cms_objects = observed.get("cms_objects", [])
    if not isinstance(cms_objects, list) or len(cms_objects) > 129 or any(
        not isinstance(item, dict) or not isinstance(item.get("location"), str)
        or not 0 < len(item["location"]) <= 203
        or type(item.get("certificates_carried")) is not int
        or item["certificates_carried"] < 0
        or item.get("signature_verified") is not False
        for item in cms_objects
    ):
        raise ProbeError("CMS observation cannot claim a verified signature")
    metadata = observed.get("package_metadata_claims", [])
    if not isinstance(metadata, list) or len(metadata) > 16 or any(
        not isinstance(item, dict) or not isinstance(item.get("location"), str)
        or not 0 < len(item["location"]) <= 203
        or not isinstance(item.get("version"), str)
        or not 0 < len(item["version"]) <= 100
        or not isinstance(item.get("product_ids"), list)
        or len(item["product_ids"]) > 16
        or any(not isinstance(v, str) or len(v) > 100 for v in item["product_ids"])
        or item.get("verification_status") != "unverified_package_metadata"
        for item in metadata
    ):
        raise ProbeError("Firmware observation has invalid package metadata claims")
    selected = observed.get("selected_member")
    if selected is not None and (not isinstance(selected, str)
                                 or not 0 < len(selected) <= 203):
        raise ProbeError("Firmware observation has invalid selected member")
    component["hashes"] = [
        {"alg": "SHA-256", "content": sha256.lower()},
        {"alg": "SHA-512", "content": sha512.lower()},
    ]
    component["properties"].extend(_provenance(entry, "supplied-firmware-file-offline"))
    component["properties"].extend([
        _property("file-size-bytes", str(size)),
        _property("file-format", observed["file_format"]),
        _property("zip-member-inventory-count", str(len(inventory))),
        _property("cms-objects-observed", str(len(cms_objects))),
        _property("cms-signatures-verified", "false"),
        _property("inspected-regions", str(observed["inspected_regions"])),
        _property("skipped-members", str(len(skipped))),
        _property("candidate-strings-truncated",
                  str(observed["candidate_strings_truncated"]).lower()),
        _property("certificates-truncated", str(observed["certificates_truncated"]).lower()),
        _property("invalid-pem-candidates", str(observed["invalid_pem_candidates"])),
        _property("candidate-strings-are-unverified", "true"),
        _property("file-hash-authenticity-and-deployment", "not verified"),
        _property("operator-supplied-sha256-matched", str(matches["sha256"]).lower()),
        _property("operator-supplied-sha512-matched", str(matches["sha512"]).lower()),
    ])
    if source_url:
        component["properties"].append(_property("unverified-source-url", source_url))
    if selected:
        component["properties"].append(_property("selected-nested-zip-member", selected))
    component["properties"].extend(
        _property("unverified-package-metadata-version", item["version"] + " @ " + item["location"])
        for item in metadata
    )
    component["properties"].extend(
        _property("unverified-package-product-id", product_id + " @ " + item["location"])
        for item in metadata for product_id in item["product_ids"]
    )
    component["properties"].extend(
        _property("candidate-string-only", item["marker"] + " @ " + item["location"])
        for item in markers
    )


def export_cbom(pack: dict[str, Any], pack_sha256: str) -> dict[str, Any]:
    """Map only observed certificate and protocol facts into a partial CBOM."""
    asset = pack["asset"]
    device_ref = "device/" + hashlib.sha256(
        (asset["id"] + "\0" + asset["model"]).encode("utf-8")).hexdigest()
    firmware_ref = "firmware/" + hashlib.sha256(
        (device_ref + "\0" + asset["firmware"]).encode("utf-8")).hexdigest()
    firmware_component = {
        "type": "firmware", "name": f"Firmware for {asset['model']}",
        "version": asset["firmware"], "bom-ref": firmware_ref,
        "properties": [_property("identity-verification", "operator supplied")],
    }
    certificates: dict[str, dict[str, Any]] = {}
    protocols = []
    firmware_seen = False
    for entry in pack["observations"]:
        kind = entry["observation"]["kind"]
        if kind == "x509_leaf_certificate":
            _certificate(entry["observation"], entry, "operator-supplied-local-certificate",
                         certificates)
        elif kind == "tls_handshake":
            protocols.append(_tls(entry, certificates))
        elif kind == "ssh_advertisement":
            protocols.append(_ssh(entry))
        elif kind == "firmware_file_inspection":
            if firmware_seen:
                raise ProbeError("CBOM supports one supplied firmware file per pack")
            _firmware(entry, firmware_component, certificates)
            firmware_seen = True
        else:
            raise ProbeError("CBOM has unsupported observation kind")

    metadata_properties = [
        _property("scope", "partial inventory; one operator-identified device and firmware"),
        _property("evidence-pack-sha256", pack_sha256),
        _property("evidence-pack-schema-version", "0.2"),
        _property("overall-pqc-readiness", "unknown"),
    ]
    metadata_properties.extend(_property("missing-observation", value)
                               for value in pack["missing_observations"])
    metadata_properties.extend(_property("unverified-area", value)
                               for value in pack["unverified_areas"])
    for field, label in (("vendor_statements", "unverified-vendor-statement"),
                         ("vendor_documents", "uninterpreted-vendor-document")):
        for entry in pack[field]:
            source = entry["source"]
            metadata_properties.append(_property(label + "-sha256", source["sha256"]))
            metadata_properties.append(_property(label + "-filename", source["filename"]))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:" + str(uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "ot-pqc-evidence",
                                      "version": __version__}]},
            "component": {
                "type": "device", "name": asset["model"], "bom-ref": device_ref,
                "properties": [
                    _property("operator-supplied-asset-id", asset["id"]),
                    _property("identity-verification", "not independently verified"),
                ],
            },
            "properties": metadata_properties,
        },
        "components": [
            firmware_component,
            *certificates.values(), *protocols,
        ],
        "dependencies": [{"ref": device_ref, "dependsOn": [firmware_ref]}],
    }
