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
    if pack.get("missing_observations") != expected_missing:
        raise ProbeError("Evidence pack has inconsistent missing observations")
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
    if not isinstance(observation, dict) or observation.get("kind") != "x509_leaf_certificate":
        raise ProbeError("CBOM requires a valid observed X.509 leaf certificate")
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


def export_cbom(pack: dict[str, Any], pack_sha256: str) -> dict[str, Any]:
    """Map only observed certificate and protocol facts into a partial CBOM."""
    asset = pack["asset"]
    device_ref = "device/" + hashlib.sha256(
        (asset["id"] + "\0" + asset["model"]).encode("utf-8")).hexdigest()
    firmware_ref = "firmware/" + hashlib.sha256(
        (device_ref + "\0" + asset["firmware"]).encode("utf-8")).hexdigest()
    certificates: dict[str, dict[str, Any]] = {}
    protocols = []
    for entry in pack["observations"]:
        kind = entry["observation"]["kind"]
        if kind == "x509_leaf_certificate":
            _certificate(entry["observation"], entry, "operator-supplied-local-certificate",
                         certificates)
        elif kind == "tls_handshake":
            protocols.append(_tls(entry, certificates))
        else:
            protocols.append(_ssh(entry))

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
            {
                "type": "firmware", "name": f"Firmware for {asset['model']}",
                "version": asset["firmware"], "bom-ref": firmware_ref,
                "properties": [_property("identity-verification", "operator supplied")],
            },
            *certificates.values(), *protocols,
        ],
        "dependencies": [{"ref": device_ref, "dependsOn": [firmware_ref]}],
    }
