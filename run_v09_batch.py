"""Private offline revalidation against an operator-supplied v0.8 baseline.

No firmware is executed or included in the result ZIP. This sequential runner
uses the CLI's OS-limited workers and records source/dependency provenance.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import io
import json
import os
import re
import stat
import subprocess
import sys
import time
import uuid
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath

from ot_pqc.provenance import collect_provenance
from ot_pqc.safe_output import (OutputOwner, check_output_directory, create_run_directory,
                                new_log, publish_new, read_output, write_new)


RUNNER_VERSION = "v09-r04-safe-output-1"
RUNTIME_VERSION = "0.9.03"
PACKAGE_VERSION = "0.9.3"  # Python distribution metadata normalizes leading zeroes.
BASELINE_SCHEMA = "ot-pqc-revalidation-baseline/1"
EXTENSIONS = {".zip", ".rar", ".bin", ".hex", ".npk", ".sedps"}
JSON_LIMIT = 8 * 1024 * 1024
EXPECTED_CONSISTENCY = {
    "mode": "private_temporary_snapshot",
    "hash_and_inspection_same_capture": True,
    "source_metadata_checks": "passed",
    "source_authenticity": "unknown",
}


def regular(info):
    return stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400


def bounded_json(path):
    with path.open("rb") as handle:
        data = handle.read(JSON_LIMIT + 1)
    if len(data) > JSON_LIMIT:
        raise ValueError("JSON input exceeds 8 MiB")
    return json.loads(data), data


def checked_relative(value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("Baseline paths must be normalized relative POSIX paths")
    win, posix = PureWindowsPath(value), PurePosixPath(value)
    if (win.drive or win.root or posix.is_absolute() or ":" in value
            or any(part in ("", ".", "..") for part in value.split("/"))):
        raise ValueError("Unsafe baseline relative path")
    return posix


def load_baseline(path, expected_sha256, expected_count):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
        raise ValueError("Expected baseline SHA-256 must contain 64 hex digits")
    document, data = bounded_json(path)
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256.lower():
        raise ValueError("Baseline SHA-256 mismatch; no firmware was scanned")
    if not isinstance(document, dict) or document.get("schema") != BASELINE_SCHEMA:
        raise ValueError("Unsupported baseline schema")
    records = document.get("records")
    if not isinstance(records, list) or len(records) != expected_count:
        raise ValueError(f"Expected {expected_count} baseline records")
    paths, identifiers = set(), set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Invalid baseline record")
        relative = checked_relative(record.get("relative_path"))
        key = str(relative).casefold()
        identifier = record.get("id", "")
        if (key in paths or not re.fullmatch(r"V08-[0-9]{3}", identifier)
                or identifier in identifiers):
            raise ValueError("Duplicate path or invalid/duplicate baseline ID")
        paths.add(key)
        identifiers.add(identifier)
        asset, finding = record.get("asset"), record.get("observation")
        if (not isinstance(asset, dict) or not all(isinstance(asset.get(k), str) and asset[k]
                                                  for k in ("id", "model", "firmware"))
                or asset["id"] != identifier or not isinstance(finding, dict)
                or finding.get("kind") != "firmware_file_inspection"):
            raise ValueError("Invalid baseline asset or observation")
        if record.get("overall_pqc_readiness") != "unknown":
            raise ValueError("Baseline cannot assert PQC readiness")
        for field, length in (("file_sha256", 64), ("file_sha512", 128)):
            if not re.fullmatch(r"[0-9a-f]{%d}" % length, finding.get(field, "")):
                raise ValueError("Invalid baseline firmware hash")
        if finding.get("archive_member_scan_status") not in ("limit_not_triggered", "partial_member_limit"):
            raise ValueError("Unsupported baseline archive coverage")
    return records, actual


def inventory(root):
    if not root.is_dir():
        raise ValueError("Firmware root does not exist")
    items = {}

    def walk_error(error):
        raise error

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        for name in dirs:
            info = (Path(directory) / name).lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("Linked firmware directories require explicit inventory review")
        for name in files:
            path = Path(directory) / name
            if path.suffix.lower() not in EXTENSIONS:
                continue
            if not regular(path.lstat()):
                raise ValueError("Firmware inventory contains a nonregular or linked input")
            relative = path.relative_to(root).as_posix()
            if relative.casefold() in items:
                raise ValueError("Case-ambiguous firmware inventory")
            items[relative.casefold()] = (relative, path)
    return items


def compare_report(document, record):
    if (not isinstance(document, dict) or document.get("schema_version") != "0.1"
            or document.get("overall_pqc_readiness") != "unknown"
            or document.get("asset") != record["asset"]):
        raise ValueError("Report schema, asset or unknown readiness check failed")
    findings = document.get("observations")
    if not isinstance(findings, list) or len(findings) != 1 or not isinstance(findings[0], dict):
        raise ValueError("Report must contain exactly one firmware observation")
    finding, old = findings[0], record["observation"]
    if finding.get("kind") != "firmware_file_inspection":
        raise ValueError("Unexpected observation kind")
    for key in ("file_sha256", "file_sha512", "size_bytes"):
        if finding.get(key) != old.get(key):
            raise ValueError("Captured firmware hash/size differs from v0.8 baseline")
    if finding.get("operator_supplied_hash_matches", {}).get("sha256") is not True:
        raise ValueError("Expected firmware SHA-256 was not matched")
    if finding.get("input_consistency") != EXPECTED_CONSISTENCY:
        raise ValueError("Private snapshot consistency evidence missing or unexpected")
    worker = finding.get("worker_execution", {})
    if (worker.get("status") != "completed" or worker.get("os_limits_applied") is not True
            or worker.get("backend") not in ("windows_job", "linux_rlimit")
            or type(worker.get("peak_rss_bytes_observed")) is not int
            or worker["peak_rss_bytes_observed"] <= 0):
        raise ValueError("Completed OS-limited worker evidence missing or unexpected")
    added = {"input_consistency", "worker_execution"}
    new_fields = {key: value for key, value in finding.items() if key not in added}
    old_fields = {key: value for key, value in old.items() if key not in added}
    changes = sorted(key for key in new_fields.keys() | old_fields.keys()
                     if key not in new_fields or key not in old_fields or new_fields[key] != old_fields[key])
    return finding, changes


def atomic_json(path, value, owner=None):
    data=(json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    (owner.write if owner is not None else write_new)(path,data)


def checkpoint(output, rows, total, owner, *, complete=False):
    csv_path = output / "summary.csv"
    handle=io.StringIO(newline="")
    writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    owner.write(csv_path,handle.getvalue().encode("utf-8-sig"))
    counts = dict(Counter(row["status"] for row in rows))
    atomic_json(output / "summary.json", {
        "runner_version": RUNNER_VERSION, "expected_files": total,
        "completed_files": len(rows), "complete": complete, "counts": counts,
        "overall_pqc_readiness": "unknown",
        "meaning": "SCAN_OK means baseline-matched bounded evidence; skipped content remains uninspected.",
    },owner)


def package_results(output, result_zip, rows):
    names={"run_info.json","summary.json","summary.csv"}
    for row in rows:
        if not re.fullmatch(r"V09-[0-9]{3}",row["id"]) or row["report"] not in ("",row["id"]+".json"):
            raise ValueError("Unsafe result roster name")
        names.add(row["id"]+".log")
        if row["report"]:
            names.add(row["report"])
    def produce(stream):
        with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED) as archive:
            for name in sorted(names):
                if Path(name).name!=name or name in (".",".."):
                    raise ValueError("Unsafe result roster name")
                with read_output(output/name) as source, archive.open(name,"w") as member:
                    total=0
                    while chunk:=source.read(1024*1024):
                        total+=len(chunk)
                        if total>JSON_LIMIT:
                            raise ValueError("Result file exceeds bounded ZIP packaging size")
                        member.write(chunk)
    publish_new(result_zip,produce)


def run_batch(root, baseline, baseline_sha256, output_root, *, expected_count=54, timeout=600, dry_run=False,
              expected_source_sha256=None, expected_source_commit=None):
    import ot_pqc
    if (ot_pqc.__version__ != RUNTIME_VERSION
            or importlib.metadata.version("ot-pqc-evidence") != PACKAGE_VERSION):
        raise ValueError("Run with verified 0.9.03 (Python distribution metadata: 0.9.3)")
    records, baseline_hash = load_baseline(baseline, baseline_sha256, expected_count)
    if root.is_symlink() or getattr(root.lstat(), "st_file_attributes", 0) & 0x400:
        raise ValueError("Firmware root must not be a link or reparse point")
    root, output_root = root.resolve(), check_output_directory(output_root)
    # Compare physical spellings (including Windows 8.3 aliases), but retain the
    # original output path for no-follow guarded creation/publication.
    compared_output = output_root.resolve()
    if compared_output == root or compared_output.is_relative_to(root):
        raise ValueError("Report output must be outside the firmware directory")
    files = inventory(root)
    wanted = {record["relative_path"].casefold() for record in records}
    if len(files) != expected_count or set(files) != wanted:
        missing, unexpected = len(wanted - set(files)), len(set(files) - wanted)
        raise ValueError(f"Inventory mismatch: expected {expected_count}, found {len(files)}, missing {missing}, unexpected {unexpected}")
    provenance = collect_provenance(expected_source_sha256=expected_source_sha256,
                                    expected_source_commit=expected_source_commit)
    print(f"BASELINE_OK: {len(records)}", flush=True)
    print(f"INVENTORY_OK: {len(files)}", flush=True)
    print(f"VERSION_OK: {RUNTIME_VERSION}", flush=True)
    print("SOURCE_OK:", provenance["source"]["manifest_sha256"], flush=True)
    print("DEPENDENCIES_OK:", len(provenance["dependencies"]["packages"]), flush=True)
    if dry_run:
        print("DRY_RUN_OK: no firmware bytes parsed; no report directory created", flush=True)
        return 0

    output = output_root / ("batch_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f") + "_" + uuid.uuid4().hex[:8])
    create_run_directory(output)
    owner=OutputOwner()
    atomic_json(output / "run_info.json", {
        "runner_version": RUNNER_VERSION, "package_version": ot_pqc.__version__,
        "distribution_version": importlib.metadata.version("ot-pqc-evidence"),
        "python_version": sys.version, "platform": sys.platform,
        "started_at": datetime.now(timezone.utc).isoformat(), "baseline_sha256": baseline_hash,
        "baseline_source_is_reported_evidence_not_vendor_authentication": True,
        "execution_provenance": provenance,
        "output_policy": {"schema":"ot-pqc-output-policy/1",
                          "new_outputs":"complete_then_publish_without_overwrite",
                          "checkpoints":"replace_only_this_run_owned_identities",
                          "result_zip":"explicit_roster_and_regular_handle_reads",
                          "max_packaged_file_bytes":JSON_LIMIT,
                          "stream_logs":"exclusive_new_may_be_partial"},
        "firmware_root": str(root), "per_file_timeout_seconds": timeout,
        "limits": "CLI parser workers retain OS CPU/memory/wall limits; trusted parent capture/hash work is outside worker budgets.",
    },owner)
    rows = []
    for record in records:
        relative, path = files[record["relative_path"].casefold()]
        ident = record["id"].replace("V08-", "V09-", 1)
        report_path = output / (ident + ".json")
        start = time.monotonic()
        row = {
            "id": ident, "baseline_id": record["id"], "file": relative,
            "status": "SCAN_ERROR", "sha256": "", "sha512": "",
            "baseline_hashes_match": False, "snapshot_consistency": False,
            "baseline_coverage": record["observation"]["archive_member_scan_status"],
            "new_coverage": "", "coverage_matches": False,
            "changed_observation_fields": "", "report": "", "detail": "", "seconds": 0,
            "worker_status": "", "worker_backend": "", "worker_peak_rss_bytes_observed": "",
        }
        try:
            if not regular(path.lstat()) or not path.resolve().is_relative_to(root):
                raise ValueError("Firmware path became linked or escaped the inventory root")
            asset = record["asset"]
            command = [sys.executable, "-m", "ot_pqc", "firmware", str(path),
                       "--asset-id", asset["id"], "--model", asset["model"],
                       "--firmware", asset["firmware"], "--expected-sha256",
                       record["observation"]["file_sha256"], "--output", str(report_path)]
            with new_log(output / (ident + ".log")) as log:
                result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                        timeout=timeout, check=False)
            if result.returncode == 3:
                document, _ = bounded_json(report_path)
                finding = document.get("observations", [{}])[0]
                worker = finding.get("worker_execution", {})
                if (document.get("overall_pqc_readiness") != "unknown"
                        or finding.get("file_sha256") != record["observation"]["file_sha256"]
                        or finding.get("file_sha512") != record["observation"]["file_sha512"]
                        or finding.get("input_consistency") != EXPECTED_CONSISTENCY
                        or finding.get("inspection_mode") != "hash_only_worker_incomplete"
                        or worker.get("status") not in {"wall_timeout", "cpu_limit", "memory_limit", "crashed",
                                                        "setup_failed", "protocol_error", "monitor_failed"}):
                    raise ValueError("Invalid incomplete worker report")
                row.update(status="WORKER_INCOMPLETE", sha256=finding["file_sha256"],
                           sha512=finding["file_sha512"], baseline_hashes_match=True,
                           snapshot_consistency=True, new_coverage=finding["archive_member_scan_status"],
                           report=report_path.name, worker_status=worker["status"],
                           worker_backend=worker.get("backend", "unknown"),
                           worker_peak_rss_bytes_observed=worker.get("peak_rss_bytes_observed", 0),
                           detail="Captured hash evidence retained; worker inspection incomplete")
            elif result.returncode != 0:
                raise ValueError(f"Scanner exit {result.returncode}; inspect {ident}.log")
            else:
                document, _ = bounded_json(report_path)
                finding, changes = compare_report(document, record)
                worker = finding["worker_execution"]
                row.update(
                    status="REVIEW_REQUIRED" if changes else "SCAN_OK",
                    sha256=finding["file_sha256"], sha512=finding["file_sha512"],
                    baseline_hashes_match=True, snapshot_consistency=True,
                    new_coverage=finding["archive_member_scan_status"],
                    coverage_matches=finding["archive_member_scan_status"] == row["baseline_coverage"],
                    changed_observation_fields=";".join(changes), report=report_path.name,
                    worker_status=worker["status"], worker_backend=worker["backend"],
                    worker_peak_rss_bytes_observed=worker["peak_rss_bytes_observed"],
                    detail="Observation differences need review" if changes else "Baseline-matched bounded evidence; readiness unknown",
                )
        except subprocess.TimeoutExpired:
            row.update(status="TIMEOUT", detail="Direct scanner process timed out and was terminated; report not accepted")
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            row["detail"] = str(exc)
        row["seconds"] = round(time.monotonic() - start, 3)
        rows.append(row)
        checkpoint(output, rows, len(records),owner)
        print(f"[{len(rows)}/{len(records)}] {row['status']} {relative}", flush=True)
    checkpoint(output, rows, len(records),owner, complete=True)
    result_zip = output.with_suffix(".zip")
    package_results(output,result_zip,rows)
    counts = Counter(row["status"] for row in rows)
    for status in ("SCAN_OK", "REVIEW_REQUIRED", "SCAN_ERROR", "TIMEOUT", "WORKER_INCOMPLETE"):
        print(f"{status}: {counts[status]}", flush=True)
    print("REPORT_DIR:", output, flush=True)
    print("RESULT_ZIP:", result_zip, flush=True)
    print("PRIVATE_RESULTS: report/log ZIP only; no original firmware included", flush=True)
    return 0 if counts["SCAN_OK"] == len(records) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware-root", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--expected-source-sha256", help="External SHA-256 anchor of SOURCE_MANIFEST.json")
    parser.add_argument("--expected-source-commit", help="Exact expected Git commit for the downloaded source")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 3600:
        parser.error("--timeout must be between 1 and 3600 seconds")
    try:
        return run_batch(args.firmware_root, args.baseline, args.baseline_sha256,
                         args.output_root, timeout=args.timeout, dry_run=args.dry_run,
                         expected_source_sha256=args.expected_source_sha256,
                         expected_source_commit=args.expected_source_commit)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        print("BATCH_STOP:", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
