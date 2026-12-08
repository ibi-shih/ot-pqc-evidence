"""Offline source/dependency observations, not a publisher attestation."""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata as metadata
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent.parent
CONTROLS = ("run_v09_batch.py", "verify_environment.py", "pyproject.toml",
            "requirements.lock", "DEPENDENCY_LOCK.json", "tools/update_source_manifest.py")
FILE_LIMIT = 64 * 1024 * 1024
MANIFEST_LIMIT = 2 * 1024 * 1024
DEPENDENCIES = {"pip", "setuptools", "wheel", "packaging", "cryptography", "cffi", "pycparser"}


def _regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Provenance input is not a regular file: {path.name}")


def _bytes(path, limit=MANIFEST_LIMIT):
    _regular(path)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Provenance input exceeds its size limit")
    return data


def source_files(root):
    """Include executable additions too; do not include backups or bytecode caches."""
    package = root / "ot_pqc"
    if package.is_symlink() or getattr(package.lstat(), "st_file_attributes", 0) & 0x400:
        raise ValueError("Source package must not be a linked directory")
    files = set(CONTROLS)
    for directory, dirs, names in os.walk(package, followlinks=False):
        dirs[:] = [name for name in dirs if name != "__pycache__"]
        for name in dirs:
            path = Path(directory) / name
            if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400:
                raise ValueError("Source contains a linked directory")
        for name in names:
            if Path(name).suffix.lower() in (".py", ".pyc", ".pyd", ".so", ".dll"):
                files.add((Path(directory) / name).relative_to(root).as_posix())
    return sorted(files)


def _revision(root):
    # Archive substitution avoids an impossible commit-hash self-reference.
    revision = root / "SOURCE_REVISION.txt"
    if revision.exists():
        value = _bytes(revision, 128).decode("ascii").strip()
        if re.fullmatch(r"[0-9a-f]{40}", value):
            return {"commit": value, "origin": "git_archive_export_subst", "authenticated": False}
    if (root / ".git").exists():
        try:
            with subprocess.Popen(["git", "-C", str(root), "rev-parse", "HEAD"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
                try:
                    output, _ = process.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    output = b""
            value = output.decode("ascii").strip()
            if process.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", value):
                paths = [*source_files(root), "SOURCE_MANIFEST.json", "SOURCE_REVISION.txt"]
                with subprocess.Popen(["git", "-C", str(root), "status", "--porcelain",
                                       "--untracked-files=all", "--", *paths],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as status:
                    try:
                        changes, _ = status.communicate(timeout=2)
                    except subprocess.TimeoutExpired:
                        status.kill()
                        status.communicate()
                        changes = None
                dirty = bool(changes) if status.returncode == 0 and changes is not None else None
                return {"commit": value, "origin": "local_git_metadata",
                        "source_tree_dirty": dirty, "authenticated": False}
        except (OSError, UnicodeError):
            pass
    return {"commit": None, "origin": "unavailable", "authenticated": False}


def collect_source(root=ROOT, *, expected_source_sha256=None, expected_source_commit=None):
    root = Path(root)
    raw = _bytes(root / "SOURCE_MANIFEST.json")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_source_sha256 is not None:
        if (not re.fullmatch(r"[0-9a-fA-F]{64}", expected_source_sha256)
                or digest != expected_source_sha256.lower()):
            raise ValueError("Source manifest SHA-256 differs from the supplied external anchor")
    manifest = json.loads(raw)
    if (manifest.get("schema") != "ot-pqc-source-manifest/1"
            or not isinstance(manifest.get("files"), dict)
            or set(manifest["files"]) != set(source_files(root))):
        raise ValueError("Source manifest file roster mismatch")
    observed = {}
    for name, expected in sorted(manifest["files"].items()):
        actual = hashlib.sha256(_bytes(root / name)).hexdigest()
        if actual != expected:
            raise ValueError(f"Source file SHA-256 mismatch: {name}")
        observed[name] = actual
    revision = _revision(root)
    if expected_source_commit is not None:
        if (not re.fullmatch(r"[0-9a-f]{40}", expected_source_commit)
                or revision["commit"] != expected_source_commit
                or (revision["origin"] == "local_git_metadata" and revision["source_tree_dirty"] is not False)):
            raise ValueError("Source commit differs from the supplied commit or checkout source is dirty")
    return {"schema": "ot-pqc-source-provenance/1", "status": "matched_manifest",
            "manifest_sha256": digest, "files": observed,
            "external_anchor": "matched" if expected_source_sha256 is not None else "not_supplied",
            "expected_commit": "matched" if expected_source_commit is not None else "not_supplied",
            "revision": revision, "capture_scope": "files_observed_before_batch",
            "interpretation": "File/commit observations do not authenticate the publisher or freeze running code."}


def _installed_record(distribution):
    files = distribution.files
    if files is None or len(files) > 4000:
        raise ValueError("Installed dependency RECORD is missing or exceeds its entry limit")
    checked = skipped = total = 0
    for entry in files:
        if entry.hash is None:
            skipped += 1  # Typically RECORD itself and generated pyc files.
            continue
        if entry.hash.mode != "sha256":
            raise ValueError("Installed dependency uses an unsupported RECORD hash")
        path = Path(distribution.locate_file(entry))
        _regular(path)
        size = path.stat().st_size
        total += size
        if size > FILE_LIMIT or total > 256 * 1024 * 1024:
            raise ValueError("Installed dependency exceeds the file verification budget")
        digest = hashlib.sha256()
        consumed = 0
        with path.open("rb") as stream:
            while data := stream.read(1024 * 1024):
                consumed += len(data)
                if consumed > FILE_LIMIT:
                    raise ValueError("Installed dependency grew beyond the file budget")
                digest.update(data)
        actual = base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode("ascii")
        if actual != entry.hash.value:
            raise ValueError(f"Installed dependency file differs from RECORD: {entry.name}")
        checked += 1
    if not checked:
        raise ValueError("Installed dependency has no hashed RECORD entries")
    return {"status": "matched_RECORD_metadata", "hashed_files_checked": checked,
            "unhashed_entries_not_verified": skipped,
            "interpretation": "RECORD metadata is local and mutable; this is not publisher authentication."}


def collect_dependencies(root=ROOT):
    root = Path(root)
    lock_raw = _bytes(root / "DEPENDENCY_LOCK.json")
    lock = json.loads(lock_raw)
    if lock.get("schema") != "ot-pqc-dependency-lock/1" or set(lock.get("packages", {})) != DEPENDENCIES:
        raise ValueError("Unsupported dependency lock roster")
    receipt_path = root / "dependency_install_report.json"
    receipt = json.loads(_bytes(receipt_path))
    downloads = {}
    for item in receipt.get("install", []):
        name = item.get("metadata", {}).get("name", "").lower().replace("_", "-")
        if name in downloads or name not in DEPENDENCIES:
            raise ValueError("Unexpected or duplicate dependency installation receipt")
        downloads[name] = item
    if set(downloads) != DEPENDENCIES:
        raise ValueError("Installation receipt must cover all seven locked dependencies; use force-reinstall")
    packages = {}
    for name, pinned in sorted(lock["packages"].items()):
        distribution = metadata.distribution(name)
        if distribution.version != pinned["version"]:
            raise ValueError(f"Installed dependency version mismatch: {name}")
        item = downloads[name]
        info = item.get("download_info", {})
        wheel_hash = info.get("archive_info", {}).get("hashes", {}).get("sha256")
        filename = Path(unquote(urlsplit(info.get("url", "")).path)).name
        if (item.get("metadata", {}).get("version") != pinned["version"]
                or not any(w["filename"] == filename and w["sha256"] == wheel_hash for w in pinned["wheels"])):
            raise ValueError(f"Dependency wheel receipt differs from approved lock: {name}")
        packages[name] = {"version": distribution.version, "wheel_filename": filename,
                          "wheel_sha256": wheel_hash, "installed_files": _installed_record(distribution)}
    return {"schema": "ot-pqc-dependency-provenance/1", "status": "matched_lock_and_receipt",
            "lock_sha256": hashlib.sha256(lock_raw).hexdigest(),
            "requirements_sha256": hashlib.sha256(_bytes(root / "requirements.lock")).hexdigest(),
            "install_receipt_sha256": hashlib.sha256(_bytes(receipt_path)).hexdigest(),
            "packages": packages,
            "interpretation": "Pinned artifact hashes and observed installations do not prove dependency safety."}


def collect_provenance(root=ROOT, *, expected_source_sha256=None, expected_source_commit=None):
    return {"schema": "ot-pqc-execution-provenance/1",
            "source": collect_source(root, expected_source_sha256=expected_source_sha256,
                                     expected_source_commit=expected_source_commit),
            "dependencies": collect_dependencies(root)}
