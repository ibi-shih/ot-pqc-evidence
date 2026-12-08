"""Source mutations, unapproved wheels and installed-file drift fail closed."""

import base64
import hashlib
import importlib.metadata as metadata
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ot_pqc import provenance as p
import verify_environment


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        manifest = json.loads((p.ROOT / "SOURCE_MANIFEST.json").read_text())
        for name in (*manifest["files"], "SOURCE_MANIFEST.json", "SOURCE_REVISION.txt"):
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p.ROOT / name, destination)
        shutil.copyfile(p.ROOT / "dependency_install_report.json", self.root / "dependency_install_report.json")

    def test_complete_provenance_records_actual_installed_wheels_and_files(self):
        digest = hashlib.sha256((self.root / "SOURCE_MANIFEST.json").read_bytes()).hexdigest()
        # A checkout retains the export placeholder; a downloaded source ZIP
        # correctly contains a commit. Exercise both explicitly instead of
        # assuming the file copied by setUp always came from a checkout.
        cases = (("$Format:%H$", "unavailable", None),
                 ("1" * 40, "git_archive_export_subst", "1" * 40))
        for revision, origin, commit in cases:
            with self.subTest(origin=origin):
                (self.root / "SOURCE_REVISION.txt").write_text(revision + "\n", encoding="ascii")
                result = p.collect_provenance(self.root, expected_source_sha256=digest)
                self.assertEqual(result["source"]["external_anchor"], "matched")
                self.assertEqual(result["source"]["revision"]["origin"], origin)
                self.assertEqual(result["source"]["revision"]["commit"], commit)
                self.assertFalse(result["source"]["revision"]["authenticated"])
                self.assertEqual(set(result["dependencies"]["packages"]), p.DEPENDENCIES)
                for package in result["dependencies"]["packages"].values():
                    self.assertEqual(len(package["wheel_sha256"]), 64)
                    self.assertGreater(package["installed_files"]["hashed_files_checked"], 0)

    def test_changed_missing_or_added_executable_source_is_rejected(self):
        source = self.root / "ot_pqc/firmware_worker.py"
        original = source.read_bytes()
        source.write_bytes(original + b"\n# local alteration\n")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            p.collect_source(self.root)
        source.unlink()
        with self.assertRaisesRegex(ValueError, "roster mismatch"):
            p.collect_source(self.root)
        source.write_bytes(original)
        (self.root / "ot_pqc/cli.pyd").write_bytes(b"synthetic shadow module")
        with self.assertRaisesRegex(ValueError, "roster mismatch"):
            p.collect_source(self.root)

    def test_rewritten_manifest_does_not_bypass_external_anchor(self):
        manifest = self.root / "SOURCE_MANIFEST.json"
        before = hashlib.sha256(manifest.read_bytes()).hexdigest()
        value = json.loads(manifest.read_text())
        changed = self.root / "ot_pqc/firmware_worker.py"
        changed.write_bytes(changed.read_bytes()+b"\n# rewritten\n")
        value["files"]["ot_pqc/firmware_worker.py"] = hashlib.sha256(changed.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "external anchor"):
            p.collect_source(self.root, expected_source_sha256=before)

    def test_git_archive_revision_is_observed_without_authentication_claim(self):
        revision = self.root / "SOURCE_REVISION.txt"
        revision.write_text("1"*40+"\n")
        observed = p.collect_source(self.root)["revision"]
        self.assertEqual(observed["commit"], "1"*40)
        self.assertEqual(observed["origin"], "git_archive_export_subst")
        self.assertFalse(observed["authenticated"])
        revision.write_text("not-a-commit\n")
        self.assertIsNone(p.collect_source(self.root)["revision"]["commit"])

    def test_expected_commit_must_match_revision(self):
        (self.root / "SOURCE_REVISION.txt").write_text("1"*40+"\n")
        self.assertEqual(p.collect_source(self.root, expected_source_commit="1"*40)["expected_commit"], "matched")
        with self.assertRaisesRegex(ValueError, "Source commit differs"):
            p.collect_source(self.root, expected_source_commit="2"*40)

    def test_real_pip_refuses_a_modified_locked_wheel_without_network(self):
        lock = json.loads((self.root / "DEPENDENCY_LOCK.json").read_text())
        package = lock["packages"]["packaging"]
        wheel = package["wheels"][0]
        (self.root / wheel["filename"]).write_bytes(b"synthetic tampered wheel bytes")
        requirement = self.root / "tampered.lock"
        requirement.write_text("packaging=="+package["version"]+" --hash=sha256:"+wheel["sha256"]+"\n")
        result = subprocess.run([sys.executable, "-m", "pip", "--isolated", "download",
            "--no-index", "--find-links", str(self.root), "--no-deps", "--require-hashes",
            "--only-binary=:all:", "--dest", str(self.root / "unused"), "-r", str(requirement)],
            capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DO NOT MATCH THE HASHES", result.stdout+result.stderr)

    def test_unapproved_wheel_and_incomplete_receipt_are_rejected(self):
        receipt_path = self.root / "dependency_install_report.json"
        receipt = json.loads(receipt_path.read_text())
        original = receipt_path.read_bytes()
        receipt["install"][0]["download_info"]["archive_info"]["hashes"]["sha256"] = "0"*64
        receipt_path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "wheel receipt"):
            p.collect_dependencies(self.root)
        receipt = json.loads(original)
        receipt["install"].pop()
        receipt_path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "all seven"):
            p.collect_dependencies(self.root)

    def test_wrong_installed_dependency_version_is_rejected(self):
        actual = metadata.distribution

        def wrong_version(name):
            distribution = actual(name)
            if name == "cffi":
                class WrongVersion:
                    version = "0.0.0"
                return WrongVersion()
            return distribution

        with patch.object(p.metadata, "distribution", side_effect=wrong_version):
            with self.assertRaisesRegex(ValueError, "version mismatch: cffi"):
                p.collect_dependencies(self.root)

    def test_installed_file_tampering_is_detected_against_record(self):
        data = b"original synthetic dependency"
        target = self.root / "synthetic.py"
        target.write_bytes(data)
        info = self.root / "synthetic-1.dist-info"
        info.mkdir()
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        (info / "RECORD").write_text(f"synthetic.py,sha256={digest},{len(data)}\nsynthetic-1.dist-info/RECORD,,\n")
        distribution = metadata.PathDistribution(info)
        self.assertEqual(p._installed_record(distribution)["hashed_files_checked"], 1)
        target.write_bytes(b"tampered dependency")
        with self.assertRaisesRegex(ValueError, "differs from RECORD"):
            p._installed_record(distribution)

    def test_verification_output_cannot_overwrite_source_or_install_receipt(self):
        for name in ("ot_pqc/firmware_worker.py", "dependency_install_report.json", "SOURCE_MANIFEST.json"):
            target = p.ROOT / name
            before = target.read_bytes()
            self.assertEqual(verify_environment.main(["--output", str(target)]), 2)
            self.assertEqual(target.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
