"""Synthetic batch acceptance, baseline protection and partial coverage tests."""

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import run_v09_batch as batch
from ot_pqc.firmware import scan_firmware_file
from ot_pqc.scanner import report


class BatchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs, self.output = self.root / "inputs", self.root / "reports"
        self.inputs.mkdir()
        first, second = self.inputs / "raw.bin", self.inputs / "many.zip"
        first.write_bytes(b"openssl synthetic fixture")
        with zipfile.ZipFile(second, "w") as archive:
            for index in range(129):
                archive.writestr(f"entry{index}.bin", b"x")
        self.records = []
        for index, path in enumerate((first, second), 1):
            sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
            finding = scan_firmware_file(path, expected_sha256=sha256)
            finding.pop("input_consistency")
            document = report(f"V08-{index:03d}", path.stem, "unverified_filename_metadata", finding)
            self.records.append({"id": document["asset"]["id"], "relative_path": path.name,
                                 "asset": document["asset"], "observation": finding,
                                 "overall_pqc_readiness": "unknown"})
        self.baseline = self.root / "baseline.json"
        self.save_baseline()

    def save_baseline(self):
        self.baseline.write_text(json.dumps({"schema": batch.BASELINE_SCHEMA, "records": self.records}),
                                 encoding="utf-8")
        self.baseline_hash = hashlib.sha256(self.baseline.read_bytes()).hexdigest()

    def run_batch(self, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return batch.run_batch(self.inputs, self.baseline, self.baseline_hash,
                                   self.output, expected_count=len(self.records), **kwargs)

    def results(self):
        output = next(path for path in self.output.iterdir() if path.is_dir())
        return output, json.loads((output / "summary.json").read_text())

    def test_real_cli_batch_preserves_sources_and_partial_coverage(self):
        originals = {path.name: path.read_bytes() for path in self.inputs.iterdir()}
        self.assertEqual(self.run_batch(), 0)
        output, summary = self.results()
        self.assertTrue(summary["complete"])
        self.assertEqual(summary["counts"], {"SCAN_OK": 2})
        info = json.loads((output / "run_info.json").read_text())
        provenance = info["execution_provenance"]
        self.assertEqual(provenance["source"]["status"], "matched_manifest")
        self.assertEqual(provenance["dependencies"]["status"], "matched_lock_and_receipt")
        self.assertEqual(len(provenance["dependencies"]["packages"]), 7)
        second = json.loads((output / "V09-002.json").read_text())
        self.assertEqual(second["observations"][0]["archive_member_scan_status"], "partial_member_limit")
        self.assertEqual(second["overall_pqc_readiness"], "unknown")
        self.assertEqual({p.name: p.read_bytes() for p in self.inputs.iterdir()}, originals)
        with zipfile.ZipFile(output.with_suffix(".zip")) as archive:
            self.assertIsNone(archive.testzip())
            self.assertTrue(all(Path(name).suffix in (".json", ".csv", ".log") for name in archive.namelist()))
            self.assertNotIn("many.zip", archive.namelist())
            self.assertNotIn("raw.bin", archive.namelist())

    def test_dry_run_does_not_scan_or_create_reports(self):
        with patch("run_v09_batch.subprocess.run", side_effect=AssertionError("must not scan")):
            self.assertEqual(self.run_batch(dry_run=True), 0)
        self.assertFalse(self.output.exists())

    def test_result_zip_uses_only_the_explicit_batch_roster(self):
        actual=batch.package_results
        def inject(output,result_zip,rows):
            (output/"unlisted.json").write_bytes(b"must never enter the result ZIP")
            return actual(output,result_zip,rows)
        with patch.object(batch,"package_results",side_effect=inject):
            self.assertEqual(self.run_batch(),0)
        output,_=self.results()
        with zipfile.ZipFile(output.with_suffix(".zip")) as archive:
            self.assertNotIn("unlisted.json",archive.namelist())
            self.assertIsNone(archive.testzip())

    def test_result_zip_rejects_a_report_replaced_by_a_firmware_hardlink(self):
        actual=batch.package_results
        original=(self.inputs/"raw.bin").read_bytes()
        def inject(output,result_zip,rows):
            target=output/"V09-001.json"
            target.unlink()
            target.hardlink_to(self.inputs/"raw.bin")
            return actual(output,result_zip,rows)
        with patch.object(batch,"package_results",side_effect=inject):
            with self.assertRaisesRegex(ValueError,"linked/nonregular"):
                self.run_batch()
        output,_=self.results()
        self.assertFalse(output.with_suffix(".zip").exists())
        self.assertEqual((self.inputs/"raw.bin").read_bytes(),original)
        self.assertEqual(list(self.output.glob(".ot-pqc-*.tmp")),[])

    def test_existing_result_zip_is_preserved(self):
        actual=batch.package_results
        def inject(output,result_zip,rows):
            result_zip.write_bytes(b"existing ZIP marker")
            return actual(output,result_zip,rows)
        with patch.object(batch,"package_results",side_effect=inject):
            with self.assertRaisesRegex(ValueError,"already exists"):
                self.run_batch()
        output,_=self.results()
        self.assertEqual(output.with_suffix(".zip").read_bytes(),b"existing ZIP marker")

    def test_invalid_source_anchor_stops_before_scan_or_output(self):
        with patch("run_v09_batch.subprocess.run", side_effect=AssertionError("must not scan")):
            with self.assertRaisesRegex(ValueError, "external anchor"):
                self.run_batch(expected_source_sha256="0" * 64)
        self.assertFalse(self.output.exists())

    def test_failed_dependency_verification_stops_before_scan_or_output(self):
        with patch("run_v09_batch.collect_provenance", side_effect=ValueError("dependency mismatch")):
            with patch("run_v09_batch.subprocess.run", side_effect=AssertionError("must not scan")):
                with self.assertRaisesRegex(ValueError, "dependency mismatch"):
                    self.run_batch()
        self.assertFalse(self.output.exists())

    def test_baseline_hash_mismatch_stops_before_scanning(self):
        self.baseline.write_bytes(self.baseline.read_bytes() + b"\n")
        with patch("run_v09_batch.subprocess.run", side_effect=AssertionError("must not scan")):
            with self.assertRaisesRegex(ValueError, "Baseline SHA-256 mismatch"):
                self.run_batch()
        self.assertFalse(self.output.exists())

    def test_same_count_with_different_name_is_not_accepted(self):
        (self.inputs / "raw.bin").rename(self.inputs / "different.bin")
        with self.assertRaisesRegex(ValueError, "missing 1, unexpected 1"):
            self.run_batch()
        self.assertFalse(self.output.exists())

    def test_changed_source_hash_is_error_not_a_new_baseline(self):
        (self.inputs / "raw.bin").write_bytes(b"wolfssl altered source")
        self.assertEqual(self.run_batch(), 1)
        output, summary = self.results()
        self.assertEqual(summary["counts"], {"SCAN_ERROR": 1, "SCAN_OK": 1})
        self.assertFalse((output / "V09-001.json").exists())
        self.assertIn("does not match", (output / "V09-001.log").read_text())

    def test_observation_difference_requires_review(self):
        self.records[0]["observation"]["candidate_crypto_strings"] = []
        self.save_baseline()
        self.assertEqual(self.run_batch(), 1)
        output, summary = self.results()
        self.assertEqual(summary["counts"], {"REVIEW_REQUIRED": 1, "SCAN_OK": 1})
        self.assertIn("candidate_crypto_strings", (output / "summary.csv").read_text(encoding="utf-8-sig"))

    def test_unsafe_baseline_paths_and_ids_are_rejected(self):
        for invalid in ("../escape.bin", "C:/escape.bin", "a/../escape.bin", "a\\escape.bin", "a//b.bin"):
            with self.subTest(path=invalid):
                self.records[0]["relative_path"] = invalid
                self.save_baseline()
                with self.assertRaises(ValueError):
                    self.run_batch()
        self.records[0]["relative_path"] = "raw.bin"
        self.records[0]["id"] = "../../report"
        self.save_baseline()
        with self.assertRaises(ValueError):
            self.run_batch()
        self.assertFalse(self.output.exists())

    def test_output_inside_inputs_is_rejected(self):
        self.output = self.inputs / "reports"
        print("OUTPUT_CONTAINMENT_CASE " + json.dumps({
            "native_input_spelling_changes_on_resolution": self.inputs != self.inputs.resolve(),
            "resolved_output_is_inside_resolved_input": self.output.resolve().is_relative_to(self.inputs.resolve())}))
        with self.assertRaisesRegex(ValueError, "outside the firmware directory"):
            self.run_batch()
        self.assertFalse(self.output.exists())

    def test_actual_direct_child_timeout_keeps_result_unaccepted(self):
        (self.inputs / "many.zip").unlink()
        self.records.pop()
        self.save_baseline()
        real_run = subprocess.run

        def sleeping_child(command, **kwargs):
            return real_run([sys.executable, "-c", "import time; time.sleep(30)"], **kwargs)

        with patch("run_v09_batch.subprocess.run", side_effect=sleeping_child):
            self.assertEqual(self.run_batch(timeout=1), 1)
        output, summary = self.results()
        self.assertEqual(summary["counts"], {"TIMEOUT": 1})
        self.assertFalse((output / "V09-001.json").exists())

    def test_forged_readiness_hash_or_snapshot_evidence_is_not_accepted(self):
        record = self.records[0]
        valid = report(record["asset"]["id"], record["asset"]["model"], record["asset"]["firmware"],
                       {**record["observation"], "input_consistency": batch.EXPECTED_CONSISTENCY})
        mutations = [lambda doc: doc.update(overall_pqc_readiness="ready"),
                     lambda doc: doc["observations"][0].update(file_sha512="0" * 128),
                     lambda doc: doc["observations"][0].update(input_consistency={}),
                     lambda doc: doc.update(asset={})]
        for mutate in mutations:
            document = json.loads(json.dumps(valid))
            mutate(document)
            with self.assertRaises(ValueError):
                batch.compare_report(document, record)

    def test_batch_keeps_incomplete_worker_reports_distinct_from_success(self):
        real_run = subprocess.run

        def limited(command, **kwargs):
            # Force a sleeping worker instead of assuming normal parsing cannot
            # finish within an arbitrary tiny budget on faster machines.
            return real_run([*command[:2], "tests.cli_worker_fixture", *command[3:]], **kwargs)

        with patch("run_v09_batch.subprocess.run", side_effect=limited):
            self.assertEqual(self.run_batch(), 1)
        output, summary = self.results()
        self.assertEqual(summary["counts"], {"WORKER_INCOMPLETE": 2})
        self.assertTrue((output / "V09-001.json").exists())
        self.assertTrue((output / "V09-002.json").exists())
        self.assertIn("wall_timeout", (output / "summary.csv").read_text(encoding="utf-8-sig"))


if __name__ == "__main__":
    unittest.main()
