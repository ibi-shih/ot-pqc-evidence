import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from desktop import model as m


class DesktopModelTests(unittest.TestCase):
    def card(self):
        return m.new_card(alias="TEST-001", vendor="Fixture", model="A", protocol="HTTPS")

    def test_unknown_and_purpose_independence(self):
        c = self.card()
        self.assertEqual(len(m.pending(c)), 6)
        m.save_stage(c, "vendor", {"status": "evidence", "ref": "DOC-1", "date": "2026-12-09"})
        self.assertEqual(len(m.pending(c)), 5)
        self.assertEqual(c["stages"]["test"]["status"], "unknown")
        self.assertEqual(c["purpose"], "key_establishment")

    def test_missing_evidence_and_date_rejected(self):
        for v in [{"status": "evidence"}, {"status": "mismatch", "ref": "DOC"},
                  {"status": "na"}, {"status": "evidence", "ref": "DOC", "date": "bad-date"}]:
            with self.subTest(v=v), self.assertRaises(ValueError): m.validate_stage("vendor", v)

    def test_onsite_and_signoff_require_additional_evidence(self):
        value = {"status": "evidence", "ref": "LOG", "date": "2026-12-09"}
        with self.assertRaises(ValueError): m.validate_stage("test", value)
        with self.assertRaises(ValueError): m.validate_stage("signoff", value)

    def test_revision_reopens_review_and_preserves_old_evidence(self):
        c = self.card(); m.save_stage(c, "vendor", {"status": "evidence", "ref": "DOC", "date": "2026-12-09"})
        candidate = copy.deepcopy(c); candidate["installed"] = "2"
        new = m.update_card(c, candidate)
        self.assertEqual(new["stages"]["vendor"]["status"], "unknown")
        self.assertIn('"ref": "DOC"', new["history"][-1]["previous"])

    def test_workspace_roundtrip_duplicate_and_atomic_invalid_load(self):
        w = m.Workspace(); w.add_card(self.card())
        with self.assertRaises(ValueError): w.add_card(self.card())
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"workspace.json"; w.save(path)
            restored = m.Workspace(); restored.load(path)
            self.assertEqual(restored.document()["cards"], w.cards)
            bad = w.document(); bad["cards"][0]["source_url"] = "javascript:alert(1)"
            path = Path(d)/"bad.json"; path.write_text(json.dumps(bad))
            before = copy.deepcopy(restored.cards)
            with self.assertRaises(ValueError): restored.load(path)
            self.assertEqual(restored.cards, before)

    def test_existing_output_not_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"existing.json"; p.write_text("keep")
            with self.assertRaises(Exception): m.save_json(p, {"replace": True})
            self.assertEqual(p.read_text(), "keep")

    def test_imported_pqc_history_is_not_new_execution_proof(self):
        w = m.Workspace()
        w.pqc_operations = [{"schema": "liangdun.pqc.operation/1", "scope": "local_file_pqc_operations",
                             "operation": "pqc_restore", "result": "migration_verified"}]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"workspace.json"; w.save(path)
            restored = m.Workspace(); restored.load(path)
            self.assertEqual(restored.pqc_operations[0]["verification_origin"], "imported_record_not_reexecuted")
            self.assertNotIn("program_capability", restored.document())
            before = copy.deepcopy(restored.pqc_operations)
            bad = w.document(); bad["pqc_operations"][0]["password"] = "secret must not be an exported field"
            path = Path(d)/"bad.json"; path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError): restored.load(path)
            self.assertEqual(restored.pqc_operations, before)

    def test_report_sha_partial_unknown_and_size(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"report.json"
            doc = {"schema_version": "0.1", "overall_pqc_readiness": "unknown", "asset": {"id": "A", "model": "B"},
                   "observations": [{"kind": "firmware_file_inspection", "inspection_mode": "hash_only"}]}
            p.write_text(json.dumps(doc)); w = m.Workspace(); summary = w.add_report(p)
            self.assertEqual(summary["coverage"], "部分證據")
            with self.assertRaises(ValueError): w.add_report(p)
            doc["overall_pqc_readiness"] = "ready"; p.write_text(json.dumps(doc))
            with self.assertRaises(ValueError): m.summarize_report(p)
            p.write_bytes(b" " * (m.REPORT_LIMIT+1))
            with self.assertRaises(ValueError): m.summarize_report(p)

    def test_export_escapes_formula_and_preserves_demo(self):
        c = self.card(); c["alias"] = "=2+3"; c["note"] = "<img onerror=bad>"
        self.assertIn("'=2+3", m.export_csv([c]).decode("utf-8-sig"))
        document = m.export_cards([c])
        self.assertIn("合成示範", document)
        self.assertNotIn("<img", document)

    def test_frozen_worker_uses_current_executable(self):
        from ot_pqc.isolated_firmware import _worker_python
        import sys
        with patch.object(sys, "frozen", True, create=True):
            self.assertEqual(_worker_python(), (sys.executable, None))


if __name__ == "__main__": unittest.main()
