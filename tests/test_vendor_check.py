import copy
import csv
import hashlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from desktop import model as m
from desktop import vendor_check as v

TODAY = date(2026,12,9)


class VendorCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.folder=v.template_files(self.temp.name,today=TODAY)
        self.doc=v.import_bulletin(self.folder/'synthetic-rules.json')
        self.card=v.inventory_cards(self.folder/'synthetic-inventory.csv',kind='synthetic',today=TODAY)[0]

    def check(self,card=None,docs=None):
        return v.check_card(card or self.card,[self.doc] if docs is None else docs,today=TODAY)

    def version(self,value):
        self.card['installed']=value
        self.card['field_evidence']['card_binding']=v.field_binding(self.card)

    def confirm(self,state='yes'):
        rule=self.doc['rules'][0]
        self.card['conditions']={v.requirement_key(self.doc,rule,r):{'state':state,'reviewer':'fixture-reviewer','reviewed_on':TODAY.isoformat()} for r in rule['requirements']}

    def test_source_hash_and_quote_verified(self):
        self.assertEqual(self.doc['source_sha256'],hashlib.sha256((self.folder/'synthetic-bulletin.txt').read_bytes()).hexdigest())
        self.assertIn(self.doc['rules'][0]['quote'],self.doc['source_text'])
        self.assertEqual(self.card['field_evidence']['row'],2)

    def test_modified_source_rejected(self):
        (self.folder/'synthetic-bulletin.txt').write_text('changed')
        with self.assertRaises(v.CheckError): v.import_bulletin(self.folder/'synthetic-rules.json')

    def test_false_quote_and_path_traversal_rejected(self):
        bad=copy.deepcopy(self.doc); bad['rules'][0]['quote']='not in the supplied source'
        with self.assertRaises(v.CheckError): v.validate_bulletin(bad)
        path=self.folder/'synthetic-rules.json'; raw=json.loads(path.read_bytes()); raw['source_file']='../outside.txt'; path.write_text(json.dumps(raw))
        with self.assertRaises(v.CheckError): v.import_bulletin(path)

    def test_duplicate_json_rejected(self):
        path=self.folder/'duplicate.json'; path.write_text('{"schema":"one","schema":"two"}')
        with self.assertRaises(v.CheckError): v.import_bulletin(path)

    def test_numeric_comparison_not_lexical(self):
        r=self.doc['rules'][0]; r['supported']=['2.9','2.11']; r['target_version']='2.10'
        self.version('2.10')
        self.assertEqual(self.check()['status'],'declared_version_match')
        self.assertEqual(v.numeric_version('2.0.0'),v.numeric_version('2'))

    def test_unknown_version_suffix_not_guessed(self):
        self.version('2.0-beta1')
        self.assertEqual(self.check()['status'],'needs_review')

    def test_exact_list_supports_explicit_vendor_versions(self):
        r=self.doc['rules'][0]; r.update(version_scheme='exact_list',supported=['R2a'],target_version='R2a',upgrade_edges=[['R1a','R2a']])
        v.validate_bulletin(self.doc); self.version('R2a')
        self.assertEqual(self.check()['status'],'declared_version_match')
        self.version('R2b'); self.assertEqual(self.check()['status'],'needs_upgrade_path')

    def test_version_match_is_not_device_pqc_verification(self):
        self.version('2.0'); result=self.check()
        self.assertEqual(result['status'],'declared_version_match')
        self.assertFalse(result['device_pqc_verified'])
        self.assertEqual(result['source_authenticity'],'operator_provided_not_automatically_authenticated')

    def test_model_hardware_protocol_and_purpose_are_separate(self):
        for key,value,status in [('model','Other','needs_bulletin'),('hardware','H2','not_applicable'),
                                 ('protocol','SSH','not_applicable'),('purpose','firmware_signing','not_applicable')]:
            card=copy.deepcopy(self.card); card[key]=value
            with self.subTest(key=key): self.assertEqual(self.check(card)['status'],status)

    def test_missing_hardware_requires_review(self):
        self.card['hardware']=''; self.assertEqual(self.check()['status'],'needs_review')

    def test_manual_version_or_changed_card_needs_field_evidence(self):
        self.card['field_evidence']={}; self.assertEqual(self.check()['status'],'needs_version_evidence')
        self.card=v.inventory_cards(self.folder/'synthetic-inventory.csv',kind='synthetic',today=TODAY)[0]
        self.card['installed']='2.0'; self.assertEqual(self.check()['status'],'needs_version_evidence')

    def test_intermediate_upgrade_path_and_confirmed_conditions(self):
        self.confirm(); result=self.check()
        self.assertEqual(result['upgrade_path'],['1.0','1.5','2.0'])
        self.assertEqual(result['status'],'upgrade_plan_ready')
        self.assertFalse(result['device_pqc_verified'])

    def test_missing_upgrade_edge_is_not_invented(self):
        self.doc['rules'][0]['upgrade_edges']=[['1.5','2.0']]
        self.confirm(); self.assertEqual(self.check()['status'],'needs_upgrade_path')

    def test_unconfirmed_and_blocking_constraints(self):
        self.assertEqual(self.check()['status'],'needs_conditions')
        self.confirm('no'); self.assertEqual(self.check()['status'],'upgrade_blocked')

    def test_unknown_requirements_not_considered_ready(self):
        self.doc['rules'][0]['requirements']=[]
        self.assertEqual(self.check()['status'],'needs_conditions')

    def test_stale_bulletin_field_and_condition_evidence(self):
        self.doc['review_due']='2026-12-08'; self.assertEqual(self.check()['status'],'stale')
        self.doc['review_due']='2027-12-09'; self.card['field_evidence']['observed_on']='2026-11-01'
        self.assertEqual(self.check()['status'],'stale')
        self.card['field_evidence']['observed_on']=TODAY.isoformat(); self.confirm()
        for row in self.card['conditions'].values(): row['reviewed_on']='2026-11-01'
        self.assertEqual(self.check()['status'],'needs_conditions')

    def test_conflicts_not_silently_resolved(self):
        other=copy.deepcopy(self.doc); other['bulletin_id']='SECOND'
        self.assertEqual(self.check(docs=[self.doc,other])['status'],'conflict')

    def test_synthetic_rules_cannot_approve_real_inventory(self):
        self.card['kind']='real_deidentified'
        self.assertEqual(self.check()['status'],'needs_review')

    def test_rule_changes_invalidate_old_confirmation(self):
        self.confirm(); self.assertEqual(self.check()['status'],'upgrade_plan_ready')
        self.doc['title']='Changed rule package revision'
        self.assertEqual(self.check()['status'],'needs_conditions')

    def test_invalid_ranges_targets_and_wildcards_rejected(self):
        for field,value in [('supported',['3.0','2.0']),('target_version','7.0'),('hardware',['*'])]:
            bad=copy.deepcopy(self.doc); bad['rules'][0][field]=value
            with self.subTest(field=field),self.assertRaises(v.CheckError): v.validate_bulletin(bad)

    def test_csv_duplicate_and_future_dates_rejected(self):
        path=self.folder/'synthetic-inventory.csv'; rows=list(csv.reader(io.StringIO(path.read_text(encoding='utf-8-sig'))))
        stream=io.StringIO(); writer=csv.writer(stream); writer.writerows(rows+[rows[1]])
        path.write_text(stream.getvalue())
        with self.assertRaises(v.CheckError): v.inventory_cards(path,today=TODAY)
        rows[1][7]='2026-12-10'; stream=io.StringIO(); csv.writer(stream).writerows(rows); path.write_text(stream.getvalue())
        with self.assertRaises(v.CheckError): v.inventory_cards(path,today=TODAY)

    def test_batch_merge_replaces_version_and_reopens_evidence(self):
        w=m.Workspace(); w.merge_inventory([self.card]); self.confirm()
        w.cards[0]['conditions']=self.card['conditions']
        m.save_stage(w.cards[0],'vendor',{'status':'evidence','ref':'fixture','date':TODAY.isoformat()})
        self.version('2.0'); w.merge_inventory([self.card])
        self.assertEqual(len(w.cards),1); updated=w.cards[0]
        self.assertEqual(updated['stages']['vendor']['status'],'unknown')
        self.assertEqual(updated['conditions'],{})
        self.assertEqual(v.check_card(updated,[self.doc],today=TODAY)['status'],'declared_version_match')

    def test_batch_failure_is_atomic(self):
        w=m.Workspace(); before=w.document(); bad=copy.deepcopy(self.card); bad['alias']='SECOND'
        with self.assertRaises(ValueError): w.merge_inventory([self.card,bad])
        self.assertEqual(w.document(),before)

    def test_workspace_roundtrip_and_tampered_source_atomic_rejection(self):
        w=m.Workspace(); w.add_bulletin(self.doc); w.merge_inventory([self.card])
        path=self.folder/'workspace.json'; w.save(path); restored=m.Workspace(); restored.load(path)
        self.assertEqual(restored.vendor_bulletins,w.vendor_bulletins)
        self.assertEqual(v.export_checks(restored,today=TODAY)['results'][0]['status'],'needs_conditions')
        bad=w.document(); bad['vendor_bulletins'][0]['source_text']+='changed'
        path.write_text(json.dumps(bad)); before=copy.deepcopy(restored.document())
        with self.assertRaises(ValueError): restored.load(path)
        self.assertEqual(restored.document(),before)

    def test_per_device_constraints_do_not_leak(self):
        self.confirm(); other=copy.deepcopy(self.card); other['id']='other'; other['alias']='SECOND'; other['conditions']={}
        other['field_evidence']['card_binding']=v.field_binding(other)
        self.assertEqual(self.check()['status'],'upgrade_plan_ready')
        self.assertEqual(self.check(other)['status'],'needs_conditions')

    def test_core_edit_clears_stale_field_and_condition_proof(self):
        self.confirm(); candidate=copy.deepcopy(self.card); candidate['hardware']='H2'
        updated=m.update_card(self.card,candidate)
        self.assertEqual(updated['field_evidence'],{}); self.assertEqual(updated['conditions'],{})


if __name__=='__main__': unittest.main()
