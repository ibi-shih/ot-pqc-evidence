"""Acceptance boundaries for human transcription, delivery and diagnostic recovery."""
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
import zipfile
from datetime import date

from desktop import model as m, vendor_check as v, pqc_core as p
from desktop.app import App
from desktop.bulletin_editor import prepare_bulletin, save_transcription
from desktop.delivery import build_delivery

TODAY = date(2026,12,10)


class DesktopWorkflowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = v.template_files(self.root,today=TODAY)
        self.doc = v.import_bulletin(self.folder/'synthetic-rules.json')
        self.card = v.inventory_cards(self.folder/'synthetic-inventory.csv',kind='synthetic',today=TODAY)[0]

    def security_doc(self, hardware=None):
        doc = copy.deepcopy(self.doc); doc['schema']=v.SCHEMA_V2
        doc['rules'][0].update(claim_type='security_fix',purpose='security_remediation',algorithm='',
            version_scheme='numeric_minimum',supported=['3.17'],target_version='3.17',
            hardware=['H1'] if hardware is None else hardware,upgrade_edges=[])
        # This is still explicitly synthetic source; quotes are human supplied.
        text = 'SYNTHETIC ONLY. LabBox H1 SSH security correction: 3.17 and later.\n'
        doc.update(source_text=text,source_sha256=hashlib.sha256(text.encode()).hexdigest())
        doc['rules'][0].update(quote=text.strip(),requirements=[])
        self.card.update(purpose='security_remediation',protocol='SSH',installed='3.18')
        doc['rules'][0]['protocol']='SSH'
        self.card['field_evidence']['card_binding']=v.field_binding(self.card)
        return v.validate_bulletin(doc)

    def test_lower_bound_has_no_invented_upper_limit(self):
        doc = self.security_doc()
        for version in ['3.17','3.18','4.0','100.0']:
            self.card['installed']=version; self.card['field_evidence']['card_binding']=v.field_binding(self.card)
            result=v.check_card(self.card,[doc],today=TODAY)
            self.assertEqual(result['status'],'declared_version_match')
            self.assertEqual(result['claim_type'],'security_fix')
            self.assertEqual(result['supported'],['3.17'])
            self.assertFalse(result['device_pqc_verified'])
        self.card['installed']='3.16'; self.card['field_evidence']['card_binding']=v.field_binding(self.card)
        self.assertEqual(v.check_card(self.card,[doc],today=TODAY)['status'],'needs_upgrade_path')

    def test_unknown_hardware_is_not_a_wildcard(self):
        doc = self.security_doc(hardware=[])
        result = v.check_card(self.card,[doc],today=TODAY)
        self.assertEqual(result['status'],'needs_review')
        self.assertEqual(result['candidate_sources'][0]['quote'],doc['rules'][0]['quote'])
        self.assertFalse(result['device_pqc_verified'])

    def test_security_fix_cannot_carry_pqc_claim_or_algorithm(self):
        doc = self.security_doc()
        for key,value in [('algorithm','ML-KEM-768'),('purpose','key_establishment')]:
            bad=copy.deepcopy(doc); bad['rules'][0][key]=value
            with self.subTest(key=key),self.assertRaises(v.CheckError): v.validate_bulletin(bad)

    def test_v1_remains_strict_and_lower_bound_requires_v2(self):
        for changes in [{'hardware':[]},{'version_scheme':'numeric_minimum','supported':['2.0']}]:
            bad=copy.deepcopy(self.doc); bad['rules'][0].update(changes)
            with self.assertRaises(v.CheckError): v.validate_bulletin(bad)

    def test_missing_field_values_are_imported_as_findings(self):
        path=self.folder/'synthetic-inventory.csv'
        rows=list(csv.reader(io.StringIO(path.read_text(encoding='utf-8-sig'))))
        rows[1][3]=''; rows[1][4]=''
        out=io.StringIO(newline=''); csv.writer(out).writerows(rows); path.write_bytes(out.getvalue().encode('utf-8'))
        card=v.inventory_cards(path,kind='synthetic',today=TODAY)[0]
        self.assertEqual(v.check_card(card,[self.doc],today=TODAY)['status'],'needs_review')
        card['hardware']='H1'; card['field_evidence']['card_binding']=v.field_binding(card)
        self.assertEqual(v.check_card(card,[self.doc],today=TODAY)['status'],'needs_version_evidence')

    def transcription_fields(self):
        return {'bulletin_id':'SYNTHETIC-EDIT','vendor':'FixtureVendor','title':'Synthetic transcription',
                'url':'https://vendor.example.invalid/synthetic','published_on':TODAY.isoformat(),
                'review_due':'2027-12-10','reviewed_by':'fixture-reviewer','reviewed_on':TODAY.isoformat(),
                'data_kind':'synthetic','claim_type':'security_fix','rule_id':'SSH-1','model':'LabBox',
                'hardware':'','protocol':'SSH','purpose':'security_remediation','algorithm':'',
                'version_scheme':'numeric_minimum','supported':'3.17','target_version':'3.17',
                'upgrade_edges':'','requirements':'','quote':'Synthetic SSH correction: 3.17 and later.'}

    def test_transcription_preserves_original_bytes_and_reimports(self):
        path=self.root/'source.txt'; raw=b'Synthetic SSH correction: 3.17 and later.\r\n'
        path.write_bytes(raw)
        doc,original=prepare_bulletin(path,self.transcription_fields())
        self.assertEqual(original,raw); self.assertEqual(doc['rules'][0]['hardware'],[])
        folder=save_transcription(self.root,doc,raw)
        self.assertEqual((folder/'source.txt').read_bytes(),raw)
        self.assertEqual(v.import_bulletin(folder/'bulletin-rules.json'),doc)

    def test_transcription_rejects_absent_quote_and_changed_original(self):
        path=self.root/'source.txt'; path.write_bytes(b'Synthetic SSH correction: 3.17 and later.')
        fields=self.transcription_fields(); fields['quote']='not present'
        with self.assertRaises(v.CheckError): prepare_bulletin(path,fields)
        doc,raw=prepare_bulletin(path,self.transcription_fields())
        with self.assertRaises(v.CheckError): save_transcription(self.root,doc,raw+b'changed')

    def test_delivery_sources_checks_and_manifest_match(self):
        workspace=m.Workspace(); workspace.add_bulletin(self.doc); workspace.add_card(self.card)
        target=self.root/'delivery.zip'; (self.root/'sign.private.pem').write_text('PRIVATE MUST NOT BE COLLECTED')
        receipt=build_delivery(target,workspace,today=TODAY)
        self.assertEqual(receipt['devices'],1)
        with zipfile.ZipFile(target) as archive:
            self.assertIsNone(archive.testzip())
            manifest=json.loads(archive.read('SHA256SUMS.json'))
            self.assertEqual(set(manifest['files']),set(archive.namelist())-{'SHA256SUMS.json'})
            for name,record in manifest['files'].items():
                self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(),record['sha256'])
                self.assertEqual(len(archive.read(name)),record['bytes'])
            self.assertEqual(json.loads(archive.read('checks.json'))['results'][0]['status'],'needs_conditions')
            self.assertIn('工程簽核',archive.read('report.txt').decode('utf-8'))
            self.assertEqual(archive.read('bulletins/001/synthetic-bulletin.txt'),self.doc['source_text'].encode('utf-8'))
            self.assertFalse(any(name.endswith('.pem') for name in archive.namelist()))
        before=target.read_bytes()
        with self.assertRaises(ValueError): build_delivery(target,workspace,today=TODAY)
        self.assertEqual(target.read_bytes(),before)

    def test_delivery_scope_and_csv_formula_escape(self):
        workspace=m.Workspace(); card=copy.deepcopy(self.card); card['alias']='  =2+2'; card['owner']='@SUM(1,2)'
        workspace.add_card(card)
        real=copy.deepcopy(self.card); real.update(id='real',alias='REAL',kind='real_deidentified'); workspace.add_card(real)
        target=self.root/'all.zip'; build_delivery(target,workspace,today=TODAY)
        with zipfile.ZipFile(target) as archive:
            rows=list(csv.reader(io.StringIO(archive.read('checks.csv').decode('utf-8-sig'))))
            self.assertTrue(rows[1][0].startswith("'")); self.assertTrue(rows[1][16].startswith("'"))
        target=self.root/'real.zip'; build_delivery(target,workspace,real_only=True,today=TODAY)
        with zipfile.ZipFile(target) as archive:
            self.assertEqual([r['asset_id'] for r in json.loads(archive.read('checks.json'))['results']],['REAL'])
            self.assertEqual(json.loads(archive.read('device-evidence.json'))['cards'][0]['alias'],'REAL')

    def test_failure_receipt_contains_actual_and_expected_hash_without_password(self):
        password='Synthetic-only-passphrase-2026'
        keys,_=p.generate_keyset(self.root,password)
        source=self.root/'plain.dat'; source.write_bytes(b'signed-content')
        signature=self.root/'signature.json'; p.sign_file(source,signature,keys/'sign.private.pem',password)
        source.write_bytes(b'changed-content')
        try:
            p.verify_file(source,signature,keys/'sign.public.json')
            self.fail('modified content unexpectedly accepted')
        except p.PQCError as exc:
            receipt=p.failure_receipt('pqc_verify',exc)
        self.assertEqual(receipt['result'],'failed')
        self.assertEqual(receipt['error_code'],'file_content_mismatch')
        self.assertEqual(receipt['error_details']['expected_file_sha256'],hashlib.sha256(b'signed-content').hexdigest())
        self.assertEqual(receipt['error_details']['actual_file_sha256'],hashlib.sha256(b'changed-content').hexdigest())
        self.assertNotIn(password,json.dumps(receipt)); self.assertNotIn('BEGIN ENCRYPTED PRIVATE KEY',json.dumps(receipt))
        workspace=m.Workspace(); workspace.pqc_operations=[receipt]
        path=self.root/'workspace.json'; workspace.save(path); loaded=m.Workspace(); loaded.load(path)
        self.assertEqual(loaded.pqc_operations[0]['result'],'failed')
        self.assertEqual(loaded.pqc_operations[0]['verification_origin'],'imported_record_not_reexecuted')

    def test_wrong_public_key_error_names_the_required_role(self):
        keys,_=p.generate_keyset(self.root,'Synthetic-only-passphrase-2026')
        try:
            p.load_public(keys/'kem.public.json','ML-DSA-65')
            self.fail('wrong algorithm accepted')
        except p.PQCError as exc:
            self.assertIn('sign.public.json',str(exc))
            self.assertEqual(exc.details['expected_algorithm'],'ML-DSA-65')
            self.assertEqual(exc.code,'wrong_public_key_document')

    def test_reloading_workspace_replaces_stale_result_message(self):
        workspace=m.Workspace()
        workspace.pqc_operations=[p._receipt('pqc_verify','signature_valid')]
        path=self.root/'workspace.json'; workspace.save(path)
        fake=SimpleNamespace(workspace=m.Workspace(),source_paths={'old':'path'},
            pqc_last_message='原始檔已改變或選取錯誤',show=Mock(),status=SimpleNamespace(set=Mock()))
        App.restore_workspace(fake,path)
        self.assertIn('匯入歷史',fake.pqc_last_message)
        self.assertNotIn('原始檔已改變',fake.pqc_last_message)
        self.assertEqual(fake.source_paths,{})
        self.assertEqual(fake.workspace.pqc_operations[0]['verification_origin'],'imported_record_not_reexecuted')


if __name__=='__main__': unittest.main()
