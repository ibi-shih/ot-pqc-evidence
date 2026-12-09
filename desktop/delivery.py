"""Readable, offline delivery bundle; no automatic collection of keys or firmware."""
from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile

from ot_pqc.safe_output import check_new_output, write_new
from . import model as m
from . import vendor_check as vc


def _json(obj):
    return (json.dumps(obj,ensure_ascii=False,indent=2)+'\n').encode('utf-8')


def _cell(value):
    text = str(value)
    # Excel may ignore leading whitespace/control characters before formulas.
    if text.lstrip(' \t\r\n').startswith(('=', '+', '-', '@')) or text.startswith(('\t','\r','\n')):
        return "'" + text
    return text


def build_delivery(target, workspace, *, real_only=False, today=None):
    check_new_output(Path(target))
    cards = [m.validate_card(c) for c in workspace.cards if not real_only or c['kind']=='real_deidentified']
    if not cards: raise ValueError('沒有符合交付範圍的設備卡。')
    bulletins = [vc.validate_bulletin(d) for d in workspace.vendor_bulletins
                 if any(vc.matching_rules(c,[d]) for c in cards)]
    results = [vc.check_card(c,bulletins,today=today) for c in cards]
    assessment = {'schema':'liangdun.delivery/1','ui_version':m.UI_VERSION,
                  'scope':'supplied records and human review; not device upgrade or PQC activation',
                  'device_pqc_verified':False,'results':results}
    files = {'checks.json':_json(assessment),'device-evidence.json':_json({'cards':cards})}
    stream = io.StringIO(newline=''); writer = csv.writer(stream)
    writer.writerow(['設備代碼','廠牌','型號','硬體','清單版本','介面','評估用途','聲明類型','核對結果','原因','公告代碼','規則代碼','原文SHA256','CSV原件SHA256','CSV列號','觀察日','責任人','追查日','六組待補證據'])
    report = ['量盾｜設備公告、升級條件與驗收證據交付紀錄',
              '桌面版：'+m.UI_VERSION, '設備筆數：'+str(len(cards)),
              '本包核對已提供的資料；未執行設備升級、連線或 PQC 握手。',
              '合成示範不可作為實際設備證據；人工覆核不等於數位簽章或原廠認證。',
              'CSV 原件不會自動收集；雜湊及列號為引用，請另外保存原件。', '']
    for card,result in zip(cards,results):
        source = result.get('source',{}); field = result.get('field_evidence',card.get('field_evidence',{}))
        claim = vc.CLAIMS.get(result['claim_type'],'尚未選定適用規則')
        row = [card['alias'],card['vendor'],card['model'],card['hardware'],card['installed'],card['protocol'],m.PURPOSES[card['purpose']],
               claim,result['label'],'；'.join(result['findings']),source.get('bulletin_id',''),source.get('rule_id',''),
               source.get('source_sha256',''),field.get('csv_sha256',''),field.get('row',''),field.get('observed_on',''),
               card['owner'],card['due'],'／'.join(m.pending(card))]
        writer.writerow([_cell(x) for x in row])
        report += ['設備：'+card['alias']+' / '+card['vendor']+' / '+card['model'],
                   '資料類型：'+('合成示範' if card['kind']=='synthetic' else '授權去識別清單'),
                   '聲明類型：'+claim,'結果：'+result['label'],*result['findings'],
                   '升級順序：'+(' -> '.join(result['upgrade_path']) or '未取得完整明列路徑／本次未使用'),
                   '責任人：'+(card['owner'] or '待指定')+'；追查日：'+(card['due'] or '待指定')]
        if source:
            report += ['公告：'+source['bulletin_id']+' / 規則 '+source['rule_id'],
                       '原文網址：'+source['url'],'原文 SHA-256：'+source['source_sha256'],
                       '轉錄覆核：'+source['reviewed_by']+' / '+source['reviewed_on'], '引句：'+source['quote']]
        else:
            for candidate in result.get('candidate_sources',[]):
                report += ['待確認的公告：'+candidate['bulletin_id']+' / '+candidate['rule_id'],
                           '原文網址：'+candidate['url'],'引句：'+candidate['quote']]
        for req in result['requirements']:
            record = req['record']
            report += ['條件：'+req['label']+' / '+req['state']+' / 覆核者 '+record.get('reviewer','')+' / '+record.get('reviewed_on',''),
                       '條件引句：'+req['quote']]
        for key,label in m.STAGES.items():
            stage = card['stages'][key]
            report += [label+'：'+m.STATES[stage['status']]+'；來源 '+stage['ref']+'；日期 '+stage['date']+'；覆核者 '+stage['reviewer'],
                       '說明：'+stage['note']]
        report += ['']
    files['checks.csv'] = ('\ufeff'+stream.getvalue()).encode('utf-8')
    files['report.txt'] = ('\n'.join(report)+'\n').encode('utf-8')
    for i,doc in enumerate(bulletins,1):
        name = 'bulletins/'+str(i).zfill(3)+'/'
        package = copy.deepcopy(doc); package.pop('source_text')
        files[name+doc['source_file']] = doc['source_text'].encode('utf-8')
        files[name+'bulletin-rules.json'] = _json(package)
    files['README.txt'] = ('先閱讀 report.txt，再用 Excel 開啟 checks.csv。checks.json 保留原始結構及完整判斷，device-evidence.json 保留六組證據與修訂紀錄。\n'
        'bulletins 只收錄本次設備相關的已匯入公告原文與規則；不自動取得網站、CSV 原件、韌體、報告、密碼或私鑰。\n'
        '資料由操作員提供及覆核；本包不是不可竄改稽核鏈。SHA256SUMS.json 用於副本一致性核對，真實來源與簽署者身分需另行驗證。\n').encode('utf-8')
    files['SHA256SUMS.json'] = _json({'schema':'liangdun.delivery-manifest/1','files':{
        name:{'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)} for name,raw in sorted(files.items())}})
    output = io.BytesIO()
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for name,raw in files.items(): archive.writestr(name,raw)
    write_new(Path(target),output.getvalue())
    return {'devices':len(cards),'files':len(files),'sha256':hashlib.sha256(output.getvalue()).hexdigest()}
