"""Native, explicit human transcription of local text; no PDF/website interpretation."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import uuid

from ot_pqc.safe_output import create_run_directory, write_new
from . import vendor_check as vc


def prepare_bulletin(source, fields):
    raw, digest = vc._bytes(source, vc.LIMIT)
    try:
        text = raw.decode('utf-8')
    except UnicodeError as exc:
        raise vc.CheckError('原文需為 UTF-8 TXT／MD；PDF 請先人工轉錄並覆核。') from exc
    kind = fields['claim_type']
    rule = {
        'id': fields['rule_id'].strip(), 'model': fields['model'].strip(),
        'hardware': [s.strip() for s in fields['hardware'].split(',') if s.strip()],
        'protocol': fields['protocol'].strip(), 'purpose': fields['purpose'],
        'algorithm': fields['algorithm'].strip(), 'claim_type': kind,
        'version_scheme': fields['version_scheme'],
        'supported': [s.strip() for s in fields['supported'].split(',') if s.strip()],
        'target_version': fields['target_version'].strip(), 'upgrade_edges': [],
        'requirements': [], 'quote': fields['quote'].strip(),
    }
    for line in fields.get('upgrade_edges', '').splitlines():
        if line.strip():
            parts = [s.strip() for s in line.split('->')]
            if len(parts) != 2 or not all(parts):
                raise vc.CheckError('升級步驟每行填「起點 -> 終點」，不明請留空。')
            rule['upgrade_edges'].append(parts)
    for line in fields.get('requirements', '').splitlines():
        if line.strip():
            parts = [s.strip() for s in line.split('|', 2)]
            if len(parts) != 3:
                raise vc.CheckError('條件每行填「代碼 | 名稱 | 原文引句」，不明請留空。')
            rule['requirements'].append(dict(zip(('id', 'label', 'quote'), parts)))
    doc = {k: fields[k].strip() for k in
           ('bulletin_id', 'vendor', 'title', 'url', 'published_on', 'review_due', 'reviewed_by', 'reviewed_on', 'data_kind')}
    doc.update(schema=vc.SCHEMA_V2, source_file=Path(source).name,
               source_sha256=digest, source_text=text, rules=[rule])
    return vc.validate_bulletin(doc), raw


def save_transcription(parent, doc, raw):
    doc = vc.validate_bulletin(doc)
    if hashlib.sha256(raw).hexdigest() != doc['source_sha256'] or raw.decode('utf-8') != doc['source_text']:
        raise vc.CheckError('轉錄後的原文已變更；請重新覆核。')
    folder = Path(parent) / ('量盾_人工覆核公告_' + uuid.uuid4().hex[:12])
    create_run_directory(folder)
    package = copy.deepcopy(doc)
    package.pop('source_text')
    # The JSON basename is distinct even if the supplied text is named rules.txt.
    write_new(folder / doc['source_file'], raw)
    write_new(folder / 'bulletin-rules.json', (json.dumps(package, ensure_ascii=False, indent=2)+'\n').encode('utf-8'))
    return folder


class BulletinEditor:
    def bulletin_editor(self):
        if self.busy:
            self.error('請等待目前作業完成。'); return
        win = tk.Toplevel(self.root); win.title('人工轉錄與覆核公告'); win.geometry('940x740'); win.transient(self.root)
        self.label(win, '保存原文，再由人員轉錄一條規則；每個引句均須存在於原文。', 11, '#161616', True).pack(anchor='w', padx=20, pady=12)
        book = ttk.Notebook(win); book.pack(fill='both', expand=True, padx=18)
        pages = []
        for name in ('公告與來源', '適用條件', '引文與覆核'):
            canvas = tk.Canvas(book, bg='white', highlightthickness=0)
            frame = tk.Frame(canvas, bg='white')
            item = canvas.create_window(15, 10, window=frame, anchor='nw')
            frame.bind('<Configure>', lambda _, c=canvas: c.configure(scrollregion=c.bbox('all')))
            canvas.bind('<Configure>', lambda ev, c=canvas, i=item: c.itemconfigure(i, width=max(700, ev.width-35)))
            book.add(canvas, text=name); pages.append(frame)
            scrollbar = ttk.Scrollbar(canvas, orient='vertical', command=canvas.yview)
            canvas.configure(yscrollcommand=scrollbar.set); scrollbar.pack(side='right', fill='y')
        values = {}
        def entry(page, key, label, value=''):
            values[key] = self.entry(page, label, value)
        for key, label in [('bulletin_id','公告代碼'),('vendor','廠牌'),('title','公告標題'),
                           ('url','原廠來源 HTTPS 網址'),('published_on','原文發布日期 YYYY-MM-DD')]:
            entry(pages[0], key, label)
        source = tk.StringVar()
        self.label(pages[0], '本機原文（UTF-8 TXT／MD）', 10).pack(anchor='w', pady=(14,4))
        ttk.Entry(pages[0], textvariable=source, state='readonly').pack(fill='x')
        def choose():
            path = filedialog.askopenfilename(parent=win, title='選取人工核讀的原文 TXT／MD', filetypes=[('原文 TXT／MD','*.txt *.md')])
            if path: source.set(path)
        self.button(pages[0], '選取原文', choose).pack(anchor='w', pady=6)
        labels = {
            'claim_type': {'一般安全修正':'security_fix','PQC 支援聲明':'pqc_support'},
            'purpose': {'一般安全修正核對':'security_remediation','網路金鑰建立':'key_establishment','身分驗證':'authentication','韌體簽章／開機鏈':'firmware_signing'},
            'version_scheme': {'某版起及更新（無上限）':'numeric_minimum','封閉數字版本範圍':'numeric_dotted','明列版本清單':'exact_list'},
            'data_kind': {'授權取得並去識別':'real_deidentified','合成示範':'synthetic'},
        }
        for key, label, page in [('claim_type','公告聲明類型',pages[1]),('purpose','評估用途',pages[1]),
                                 ('version_scheme','版本比較方式',pages[1]),('data_kind','資料類型',pages[2])]:
            self.label(page,label,10).pack(anchor='w',pady=(10,4))
            values[key] = tk.StringVar(value=next(iter(labels[key])))
            ttk.Combobox(page,textvariable=values[key],values=list(labels[key]),state='readonly').pack(fill='x')
        for key, label, default in [
            ('rule_id','規則代碼','RULE-001'),('model','精確型號',''),
            ('hardware','明列硬體版次，以逗號分隔；未取得留空，結果會保留待覆核',''),
            ('protocol','指定介面／協定',''),('algorithm','公告明列的 PQC 演算法；一般安全修正留空',''),
            ('supported','版本條件：最低版一個／封閉範圍兩個／明列清單，以逗號分隔',''),
            ('target_version','公告明列的目標版本','')]:
            entry(pages[1],key,label,default)
        texts = {}
        for key, label, height in [
            ('quote','適用型號、版本與聲明的精確原文引句',5),
            ('upgrade_edges','原廠明列升級步驟：每行「起點 -> 終點」；未取得留空',3),
            ('requirements','原廠升級條件：每行「代碼 | 名稱 | 精確原文引句」；未取得留空',3)]:
            self.label(pages[2],label,10).pack(anchor='w',pady=(10,4))
            texts[key] = tk.Text(pages[2],height=height,wrap='word',font=('Microsoft JhengHei UI',10))
            texts[key].pack(fill='x')
        for key,label in [('reviewed_by','轉錄覆核者'),('reviewed_on','實際覆核日期 YYYY-MM-DD'),('review_due','下次複查日期 YYYY-MM-DD')]:
            entry(pages[2],key,label)
        confirmed = tk.BooleanVar(value=False)
        tk.Checkbutton(pages[2],text='我已核對原文、規則、日期及適用範圍；未知資訊保持留空。',variable=confirmed,bg='white').pack(anchor='w',pady=12)
        self.label(win,'硬體留空不等於全部適用；沒有升級步驟或條件不會自動判為可升級。',10,'#525252').pack(anchor='w',padx=20,pady=8)
        def save():
            try:
                if self.busy: raise vc.CheckError('請等待目前作業完成。')
                if not confirmed.get(): raise vc.CheckError('請先完成原文與規則覆核並勾選確認。')
                fields = {k:v.get() for k,v in values.items()}
                for k,mapping in labels.items(): fields[k] = mapping[fields[k]]
                fields.update({k:t.get('1.0','end-1c') for k,t in texts.items()})
                doc, raw = prepare_bulletin(source.get(), fields)
                if len(self.workspace.vendor_bulletins) >= 20: raise vc.CheckError('每個工作區最多 20 份公告。')
                if sum(len(d['source_text'].encode('utf-8')) for d in [*self.workspace.vendor_bulletins,doc]) > 4_000_000:
                    raise vc.CheckError('公告文字合計上限 4 MB，請分批建立工作區。')
                if any(vc.bulletin_fingerprint(d)==vc.bulletin_fingerprint(doc) for d in self.workspace.vendor_bulletins):
                    raise vc.CheckError('同一份公告核對包已存在。')
                parent = filedialog.askdirectory(parent=win,title='選擇公告原件與規則包保存位置')
                if not parent: return
                folder = save_transcription(parent,doc,raw)
                self.workspace.add_bulletin(doc); win.destroy(); self.show('cards')
                self.status.set('公告已保存並加入工作區；尚未另存工作區')
                messagebox.showinfo('人工覆核公告已保存',str(folder),parent=self.root)
            except Exception as exc: self.error(exc,win)
        bar = tk.Frame(win); bar.pack(fill='x',padx=18,pady=12)
        self.button(bar,'保存原文及規則並加入工作區',save,True).pack(side='left')
        self.button(bar,'關閉',win.destroy).pack(side='right')
        return {'window':win,'book':book,'values':values,'texts':texts,'source':source,'confirmed':confirmed,'save':save}
