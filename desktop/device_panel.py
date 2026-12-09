"""Native per-device comparison, source management and inventory import UI."""
from __future__ import annotations

import copy
import json
from datetime import date
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import model as m
from . import vendor_check as vc


def result_text(result):
    lines = [result['label'], '', *result['findings'], '',
             '聲明類型：'+vc.CLAIMS.get(result.get('claim_type'),'尚未選定適用規則'),
             '核對對象：'+result['asset_id'], '核對日期：'+result['checked_on'],
             '資料類型：'+('合成示範' if result['data_kind']=='synthetic' else '授權去識別清單'),
             '這份結果不代表設備已升級或已啟用 PQC。', '']
    if result.get('installed_version'):
        lines += ['清單記錄的現場版本：'+result['installed_version'], '公告目標版本：'+result['target_version'],
                  '公告演算法：'+(result['algorithm'] or '一般安全修正，不宣告 PQC 演算法'), '']
    if result['upgrade_path']: lines += ['公告明列的升級順序：'+' → '.join(result['upgrade_path']), '']
    if result['requirements']:
        lines += ['升級條件：']
        states = {'yes':'已確認符合','no':'已確認不符','unknown':'待確認'}
        for req in result['requirements']: lines += ['• '+req['label']+'：'+states[req['state']], '  引文：'+req['quote']]
        lines += ['']
    field = result.get('field_evidence')
    if field:
        lines += ['現場清單來源：CSV 第 '+str(field['row'])+' 列', '觀察日期：'+field['observed_on'],
                  '收集者：'+field['collector'], '清單 SHA-256：'+field['csv_sha256'], '']
    source = result.get('source')
    if source:
        lines += ['公告：'+source['title'], '原廠網址（文字記錄）：'+source['url'],
                  '發布日期：'+source['published_on'], '複查期限：'+source['review_due'],
                  '規則轉錄覆核：'+source['reviewed_by']+' / '+source['reviewed_on'],
                  '原文檔：'+source['source_file'], '原文 SHA-256：'+source['source_sha256'],
                  '規則包 SHA-256：'+source['bulletin_sha256'], '原文引句：', source['quote'], '']
    else:
        for candidate in result.get('candidate_sources',[]):
            lines += ['待確認公告：'+candidate['bulletin_id']+' / '+candidate['rule_id'],
                      '來源網址：'+candidate['url'], '原文引句：'+candidate['quote'], '']
    lines += ['程式核對提供的文件、規則與清單是否一致；不自動認證原廠身分，也不連線讀取設備。',
              '公告原文、版本清單或規則更新後會重新計算；設定、對端、現場協商及簽核仍各自留證。']
    return '\n'.join(lines)


class DevicePanel:
    def import_inventory(self):
        if self.busy: self.error('請等待目前作業完成。'); return
        path = filedialog.askopenfilename(parent=self.root, title='匯入現場版本清單（UTF-8 CSV）', filetypes=[('CSV','*.csv')])
        if not path: return
        demo = messagebox.askyesnocancel('清單資料類型', '這份 CSV 是否為合成示範？\n\n是：合成示範\n否：授權取得並去識別的現場清單\n取消：不匯入', parent=self.root)
        if demo is None: return
        try:
            cards = vc.inventory_cards(path, kind='synthetic' if demo else 'real_deidentified')
            self.workspace.merge_inventory(cards)
            self.show('cards'); self.status.set(f'已匯入／更新 {len(cards)} 張設備卡 · 尚未另存工作區')
        except Exception as exc: self.error(exc)

    def import_vendor_bulletin(self, refresh=None):
        if self.busy: self.error('請等待目前作業完成。'); return
        path = filedialog.askopenfilename(parent=self.root, title='匯入公告核對包 JSON（原文 TXT／MD 放同資料夾）', filetypes=[('JSON','*.json')])
        if not path: return
        try:
            doc = vc.import_bulletin(path); self.workspace.add_bulletin(doc)
            self.status.set('公告原文雜湊與規則引句核對通過 · 尚未另存工作區')
            if refresh: refresh()
            self.show('cards')
        except Exception as exc: self.error(exc)

    def device_templates(self):
        parent = filedialog.askdirectory(parent=self.root, title='選擇範本保存位置')
        if not parent: return
        try:
            folder = vc.template_files(parent)
            messagebox.showinfo('合成範本已另存', '包含公告原文、規則 JSON、設備 CSV 與說明。\n全部是合成示範，沒有實際廠牌支援聲明。\n\n'+str(folder), parent=self.root)
            self.status.set('合成格式範本已產生')
        except Exception as exc: self.error(exc)

    def export_device_checks(self):
        target = self.ask_output('量盾_逐設備公告與版本核對')
        if not target: return
        try:
            m.save_json(target,vc.export_checks(self.workspace))
            self.status.set('逐設備核對結果與來源已匯出')
        except Exception as exc: self.error(exc)

    def bulletin_manager(self):
        win = tk.Toplevel(self.root); win.title('原廠公告核對包'); win.geometry('860x580'); win.transient(self.root)
        self.label(win,'離線公告與規則',17,'#161616',True).pack(anchor='w',padx=20,pady=16)
        self.label(win,'匯入人工轉錄並覆核的原廠條件；量盾檢查原文雜湊與引句，依規則比對設備。\n原文及規則不會自動從網路取得；保留發布、覆核及複查日期。',10,'#525252',wraplength=800).pack(anchor='w',padx=20)
        holder = tk.Frame(win); holder.pack(fill='both',expand=True,padx=20,pady=15)
        table = ttk.Treeview(holder,columns=('id','vendor','title','due'),show='headings',selectmode='browse')
        for key,title,width in [('id','公告代碼',130),('vendor','廠牌',120),('title','標題／資料類型',350),('due','複查日期',110)]:
            table.heading(key,text=title); table.column(key,width=width,minwidth=80)
        scroll=ttk.Scrollbar(holder,orient='vertical',command=table.yview); table.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); table.pack(fill='both',expand=True)
        def refresh():
            table.delete(*table.get_children())
            for i,d in enumerate(self.workspace.vendor_bulletins):
                table.insert('','end',iid=str(i),values=(d['bulletin_id'],d['vendor'],d['title']+(' [合成]' if d['data_kind']=='synthetic' else ''),d['review_due']))
        def remove():
            selection=table.selection()
            if not selection: return
            self.workspace.vendor_bulletins.pop(int(selection[0])); self.workspace.dirty=True
            refresh(); self.show('cards'); self.status.set('公告已從工作區移除；原始檔案保留')
        bar=tk.Frame(win); bar.pack(fill='x',padx=20,pady=15)
        self.button(bar,'匯入公告核對包',lambda:self.import_vendor_bulletin(refresh),True).pack(side='left')
        self.button(bar,'人工轉錄公告',self.bulletin_editor).pack(side='left',padx=8)
        self.button(bar,'移除選取公告（保留原檔）',remove).pack(side='left',padx=8)
        self.button(bar,'關閉',win.destroy).pack(side='right')
        refresh()

    def selected_device_check(self):
        selected=self.table.selection() if self.table else ()
        if not selected:
            messagebox.showinfo('選取設備卡','請先選取一張設備卡。',parent=self.root); return
        card=next(c for c in self.workspace.cards if c['id']==selected[0])
        return self.device_check_dialog(card)

    def device_check_dialog(self,card):
        win=tk.Toplevel(self.root); win.title('逐設備核對｜'+card['alias']); win.geometry('900x650'); win.transient(self.root)
        self.label(win,card['alias']+'  /  公告 × 現場版本 × 升級條件',16,'#161616',True).pack(anchor='w',padx=20,pady=16)
        book=ttk.Notebook(win); book.pack(fill='both',expand=True,padx=20)
        conclusion=tk.Frame(book,bg='white'); conditions=tk.Frame(book,bg='white')
        book.add(conclusion,text='核對結論與來源'); book.add(conditions,text='升級條件覆核')
        text=tk.Text(conclusion,font=('Microsoft JhengHei UI',10),wrap='word',relief='flat',padx=16,pady=16)
        sy=ttk.Scrollbar(conclusion,orient='vertical',command=text.yview); text.configure(yscrollcommand=sy.set)
        sy.pack(side='right',fill='y'); text.pack(fill='both',expand=True)
        def refresh_result():
            text.configure(state='normal'); text.delete('1.0','end')
            text.insert('end',result_text(vc.check_card(card,self.workspace.vendor_bulletins))); text.configure(state='disabled')
        canvas=tk.Canvas(conditions,bg='white',highlightthickness=0)
        sy2=ttk.Scrollbar(conditions,orient='vertical',command=canvas.yview); canvas.configure(yscrollcommand=sy2.set)
        sy2.pack(side='right',fill='y'); canvas.pack(fill='both',expand=True)
        form=tk.Frame(canvas,bg='white'); item=canvas.create_window(16,12,window=form,anchor='nw')
        form.bind('<Configure>',lambda _:canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.bind('<Configure>',lambda ev:canvas.itemconfigure(item,width=max(620,ev.width-32)))
        self.label(form,'只記錄人工確認的原廠升級條件。更換公告內容或設備版本後，舊條件不沿用。',10,'#525252',wraplength=760).pack(anchor='w',pady=(0,14))
        choices={'待確認':'unknown','已確認符合':'yes','已確認不符':'no'}
        reverse={v:k for k,v in choices.items()}; variables={}
        applicable=vc.applicable_rules(card,self.workspace.vendor_bulletins)
        if len(applicable)==1:
            doc,rule=applicable[0]
            for req in rule['requirements']:
                key=vc.requirement_key(doc,rule,req)
                self.label(form,req['label'],11,'#161616',True).pack(anchor='w',pady=(10,3))
                self.label(form,'原文：'+req['quote'],9,'#525252',wraplength=760).pack(anchor='w')
                var=tk.StringVar(value=reverse[card.get('conditions',{}).get(key,{}).get('state','unknown')]); variables[key]=var
                ttk.Combobox(form,textvariable=var,values=list(choices),state='readonly',width=22).pack(anchor='w',pady=6)
        else:
            self.label(form,'先取得唯一適用的公告、硬體版次、介面及用途，再填寫升級條件。',11,'#525252',wraplength=760).pack(anchor='w',pady=15)
        reviewer=self.entry(form,'本次條件覆核者','')
        reviewed=self.entry(form,'本次條件覆核日期 YYYY-MM-DD',date.today().isoformat())
        def save_conditions():
            if self.busy: self.error('請等待目前作業完成。',win); return
            try:
                candidate=copy.deepcopy(card); fresh={}
                for key,var in variables.items():
                    row={'state':choices[var.get()],'reviewer':reviewer.get().strip(),'reviewed_on':reviewed.get().strip()}
                    old=card.get('conditions',{}).get(key)
                    if old and old['state']==row['state'] and not row['reviewer']: row=old
                    fresh[key]=row
                candidate['conditions']=vc.validate_conditions(fresh)
                replacement=m.update_card(card,candidate); card.clear(); card.update(replacement); self.workspace.dirty=True
                refresh_result(); self.refresh_table(); book.select(conclusion)
                self.status.set('設備升級條件已記錄 · 尚未另存工作區')
            except Exception as exc: self.error(exc,win)
        buttons=tk.Frame(win); buttons.pack(fill='x',padx=20,pady=14)
        save_button=self.button(buttons,'確認條件並重新核對',save_conditions,True,state='normal' if variables else 'disabled')
        save_button.pack(side='left')
        def export_one():
            target=self.ask_output('量盾_單一設備核對紀錄')
            if target:
                try: m.save_json(target,vc.check_card(card,self.workspace.vendor_bulletins))
                except Exception as exc: self.error(exc,win)
        self.button(buttons,'匯出此設備核對紀錄',export_one).pack(side='left',padx=10)
        self.button(buttons,'關閉',win.destroy).pack(side='right')
        refresh_result()
        return {'window':win,'book':book,'states':variables,'reviewer':reviewer,'reviewed_on':reviewed,
                'save_button':save_button,'result_widget':text}
