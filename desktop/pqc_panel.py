"""Native desktop UI for actual offline PQC operations; no web surface."""
from __future__ import annotations

import json
import threading
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import pqc_core as pqc


class PQCPanel:
    def pqc_record_failure(self, operation, error):
        self.workspace.pqc_operations.append(pqc.failure_receipt(operation,error))
        self.workspace.pqc_operations = self.workspace.pqc_operations[-100:]
        self.workspace.dirty = True

    def pqc_startup_test(self):
        if self.busy:
            self.root.after(1000, self.pqc_startup_test)
            return
        self.pqc_job(pqc.capability_selftest, "PQC 核心能力驗收", capability=True, navigate=False)

    def pqc_job(self, action, title, *, capability=False, navigate=True):
        if self.busy:
            messagebox.showinfo("作業進行中", "請等待目前作業完成。", parent=self.root)
            return
        self.busy = True
        self.status.set(title + "進行中 · 本機執行")
        if self.page == "pqc": self.show("pqc")
        def run():
            try:
                result = action()
                self.events.put(("pqc_done", {"result": result, "capability": capability, "navigate": navigate, "title": title}))
            except Exception as exc:
                operations = {'PQC 金鑰產生':'generate_keyset','PQC 檔案加密':'pqc_encrypt',
                              'PQC 遷移驗收':'pqc_restore','PQC 檔案還原':'pqc_restore',
                              'ML-DSA 檔案簽章':'pqc_sign','ML-DSA 簽章驗證':'pqc_verify'}
                self.events.put(("pqc_error", {"message": str(exc), "capability": capability, "title": title,
                    'receipt':pqc.failure_receipt(operations.get(title,'pqc_operation'),exc)}))
        threading.Thread(target=run, name="Liangdun-PQC-operation", daemon=False).start()

    def pqc_finish(self, value):
        result = value["result"]
        if value["capability"]:
            self.pqc_capability = result
            self.pqc_sidebar.configure(text="●  PQC 核心自測通過", fg="#42be65")
            self.pqc_last_message = "PQC 核心驗收通過：" + str(len(result["checks"])) + " 個正反案例。"
        else:
            message = result.pop("_message", "")
            self.workspace.pqc_operations.append(result)
            self.workspace.pqc_operations = self.workspace.pqc_operations[-100:]
            self.workspace.dirty = True
            labels = {"encryption_completed": "已建立 PQC 加密副本，待還原驗收", "decryption_authenticated": "已還原並通過加密認證",
                      "migration_verified": "離線檔案遷移驗收通過：還原內容與原始檔一致", "signature_created": "ML-DSA 簽章已建立",
                      "signature_valid": "ML-DSA 簽章驗證通過（針對所選外部公鑰）", "completed": "PQC 金鑰已產生"}
            self.pqc_last_message = labels.get(result["result"], result["result"]) + ("\n" + message if message else "")
        self.status.set(value["title"] + "完成")
        self.show("pqc" if value["navigate"] else self.page)

    def page_pqc(self):
        self.heading("PQC 核心與離線遷移", "實際執行金鑰建立、檔案加密還原與簽驗章；每個結果都限定用途與驗收範圍。")
        self.label(self.content,'驗證選檔順序：原始檔 → ML-DSA 簽章 JSON → sign.public.json。加密用 kem.public.json。',
                   10,'#525252',wraplength=670).pack(anchor='w',pady=(0,12))
        status = self.pqc_capability
        passed = bool(status and status.get("result") == "passed")
        panel = self.panel(); panel.pack(fill="x", pady=(0, 14))
        title = "PQC 核心已通過本機實際運算驗收" if passed else ("PQC 核心驗收未通過" if status else "PQC 核心待本機驗收")
        self.label(panel, title, 14, "#198038" if passed else "#8a3800", True).pack(anchor="w", padx=18, pady=(14, 5))
        detail = "ML-KEM-768 · ML-DSA-65 · HPKE + AES-256-GCM"
        if passed: detail += "  |  " + str(len(status["checks"])) + " 項正反案例通過"
        self.label(panel, detail, 10, "#525252", wraplength=670).pack(anchor="w", padx=18, pady=(0, 9))
        bar = tk.Frame(panel, bg="white"); bar.pack(fill="x", padx=18, pady=(0, 14))
        self.button(bar, "重新執行核心驗收", lambda: self.pqc_job(pqc.capability_selftest, "PQC 核心能力驗收", capability=True), state="disabled" if self.busy else "normal").pack(side="left")
        self.button(bar, "匯出 PQC 驗收紀錄", self.pqc_export).pack(side="left", padx=9)
        groups = [
            ("金鑰管理", "產生 ML-KEM 收件者金鑰與 ML-DSA 簽章金鑰。私鑰以密碼保護，公鑰可單獨交換。", [("產生 PQC 金鑰", self.pqc_keys)]),
            ("檔案遷移與驗收", "把可讀的本機檔案轉為 PQC 保護封裝。還原時認證密文，再與原檔比對；原始檔案保留。", [("建立 PQC 加密副本", self.pqc_encrypt), ("還原檔案", self.pqc_restore), ("還原並驗收遷移", lambda: self.pqc_restore(compare=True))]),
            ("數位簽章", "使用 ML-DSA-65 對選取檔案簽章，並用獨立選取的可信公鑰驗證內容。", [("建立 PQC 簽章", self.pqc_sign), ("驗證 PQC 簽章", self.pqc_verify)]),
        ]
        for title, description, buttons in groups:
            panel = self.panel(); panel.pack(fill="x", pady=(0, 13))
            self.label(panel, title, 13, "#161616", True).pack(anchor="w", padx=18, pady=(13, 6))
            self.label(panel, description, 10, "#525252", wraplength=670).pack(anchor="w", padx=18)
            bar = tk.Frame(panel, bg="white"); bar.pack(fill="x", padx=18, pady=13)
            for label, command in buttons:
                self.button(bar, label, command, primary=len(buttons)==1, state="disabled" if self.busy else "normal").pack(side="left", padx=(0, 8))
        panel = self.panel(); panel.pack(fill="both", expand=True)
        self.label(panel, "最近結果", 13, "#161616", True).pack(anchor="w", padx=18, pady=(12, 8))
        self.label(panel, self.pqc_last_message or "尚未執行使用者檔案作業。核心自測使用臨時合成資料，不儲存其私鑰。", 10, "#525252", wraplength=670).pack(anchor="w", padx=18, pady=(0, 13))
        self.label(panel,'作業歷史（含失敗；匯入歷史不代表重新執行）',11,'#161616',True).pack(anchor='w',padx=18,pady=8)
        history = ttk.Treeview(panel,columns=('operation','result','origin'),show='headings',height=5)
        for key,title,width in [('operation','作業',150),('result','結果',170),('origin','紀錄來源',210)]:
            history.heading(key,text=title); history.column(key,width=width,minwidth=100)
        for i,row in enumerate(self.workspace.pqc_operations):
            origin = '匯入歷史，未重新執行' if row.get('verification_origin')=='imported_record_not_reexecuted' else '本次執行'
            operations = {'generate_keyset':'產生金鑰','pqc_encrypt':'檔案加密','pqc_restore':'檔案還原',
                          'pqc_sign':'建立簽章','pqc_verify':'驗證簽章','public_key_selection':'選取公鑰'}
            results = {'completed':'完成','encryption_completed':'加密完成','migration_verified':'還原及原檔比對通過',
                       'decryption_authenticated':'還原認證通過','signature_created':'簽章已建立','signature_valid':'簽章驗證通過','failed':'未通過，雙擊查看原因'}
            history.insert('','end',iid=str(i),values=(operations.get(row['operation'],row['operation']),results.get(row['result'],row['result']),origin))
        history.pack(fill='x',padx=18,pady=(0,12))
        def details(_=None):
            selected = history.selection()
            if not selected: return
            row = self.workspace.pqc_operations[int(selected[0])]
            win = tk.Toplevel(self.root); win.title('PQC 作業紀錄'); win.geometry('850x530'); win.transient(self.root)
            text = tk.Text(win,wrap='word',padx=15,pady=15); text.pack(fill='both',expand=True)
            text.insert('end',json.dumps(row,ensure_ascii=False,indent=2)); text.configure(state='disabled')
        history.bind('<Double-1>',details)
        self.pqc_history_table = history
        self.label(self.content, "本輪保護對象為本機檔案；VPN／TLS／SSH 設備通訊遷移接續需指定設備、對端及授權測試。\n單一檔案支援上限 64 MiB。量盾封裝與簽章不替換原廠韌體格式或設備信任根。", 9, "#525252", wraplength=670).pack(anchor="w", pady=(10, 0))

    def pqc_pick(self, title, *, key=False, private=False, public_role=None):
        if private: filters = [('密碼保護私鑰 PEM','*.pem')]
        elif public_role: filters = [('此步驟的公鑰 '+public_role,public_role),('其他 JSON 公鑰','*.json')]
        elif key: filters = [('公鑰／封裝／簽章 JSON','*.json')]
        else: filters = [('所有檔案','*')]
        return filedialog.askopenfilename(parent=self.root,title=title,filetypes=filters)

    def pqc_password(self, confirm=False):
        password = simpledialog.askstring("私鑰密碼", "輸入私鑰密碼（至少 12 個字元）。密碼不會寫入報告或工作區。", show="*", parent=self.root)
        if password is None: return None
        try: pqc._password(password)
        except ValueError as exc: self.error(exc); return None
        if confirm:
            second = simpledialog.askstring("再次確認私鑰密碼", "請再輸入一次密碼。請妥善保留，遺失後無法由量盾代為還原。", show="*", parent=self.root)
            if second != password:
                if second is not None: self.error("兩次密碼不一致，尚未產生任何金鑰。")
                return None
        return password

    def pqc_public(self, title, algorithm):
        role = 'kem.public.json' if algorithm == 'ML-KEM-768' else 'sign.public.json'
        path = self.pqc_pick(title, key=True, public_role=role)
        if not path: return None
        try:
            public = pqc.load_public(path, algorithm)
            fingerprint = pqc._fingerprint(public)
            if not messagebox.askokcancel("核對外部公鑰", algorithm + " 公鑰 SHA-256 指紋：\n\n" + fingerprint + "\n\n請以可信管道核對公鑰擁有者。檔案內的指紋不會自動證明身分。", parent=self.root):
                return None
            return path
        except Exception as exc:
            self.pqc_record_failure('public_key_selection',exc)
            self.pqc_last_message = '公鑰選取未通過：'+str(exc)
            self.show('pqc'); self.error(exc); return None

    def pqc_keys(self):
        parent = filedialog.askdirectory(parent=self.root, title="選擇受控的金鑰保存資料夾")
        if not parent: return
        password = self.pqc_password(confirm=True)
        if password is None: return
        def work():
            folder, receipt = pqc.generate_keyset(parent, password)
            receipt["_message"] = "新金鑰資料夾：" + str(folder) + "\nkem.private.pem / kem.public.json；sign.private.pem / sign.public.json"
            return receipt
        self.pqc_job(work, "PQC 金鑰產生")

    def pqc_encrypt(self):
        source = self.pqc_pick("選擇要轉為 PQC 保護的可讀本機檔案（64 MiB 內）")
        if not source: return
        public = self.pqc_public("選擇收件者 kem.public.json", "ML-KEM-768")
        if not public: return
        target = self.ask_output("量盾_PQC加密封裝")
        if not target: return
        def work():
            receipt = pqc.seal_file(source, target, public)
            receipt["_message"] = "加密封裝已另存：" + str(target) + "\n請接續還原驗收；原始檔案保留。"
            return receipt
        self.pqc_job(work, "PQC 檔案加密")

    def pqc_restore(self, compare=False):
        source = self.pqc_pick("選擇量盾 PQC 加密封裝 JSON", key=True)
        if not source: return
        private = self.pqc_pick("選擇收件者 kem.private.pem", private=True)
        if not private: return
        password = self.pqc_password()
        if password is None: return
        original = self.pqc_pick("選擇原始檔，與還原內容逐位元組比對") if compare else None
        if compare and not original: return
        target = self.ask_output("量盾_PQC還原檔", ".dat")
        if not target: return
        def work():
            receipt = pqc.restore_file(source, target, private, password, original=original)
            receipt["_message"] = "還原內容已另存：" + str(target)
            return receipt
        self.pqc_job(work, "PQC 遷移驗收" if compare else "PQC 檔案還原")

    def pqc_sign(self):
        source = self.pqc_pick("選擇要以 ML-DSA 簽章的本機檔案")
        if not source: return
        private = self.pqc_pick("選擇簽章者 sign.private.pem", private=True)
        if not private: return
        password = self.pqc_password()
        if password is None: return
        target = self.ask_output("量盾_MLDSA簽章")
        if not target: return
        def work():
            receipt = pqc.sign_file(source, target, private, password)
            receipt["_message"] = "簽章另存：" + str(target)
            return receipt
        self.pqc_job(work, "ML-DSA 檔案簽章")

    def pqc_verify(self):
        source = self.pqc_pick("選擇待驗證的原始檔案")
        if not source: return
        signature = self.pqc_pick("選擇量盾 ML-DSA 簽章 JSON", key=True)
        if not signature: return
        public = self.pqc_public("選擇獨立取得的 sign.public.json", "ML-DSA-65")
        if public: self.pqc_job(lambda: pqc.verify_file(source, signature, public), "ML-DSA 簽章驗證")

    def pqc_export(self):
        target = self.ask_output("量盾_PQC能力與遷移驗收")
        if not target: return
        try:
            data = {"schema": "liangdun.pqc.assessment/1", "program_capability": self.pqc_capability or {"result": "not_run"},
                    "file_operations": self.workspace.pqc_operations, "device_communications_migration": "not_assessed_in_offline_file_phase",
                    "scope": "actual local cryptographic operations, not whole-device readiness"}
            from .model import save_json
            save_json(target, data); self.status.set("PQC 能力與檔案遷移驗收已另存")
        except Exception as exc: self.error(exc)
