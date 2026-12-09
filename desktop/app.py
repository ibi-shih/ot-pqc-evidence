"""Native Tk desktop workbench. No browser, HTTP server, or remote service."""
from __future__ import annotations

import copy
import json
import queue
import threading
import uuid
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import model as m
from ot_pqc.scanner import ProbeError
from .pqc_panel import PQCPanel
from .device_panel import DevicePanel
from .bulletin_editor import BulletinEditor
from . import vendor_check as vc

NAVY = "#161616"
BLUE = "#0f62fe"
BG = "#f4f4f4"
INK = "#161616"
MUTED = "#525252"
LINE = "#e0e0e0"
ASSETS = Path(__file__).parent / "assets"
FONT = "Microsoft JhengHei UI"


class App(PQCPanel, DevicePanel, BulletinEditor):
    def __init__(self, root, *, startup_selftest=True):
        self.root = root
        self.workspace = m.Workspace()
        self.page = "overview"
        self.busy = False
        self.events = queue.Queue()
        self.source_paths = {}
        self.pqc_capability = None
        self.pqc_last_message = ""
        self.search = tk.StringVar()
        self.search.trace_add("write", lambda *_: self.refresh_table())
        self.root.title("量盾 1.0｜離線 PQC 證據工作台")
        width = min(1280, max(940, self.root.winfo_screenwidth() - 40))
        height = min(880, max(580, self.root.winfo_screenheight() - 140))
        self.root.geometry(f"{width}x{height}+10+10")
        self.root.minsize(940, 580)
        self.root.configure(bg=BG)
        self.root.option_add("*Font", (FONT, 10))
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.images = {}
        self.setup_style()
        self.setup_shell()
        self.root.bind("<Control-s>", lambda _: self.save_workspace())
        self.root.bind("<Control-o>", lambda _: self.open_workspace())
        self.root.bind("<Escape>", lambda _: self.root.focus_set())
        self.show("overview")
        self.root.after(100, self.poll)
        if startup_selftest:
            self.root.after(300, self.pqc_startup_test)

    def setup_style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Treeview", font=(FONT, 10), rowheight=38, background="white", fieldbackground="white", borderwidth=0)
        style.configure("Treeview.Heading", font=(FONT, 10, "bold"), background="#e0e0e0", foreground=INK, padding=10, relief="flat")
        style.map("Treeview", background=[("selected", "#d0e2ff")], foreground=[("selected", INK)])
        style.configure("TEntry", padding=8, font=(FONT, 10))
        style.configure("TCombobox", padding=7, font=(FONT, 10))
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(18, 10), font=(FONT, 10))
        style.configure("Horizontal.TProgressbar", troughcolor="#e0e0e0", background=BLUE, borderwidth=0)

    def label(self, parent, text, size=11, color=INK, bold=False, bg=None, **kwargs):
        return tk.Label(parent, text=text, font=(FONT, size, "bold" if bold else "normal"),
                        fg=color, bg=bg or parent.cget("bg"), anchor="w", justify="left", **kwargs)

    def button(self, parent, text, command, primary=False, **kwargs):
        return tk.Button(parent, text=text, command=command, bg=BLUE if primary else "white",
                         fg="white" if primary else INK, activebackground="#0043ce" if primary else "#e8e8e8",
                         activeforeground="white" if primary else INK, relief="flat", bd=0,
                         font=(FONT, 10), padx=17, pady=10, cursor="hand2", takefocus=True,
                         highlightthickness=1, highlightbackground=BLUE if primary else LINE,
                         highlightcolor=BLUE, **kwargs)

    def setup_shell(self):
        bar = tk.Frame(self.root, bg=NAVY, height=58)
        bar.pack(fill="x"); bar.pack_propagate(False)
        self.label(bar, "量盾", 19, "white", True).pack(side="left", padx=(24, 13))
        self.label(bar, "LIANGDUN  /  PQC EVIDENCE", 10, "#c6c6c6").pack(side="left")
        self.label(bar, "本機離線  ·  桌面版 1.0", 10, "#c6c6c6").pack(side="right", padx=25)
        body = tk.Frame(self.root, bg=BG); body.pack(fill="both", expand=True)
        self.sidebar = tk.Frame(body, bg="#262626", width=214)
        self.sidebar.pack(side="left", fill="y"); self.sidebar.pack_propagate(False)
        art = tk.Frame(self.sidebar, bg="#262626", height=145); art.pack(fill="x"); art.pack_propagate(False)
        self.load_art(art, 110, dark=True)
        self.label(self.sidebar, "分析工作區", 10, "#8d8d8d").pack(anchor="w", padx=21, pady=(3, 12))
        names = [("overview", "工作總覽"), ("analysis", "新增離線分析"), ("cards", "設備證據卡"),
                 ("pqc", "PQC 核心與遷移"),
                 ("reports", "報告與版本比較"), ("export", "交付與匯出"), ("settings", "設定與說明")]
        self.nav = {}
        for key, label in names:
            b = tk.Button(self.sidebar, text="   " + label, anchor="w", command=lambda k=key: self.show(k),
                          font=(FONT, 11), bg="#262626", fg="#c6c6c6", activebackground="#393939",
                          activeforeground="white", relief="flat", bd=0, padx=13, pady=10,
                          takefocus=True, highlightthickness=1, highlightbackground="#262626", highlightcolor="#78a9ff")
            b.pack(fill="x"); self.nav[key] = b
        bottom = tk.Frame(self.sidebar, bg="#262626"); bottom.pack(side="bottom", fill="x", padx=20, pady=22)
        self.pqc_sidebar = self.label(bottom, "●  PQC 核心待自測", 10, "#f1c21b")
        self.pqc_sidebar.pack(anchor="w")
        self.label(bottom, "引擎基準 0.9.03\n資料與報告保存在本機", 9, "#a8a8a8").pack(anchor="w", pady=(9, 0))
        right = tk.Frame(body, bg=BG); right.pack(side="left", fill="both", expand=True)
        strip = tk.Frame(right, bg="white", height=54); strip.pack(fill="x"); strip.pack_propagate(False)
        self.breadcrumb = self.label(strip, "工作總覽", 10, MUTED); self.breadcrumb.pack(side="left", padx=26)
        self.status = tk.StringVar(value="就緒 · 未載入私人資料")
        tk.Label(strip, textvariable=self.status, font=(FONT, 9), fg=MUTED, bg="white").pack(side="right", padx=23)
        viewport = tk.Frame(right, bg=BG); viewport.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(viewport, bg=BG, highlightthickness=0)
        vertical = ttk.Scrollbar(viewport, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=vertical.set)
        vertical.pack(side="right", fill="y"); self.canvas.pack(side="left", fill="both", expand=True)
        self.content = tk.Frame(self.canvas, bg=BG)
        self.content_window = self.canvas.create_window(25, 22, window=self.content, anchor="nw")
        self.content.bind("<Configure>", self.fit_content)
        self.canvas.bind("<Configure>", self.fit_content)
        self.root.bind_all("<MouseWheel>", self.scroll_content, add=True)
        self.foot = self.label(right, "本機處理 · 關閉前請保存工作區  |  證據與未知項分開記錄", 9, MUTED)
        self.foot.pack(fill="x", padx=25, pady=(0, 12))
        menu = tk.Menu(self.root)
        file_menu = tk.Menu(menu, tearoff=0)
        file_menu.add_command(label="開啟工作區…  Ctrl+O", command=self.open_workspace)
        file_menu.add_command(label="另存工作區…  Ctrl+S", command=self.save_workspace)
        file_menu.add_separator(); file_menu.add_command(label="離開", command=self.close)
        menu.add_cascade(label="檔案", menu=file_menu)
        self.root.config(menu=menu)

    def fit_content(self, event=None):
        width = max(600, self.canvas.winfo_width() - 50)
        height = max(self.content.winfo_reqheight(), self.canvas.winfo_height() - 44)
        self.canvas.itemconfigure(self.content_window, width=width, height=height)
        self.canvas.configure(scrollregion=(0, 0, width + 50, height + 44))

    def scroll_content(self, event):
        if event.widget.winfo_toplevel() == self.root and event.widget.winfo_class() not in ("Text", "Treeview"):
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")

    def load_art(self, parent, size, dark=False):
        path = ASSETS / "quantum-shield.png"
        if path.exists():
            try:
                image = tk.PhotoImage(file=str(path))
                image = image.subsample(max(1, (image.width() + size - 1) // size))
                self.images[str(size)] = image
                tk.Label(parent, image=image, bg=parent.cget("bg")).pack(expand=True, pady=5)
                self.root.iconphoto(True, image)
                return
            except tk.TclError:
                pass
        self.label(parent, "量盾\nPQC", 20 if dark else 34, "#35d0d6", True).pack(expand=True)

    def show(self, page):
        self.page = page
        for widget in self.content.winfo_children(): widget.destroy()
        self.table = None
        for key, b in self.nav.items():
            b.configure(bg="#393939" if key == page else "#262626", fg="white" if key == page else "#c6c6c6")
        names = {"overview": "工作總覽", "analysis": "新增離線分析", "cards": "設備證據卡",
                 "pqc": "PQC 核心與遷移",
                 "reports": "報告與版本比較", "export": "交付與匯出", "settings": "設定與說明"}
        self.breadcrumb.configure(text="本機工作區  /  " + names[page])
        getattr(self, "page_" + page)()
        self.root.update_idletasks()
        self.fit_content()
        self.canvas.yview_moveto(0)

    def heading(self, title, description):
        self.label(self.content, "PQC EVIDENCE WORKBENCH", 9, BLUE, True).pack(anchor="w")
        self.label(self.content, title, 24, INK, True).pack(anchor="w", pady=(6, 4))
        self.label(self.content, description, 10, MUTED, wraplength=max(500, min(880, self.root.winfo_width()-310))).pack(anchor="w", pady=(0, 20))

    def panel(self, parent=None):
        return tk.Frame(parent or self.content, bg="white", highlightbackground=LINE, highlightthickness=1)

    def page_overview(self):
        self.heading("從檔案開始，讓判斷有據可查。", "選取本機韌體與文件，以離線分析、證據卡與人工覆核，整理設備的 PQC 升級線索。")
        if self.pqc_capability:
            passed = self.pqc_capability.get("result") == "passed"
            self.label(self.content, "PQC 核心自測通過：ML-KEM-768／ML-DSA-65／HPKE 檔案保護" if passed else "PQC 核心自測未通過，請查看驗收紀錄",
                       11, "#198038" if passed else "#a2191f", True, wraplength=670).pack(anchor="w", pady=(0, 14))
        hero = tk.Frame(self.content, bg="#102a43"); hero.pack(fill="x", pady=(0, 18))
        art = tk.Frame(hero, bg="#102a43", width=175, height=170); art.pack(side="right", padx=25); art.pack_propagate(False)
        self.load_art(art, 145)
        hero_text = tk.Frame(hero, bg="#102a43"); hero_text.pack(side="left", fill="both", expand=True, padx=24, pady=24)
        self.label(hero_text, "一台電腦，一個量盾。", 19, "white", True).pack(anchor="w")
        self.label(hero_text, "本機分析 · 本機保存 · 完整圖形操作", 11, "#b9d7f4").pack(anchor="w", pady=(7, 15))
        self.button(hero_text, "開始離線分析", lambda: self.show("analysis"), True).pack(anchor="w")
        stats = tk.Frame(self.content, bg=BG); stats.pack(fill="x", pady=(0, 18))
        values = [("設備證據卡", len(self.workspace.cards)), ("匯入／產生報告", len(self.workspace.reports)),
                  ("待補證據", sum(len(m.pending(c)) for c in self.workspace.cards)),
                  ("授權去識別案例", sum(c["kind"] == "real_deidentified" for c in self.workspace.cards))]
        for i, (title, value) in enumerate(values):
            stats.columnconfigure(i, weight=1)
            p = self.panel(stats); p.grid(row=0, column=i, sticky="nsew", padx=(0 if i==0 else 6, 0 if i==3 else 6))
            self.label(p, title, 10, MUTED).pack(anchor="w", padx=16, pady=(14, 4))
            self.label(p, str(value), 26, INK).pack(anchor="w", padx=16, pady=(0, 13))
        p = self.panel(); p.pack(fill="both", expand=True)
        self.label(p, "由來源到交付，保留每個未知。", 14, INK, True).pack(anchor="w", padx=20, pady=(17, 10))
        for title, text in [("分析本機檔案", "選擇授權取得的韌體或憑證，由隔離 worker 執行有界解析。"),
                            ("連結設備與原廠資料", "分開紀錄已裝版本、原廠公告、介面用途與升級限制。"),
                            ("覆核及交付", "未知、不符與實測證據各自保留，匯出報告與部分 CBOM。")]:
            row = tk.Frame(p, bg="white"); row.pack(fill="x", padx=20, pady=8)
            self.label(row, title, 11, BLUE, True, width=20).pack(side="left")
            self.label(row, text, 10, MUTED, wraplength=max(320, min(580, self.root.winfo_width()-550))).pack(side="left", fill="x", expand=True)
        if not self.workspace.cards:
            self.button(p, "載入兩張合成示範卡", self.load_demo).pack(anchor="w", padx=20, pady=(10, 17))

    def entry(self, parent, title, value="", width=40):
        frame = tk.Frame(parent, bg=parent.cget("bg")); frame.pack(fill="x", pady=6)
        self.label(frame, title, 10, MUTED, width=18).pack(side="left")
        var = tk.StringVar(value=value)
        entry = ttk.Entry(frame, textvariable=var, width=width); entry.pack(side="left", fill="x", expand=True)
        return var

    def page_analysis(self):
        self.heading("新增離線分析", "圖形操作已接入分析引擎。選擇本機檔案；不執行韌體、不連線設備。")
        p = self.panel(); p.pack(fill="x")
        inside = tk.Frame(p, bg="white"); inside.pack(fill="x", padx=21, pady=17)
        self.analysis_vars = {}
        kindrow = tk.Frame(inside, bg="white"); kindrow.pack(fill="x", pady=(0, 10))
        self.label(kindrow, "分析類型", 10, MUTED, width=18).pack(side="left")
        self.analysis_kind = tk.StringVar(value="韌體／更新包")
        ttk.Combobox(kindrow, textvariable=self.analysis_kind, values=["韌體／更新包", "本機憑證 PEM／DER"], state="readonly").pack(side="left", fill="x", expand=True)
        fileline = tk.Frame(inside, bg="white"); fileline.pack(fill="x", pady=6)
        self.label(fileline, "本機輸入檔案", 10, MUTED, width=18).pack(side="left")
        self.analysis_path = tk.StringVar()
        ttk.Entry(fileline, textvariable=self.analysis_path).pack(side="left", fill="x", expand=True)
        self.button(fileline, "選擇檔案…", self.choose_analysis).pack(side="left", padx=(8, 0))
        for key, label in [("alias", "匿名設備代碼 *"), ("model", "型號標籤 *"), ("version", "版本標籤 *"),
                           ("source", "來源 HTTPS（選填）"), ("expected", "預期 SHA-256（選填）"), ("member", "指定內層 ZIP（選填）")]:
            self.analysis_vars[key] = self.entry(inside, label)
        self.label(inside, "型號及版本由操作員提供；更新包不代表實機已安裝。\n來源網址只記錄、不抓取；預期雜湊須另由可信來源取得。", 9, MUTED).pack(anchor="w", pady=(12, 4))
        controls = tk.Frame(self.content, bg=BG); controls.pack(fill="x", pady=16)
        self.run_button = self.button(controls, "執行分析並另存報告", self.start_analysis, True,
                                      state="disabled" if self.busy else "normal")
        self.run_button.pack(side="left")
        self.progress = ttk.Progressbar(controls, mode="indeterminate", length=235)
        self.progress.pack(side="left", padx=18)
        if self.busy: self.progress.start(12)
        p = self.panel(); p.pack(fill="both", expand=True)
        self.label(p, "執行狀態", 13, INK, True).pack(anchor="w", padx=18, pady=(14, 7))
        self.analysis_log = tk.Text(p, height=7, bg="white", fg=MUTED, relief="flat", font=(FONT, 10), wrap="word")
        self.analysis_log.pack(fill="both", expand=True, padx=17, pady=(0, 14))
        self.analysis_log.insert("end", "就緒。分析時保留 UI 回應，進度條表示作業進行中，不虛構完成百分比。\n解析超限或失敗會保留可得的部分證據與狀態。")
        self.analysis_log.configure(state="disabled")

    def choose_analysis(self):
        value = filedialog.askopenfilename(parent=self.root, title="選擇授權取得的本機檔案")
        if value: self.analysis_path.set(value)

    def ask_output(self, stem, ext=".json"):
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        return filedialog.asksaveasfilename(parent=self.root, title="另存新檔（保留既有檔案）",
                initialfile=stem + "_" + stamp + ext, defaultextension=ext,
                filetypes=[(ext.upper().lstrip(".") + " 檔案", "*" + ext)])

    def start_analysis(self):
        if self.busy: return
        values = {k: v.get().strip() for k, v in self.analysis_vars.items()}
        path = Path(self.analysis_path.get().strip())
        try:
            for key in ("alias", "model", "version"):
                m._text(values[key], key, 180, True)
            if not path.is_file(): raise ValueError("請選擇存在的本機輸入檔案")
            output = self.ask_output("量盾_分析報告")
            if not output: return
            from ot_pqc.safe_output import check_new_output
            check_new_output(Path(output))
            if Path(output).resolve() == path.resolve(): raise ValueError("輸出不可覆蓋輸入")
        except (ValueError, OSError, ProbeError) as exc:
            self.error(exc); return
        certificate = self.analysis_kind.get() == "本機憑證 PEM／DER"
        self.busy = True; self.status.set("分析中 · 正在擷取私人快照與執行有界解析")
        self.run_button.configure(state="disabled"); self.progress.start(12)
        def job():
            try:
                result = m.run_offline_analysis(path, values["alias"], values["model"], values["version"],
                    certificate=certificate, source_url=values["source"], expected_sha256=values["expected"], select_member=values["member"])
                m.save_json(output, result)
                self.events.put(("analysis_done", output))
            except Exception as exc:
                self.events.put(("analysis_error", str(exc)))
        threading.Thread(target=job, name="Liangdun-offline-analysis", daemon=False).start()

    def poll(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                self.busy = False
                if kind == "pqc_done":
                    self.pqc_finish(value)
                elif kind == "pqc_error":
                    if value["capability"]:
                        self.pqc_capability = {"result": "failed", "reason": value["message"]}
                        self.pqc_sidebar.configure(text="●  PQC 核心驗收未通過", fg="#fa4d56")
                    else:
                        self.workspace.pqc_operations.append(value['receipt'])
                        self.workspace.pqc_operations = self.workspace.pqc_operations[-100:]
                        self.workspace.dirty = True
                    self.pqc_last_message = value["title"] + "未通過：" + value["message"]
                    self.status.set(value["title"] + "未通過")
                    self.show("pqc")
                    self.error(value["message"])
                elif kind == "analysis_done":
                    try:
                        summary = self.workspace.add_report(value)
                        self.source_paths[summary["id"]] = value
                        self.status.set("分析已結束 · " + summary["coverage"] + " · 報告已保存")
                        self.show("reports")
                        messagebox.showinfo("報告已保存", f"{summary['coverage']}\n\n{value}\n\nPQC 整體狀態仍為未知，請核對覆蓋與 worker 狀態。", parent=self.root)
                    except Exception as exc: self.error(f"報告已寫入 {value}，但摘要匯入失敗：{exc}")
                else:
                    self.status.set("分析未完成 · " + value[:90]); self.show("analysis"); self.error(value)
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def page_cards(self):
        self.heading("逐設備證據卡與自動核對", "匯入公告與現場版本清單，逐台核對硬體、版本及升級條件；每項結論保留來源。")
        controls = tk.Frame(self.content, bg=BG); controls.pack(fill="x", pady=(0, 14))
        self.button(controls, "新增設備卡", self.edit_card, True).pack(side="left")
        self.button(controls, "檢視／編輯選取卡", self.edit_selected).pack(side="left", padx=9)
        self.button(controls, "查看自動核對", self.selected_device_check).pack(side="left", padx=(0, 8))
        ttk.Entry(controls, textvariable=self.search, width=16).pack(side="right")
        self.label(controls, "搜尋  ", 10, MUTED).pack(side="right")
        imports = tk.Frame(self.content,bg=BG); imports.pack(fill='x',pady=(0,14))
        for title, command in [('匯入現場 CSV',self.import_inventory),('公告核對包',self.bulletin_manager),
                               ('人工轉錄公告',self.bulletin_editor),('產生格式範本',self.device_templates)]:
            self.button(imports,title,command).pack(side='left',padx=(0,8))
        exports = tk.Frame(self.content,bg=BG); exports.pack(fill='x',pady=(0,14))
        self.button(exports,'匯出逐設備核對',self.export_device_checks).pack(side='left',padx=(0,8))
        self.button(exports,'匯出交付包 ZIP',self.export_delivery_bundle).pack(side='left')
        self.make_table([("alias", "設備代碼", 155), ("model", "型號／硬體", 145), ("installed", "現場版本", 100),
                         ("check", "公告與版本核對", 265), ("protocol", "介面", 145),
                         ("purpose", "評估用途", 140), ("kind", "資料類型", 110), ("pending", "待查項目", 240)])
        self.table.bind("<Double-1>", lambda _: self.edit_selected())
        self.refresh_table()

    def make_table(self, columns):
        container = self.panel(); container.pack(fill="both", expand=True)
        self.table = ttk.Treeview(container, columns=[c[0] for c in columns], show="headings", selectmode="browse")
        for key, title, width in columns:
            self.table.heading(key, text=title); self.table.column(key, width=width, minwidth=90)
        sy = ttk.Scrollbar(container, orient="vertical", command=self.table.yview)
        sx = ttk.Scrollbar(container, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        sy.pack(side="right", fill="y"); sx.pack(side="bottom", fill="x"); self.table.pack(fill="both", expand=True)

    def refresh_table(self):
        if not getattr(self, "table", None) or not self.table.winfo_exists(): return
        self.table.delete(*self.table.get_children())
        q = self.search.get().lower()
        if self.page == "cards":
            for c in self.workspace.cards:
                if q and q not in " ".join([c["alias"], c["model"], c["vendor"], c["protocol"]]).lower(): continue
                outcome = vc.check_card(c,self.workspace.vendor_bulletins)
                self.table.insert("", "end", iid=c["id"], values=(c["alias"], c["model"]+' / '+(c['hardware'] or '待補'),c['installed'] or '待補',outcome['label'],c["protocol"],
                    m.PURPOSES[c["purpose"]], "合成示範" if c["kind"] == "synthetic" else "授權去識別", "／".join(m.pending(c)) or "覆核欄已填"))
        elif self.page == "reports":
            for r in self.workspace.reports:
                self.table.insert("", "end", iid=r["id"], values=(r["filename"], r["alias"], r["type"], r["coverage"], r["sha256"][:16] + "…"))

    def edit_selected(self):
        selected = self.table.selection() if self.table else ()
        if not selected:
            messagebox.showinfo("選取設備卡", "請先選取一張設備卡。", parent=self.root); return
        card = next(c for c in self.workspace.cards if c["id"] == selected[0])
        self.edit_card(card)

    def edit_card(self, original=None):
        dialog = tk.Toplevel(self.root); dialog.title("設備證據卡" if original else "新增設備證據卡")
        dialog.geometry(f"880x{max(580, min(760, self.root.winfo_screenheight()-140))}")
        dialog.minsize(760, 580); dialog.configure(bg=BG); dialog.transient(self.root); dialog.grab_set()
        self.label(dialog, "設備證據卡  /  來源、用途與覆核分開記錄", 15, INK, True).pack(anchor="w", padx=22, pady=18)
        book = ttk.Notebook(dialog); book.pack(fill="both", expand=True, padx=20)
        info = tk.Frame(book, bg="white"); stages = tk.Frame(book, bg="white"); history = tk.Frame(book, bg="white")
        book.add(info, text="設備與來源"); book.add(stages, text="六組證據"); book.add(history, text="最近修訂")
        candidate = copy.deepcopy(original) if original else None
        editor = tk.Canvas(info, bg="white", highlightthickness=0)
        editor_scroll = ttk.Scrollbar(info, orient="vertical", command=editor.yview)
        editor.configure(yscrollcommand=editor_scroll.set)
        editor_scroll.pack(side="right", fill="y"); editor.pack(side="left", fill="both", expand=True)
        vals = {}; form = tk.Frame(editor, bg="white")
        form_window = editor.create_window(18, 14, window=form, anchor="nw")
        form.bind("<Configure>", lambda _: editor.configure(scrollregion=editor.bbox("all")))
        editor.bind("<Configure>", lambda ev: editor.itemconfigure(form_window, width=max(620, ev.width-36)))
        definitions = [("alias", "匿名設備代碼 *"), ("vendor", "廠牌 *"), ("model", "精確型號 *"),
                       ("hardware", "硬體版次"), ("installed", "實際已裝版本"), ("protocol", "指定介面 *"),
                       ("owner", "追查負責人"), ("due", "追查日 YYYY-MM-DD"), ("source_title", "原廠文件標題"),
                       ("source_url", "原廠 HTTPS 網址"), ("scope", "原文定位／適用限制"), ("rollback", "升級／回復條件"), ("note", "備註")]
        for key, label in definitions:
            vals[key] = self.entry(form, label, original.get(key, "") if original else "")
        combos = tk.Frame(form, bg="white"); combos.pack(fill="x", pady=8)
        purpose = tk.StringVar(value=m.PURPOSES[original["purpose"]] if original else list(m.PURPOSES.values())[0])
        kind = tk.StringVar(value="授權去識別" if original and original["kind"] == "real_deidentified" else "合成示範")
        self.label(combos, "評估用途  ", 10, MUTED).pack(side="left")
        ttk.Combobox(combos, textvariable=purpose, values=list(m.PURPOSES.values()), state="readonly", width=23).pack(side="left")
        self.label(combos, "   資料類型  ", 10, MUTED).pack(side="left")
        ttk.Combobox(combos, textvariable=kind, values=["合成示範", "授權去識別"], state="readonly", width=16).pack(side="left")
        self.label(stages, "先儲存設備卡，再逐項填寫來源與證據。核心設備或來源變更後，六組狀態會重設待覆核。", 10, MUTED, wraplength=780).pack(anchor="w", padx=18, pady=18)
        stage_labels = {}
        for key, label in m.STAGES.items():
            row = tk.Frame(stages, bg="white"); row.pack(fill="x", padx=18, pady=8)
            self.label(row, label, 11, INK, True, width=16).pack(side="left")
            text = m.STATES[original["stages"][key]["status"]] if original else "未知"
            stage_labels[key] = self.label(row, text, 11, MUTED); stage_labels[key].pack(side="left")
            self.button(row, "填寫證據", lambda k=key: self.stage_dialog(dialog, original, k, stage_labels[k]) if original else messagebox.showinfo("先建立設備卡", "請先儲存設備資料，再填寫證據。", parent=dialog)).pack(side="right")
        history_text = tk.Text(history, bg="white", fg=MUTED, font=(FONT, 10), wrap="word", relief="flat")
        history_text.pack(fill="both", expand=True, padx=18, pady=18)
        history_text.insert("end", "最近 30 筆操作員修訂紀錄，非不可變稽核或數位簽章。\n\n")
        for row in reversed(original["history"] if original else []):
            history_text.insert("end", row["at"] + "\n" + row["summary"] + "\n前值：" + row["previous"] + "\n\n")
        history_text.configure(state="disabled")
        buttons = tk.Frame(dialog, bg=BG); buttons.pack(fill="x", padx=20, pady=15)
        def save():
            try:
                values = {k: var.get().strip() for k, var in vals.items()}
                values.update(purpose=next(k for k, v in m.PURPOSES.items() if v == purpose.get()),
                              kind="synthetic" if kind.get() == "合成示範" else "real_deidentified")
                fresh = m.new_card(**values)
                if original:
                    fresh.update(id=original["id"], stages=copy.deepcopy(original["stages"]), history=copy.deepcopy(original["history"]),
                                 field_evidence=copy.deepcopy(original.get('field_evidence',{})), conditions=copy.deepcopy(original.get('conditions',{})))
                    if any(c["id"] != original["id"] and (c["alias"], c["protocol"], c["purpose"]) == (fresh["alias"], fresh["protocol"], fresh["purpose"]) for c in self.workspace.cards):
                        raise ValueError("相同設備、介面與用途已存在")
                    replacement = m.update_card(original, fresh)
                    original.clear(); original.update(replacement); self.workspace.dirty = True
                else: self.workspace.add_card(fresh)
                dialog.destroy(); self.show("cards"); self.status.set("證據卡已記錄，尚未保存工作區檔案")
            except (ValueError, OSError, ProbeError) as exc: self.error(exc, dialog)
        self.button(buttons, "確認儲存卡片", save, True).pack(side="right")
        self.button(buttons, "關閉", dialog.destroy).pack(side="right", padx=10)

    def stage_dialog(self, parent, card, key, status_label):
        child = tk.Toplevel(parent); child.title("填寫" + m.STAGES[key]); child.geometry("650x530")
        child.configure(bg="white"); child.transient(parent); child.grab_set()
        panel = tk.Frame(child, bg="white"); panel.pack(fill="both", expand=True, padx=23, pady=23)
        self.label(panel, m.STAGES[key], 17, INK, True).pack(anchor="w", pady=(0, 15))
        row = tk.Frame(panel, bg="white"); row.pack(fill="x", pady=6)
        self.label(row, "證據狀態", 10, MUTED, width=18).pack(side="left")
        state = tk.StringVar(value=m.STATES[card["stages"][key]["status"]])
        ttk.Combobox(row, textvariable=state, values=list(m.STATES.values()), state="readonly").pack(side="left", fill="x", expand=True)
        vals = {k: self.entry(panel, label, card["stages"][key][k]) for k, label in
                [("ref", "來源代碼／原文定位"), ("date", "日期 YYYY-MM-DD"), ("reviewer", "填寫／覆核者") ]}
        self.label(panel, "方法、結果、限制或不適用理由", 10, MUTED).pack(anchor="w", pady=(12, 6))
        note = tk.Text(panel, height=6, wrap="word", font=(FONT, 10), relief="solid", bd=1)
        note.insert("end", card["stages"][key]["note"]); note.pack(fill="both", expand=True)
        def save():
            try:
                value = {k: v.get().strip() for k, v in vals.items()}
                value.update(status=next(k for k, v in m.STATES.items() if v == state.get()), note=note.get("1.0", "end-1c").strip())
                m.save_stage(card, key, value); self.workspace.dirty = True
                status_label.configure(text=m.STATES[value["status"]]); child.destroy(); parent.grab_set()
            except ValueError as exc: self.error(exc, child)
        self.button(panel, "確認紀錄", save, True).pack(anchor="e", pady=(15, 0))

    def page_reports(self):
        self.heading("報告與版本比較", "查看本機分析結果，匯入既有報告，或比較相同資產的兩個版本。")
        controls = tk.Frame(self.content, bg=BG); controls.pack(fill="x", pady=(0, 14))
        self.button(controls, "匯入 JSON 報告", self.import_reports, True).pack(side="left")
        self.button(controls, "查看摘要", self.report_detail).pack(side="left", padx=8)
        self.button(controls, "建立證據包", self.build_pack).pack(side="left", padx=(0, 8))
        self.button(controls, "比較兩版報告", self.compare).pack(side="left")
        self.make_table([("filename", "報告檔名", 240), ("alias", "設備代碼", 155), ("type", "類型", 130),
                         ("coverage", "覆蓋狀態", 110), ("hash", "SHA-256", 180)])
        self.table.bind("<Double-1>", lambda _: self.report_detail()); self.refresh_table()
        self.label(self.content, "部分解析仍是部分證據；報告指紋不驗證原廠身分或設備就緒。", 9, MUTED).pack(anchor="w", pady=(12, 0))

    def import_reports(self):
        paths = filedialog.askopenfilenames(parent=self.root, title="選擇量盾 JSON 報告", filetypes=[("JSON", "*.json")])
        for path in paths:
            try:
                summary = self.workspace.add_report(path); self.source_paths[summary["id"]] = path
            except (ValueError, OSError, ProbeError, TypeError, KeyError) as exc: self.error(f"{Path(path).name}：{exc}")
        self.show("reports")

    def report_detail(self):
        selected = self.table.selection() if self.table else ()
        if not selected: return
        row = next(r for r in self.workspace.reports if r["id"] == selected[0])
        win = tk.Toplevel(self.root); win.title("報告摘要"); win.geometry("760x500"); win.transient(self.root)
        text = tk.Text(win, wrap="word", font=(FONT, 10), padx=20, pady=20)
        text.pack(fill="both", expand=True); text.insert("end", json.dumps(row, ensure_ascii=False, indent=2)); text.configure(state="disabled")

    def compare(self):
        from ot_pqc.compare import compare_firmware_reports
        before = filedialog.askopenfilename(parent=self.root, title="選擇前一版韌體報告", filetypes=[("JSON", "*.json")])
        if not before: return
        after = filedialog.askopenfilename(parent=self.root, title="選擇後一版韌體報告", filetypes=[("JSON", "*.json")])
        if not after: return
        output = self.ask_output("量盾_版本觀察比較")
        if not output: return
        try:
            result = compare_firmware_reports(Path(before), Path(after)); m.save_json(output, result)
            self.workspace.add_report(output); self.show("reports"); self.status.set("比較結果已另存；不是升級安全判定")
        except (ValueError, OSError, ProbeError) as exc: self.error(exc)

    def build_pack(self):
        from ot_pqc.pack import build_pack
        paths = filedialog.askopenfilenames(parent=self.root, title="選擇同一資產與版本的 v0.1 觀察報告", filetypes=[("JSON", "*.json")])
        if not paths: return
        output = self.ask_output("量盾_單資產證據包")
        if not output: return
        try:
            result = build_pack([Path(p) for p in paths]); m.save_json(output, result)
            self.workspace.add_report(output); self.show("reports"); self.status.set("證據包已保存，可接續匯出部分 CBOM")
        except (ValueError, OSError, ProbeError) as exc: self.error(exc)

    def page_export(self):
        self.heading("交付與匯出", "由本機產生報告、缺件總表與部分 CBOM，保留來源及未知。")
        self.real_only = tk.BooleanVar(value=False)
        tk.Checkbutton(self.content, text="證據卡文件與 CSV 僅含授權去識別案例", variable=self.real_only, bg=BG, fg=INK, font=(FONT, 10)).pack(anchor="w", pady=(0, 15))
        for title, description, label, command in [
            ("多設備核對交付包", "一次匯出可讀報告、Excel CSV、六組證據、相關公告原文與雜湊清單。", "匯出交付包 ZIP", self.export_delivery_bundle),
            ("設備證據卡", "匯出設備、用途、原廠來源與六組證據狀態。", "匯出 Markdown", self.export_markdown),
            ("缺件與追查總表", "Excel 可開啟的 CSV，列出未知項、責任人與追查日。", "匯出 CSV", self.export_csv),
            ("部分 CycloneDX 1.7 CBOM", "選取現有 v0.2 證據包，使用原分析引擎匯出有限清單。", "匯出部分 CBOM", self.export_cbom),
            ("完整工作區備份", "保存設備卡、最近修訂及報告摘要；不夾帶原始韌體或報告。", "另存 JSON 工作區", self.save_workspace)]:
            p = self.panel(); p.pack(fill="x", pady=(0, 13))
            text = tk.Frame(p, bg="white"); text.pack(side="left", fill="both", expand=True, padx=20, pady=16)
            self.label(text, title, 13, INK, True).pack(anchor="w")
            self.label(text, description, 10, MUTED, wraplength=max(300, min(600, self.root.winfo_width()-540))).pack(anchor="w", pady=(5, 0))
            self.button(p, label, command).pack(side="right", padx=18, pady=15)
        self.label(self.content, "分享前請確認已去識別。人工簽核紀錄不等於經驗證的數位簽章。", 9, MUTED).pack(anchor="w", pady=6)

    def export_markdown(self):
        cards = self.export_scope()
        if not cards: self.error("沒有符合範圍的設備卡"); return
        path = self.ask_output("量盾_設備證據卡", ".md")
        if path:
            try: m.write_new(Path(path), m.export_cards(cards).encode("utf-8")); self.status.set("設備證據卡文件已保存")
            except (ValueError, OSError, ProbeError) as exc: self.error(exc)

    def export_csv(self):
        cards = self.export_scope()
        if not cards: self.error("沒有符合範圍的設備卡"); return
        path = self.ask_output("量盾_缺件總表", ".csv")
        if path:
            try: m.write_new(Path(path), m.export_csv(cards)); self.status.set("CSV 缺件總表已保存")
            except (ValueError, OSError, ProbeError) as exc: self.error(exc)

    def export_scope(self):
        return [c for c in self.workspace.cards if not self.real_only.get() or c["kind"] == "real_deidentified"]

    def export_delivery_bundle(self):
        if self.busy: self.error('請等待目前作業完成。'); return
        from .delivery import build_delivery
        real_only = self.page == 'export' and self.real_only.get()
        target = self.ask_output('量盾_多設備核對交付包', '.zip')
        if not target: return
        try:
            receipt = build_delivery(target,self.workspace,real_only=real_only)
            self.status.set('交付包已保存：'+str(receipt['devices'])+' 台設備；資料待工程覆核')
            messagebox.showinfo('交付包已保存',str(target)+'\n\n包含 report.txt、checks.csv、checks.json、六組證據及相關公告；不包含原始韌體或金鑰。',parent=self.root)
        except Exception as exc: self.error(exc)

    def export_cbom(self):
        from ot_pqc.cbom import load_pack, export_cbom
        path = filedialog.askopenfilename(parent=self.root, title="選擇 v0.2 證據包", filetypes=[("JSON", "*.json")])
        if not path: return
        target = self.ask_output("量盾_部分CBOM")
        if target:
            try:
                pack, digest = load_pack(Path(path)); m.save_json(target, export_cbom(pack, digest)); self.status.set("部分 CBOM 已保存；整體就緒仍為未知")
            except (ValueError, OSError, ProbeError) as exc: self.error(exc)

    def page_settings(self):
        self.heading("設定與說明", "原生桌面應用程式；不需要網站、瀏覽器帳號或外部服務。")
        p = self.panel(); p.pack(fill="both", expand=True)
        for title, text in [
            ("版本", f"桌面 UI {m.UI_VERSION}；分析引擎基準 {m.ENGINE_VERSION}。"),
            ("資料保存", "工作區先保留在記憶體。請用「檔案 → 另存工作區」保存，開啟舊工作區可還原。輸出採另存新檔，不覆寫既有結果。"),
            ("分析能力", "離線韌體／憑證觀察、隔離 worker 資源限制、版本觀察比較、證據整理及部分 CBOM。過程不執行韌體，也不會啟動網路探測。"),
            ("PQC 實作", "ML-KEM-768、ML-DSA-65 與 HPKE 檔案保護可在本機實際驗收。加密、還原認證及原檔比對分別記錄；匯入舊紀錄會標記為未重新執行。"),
            ("逐設備核對", "匯入本機公告核對包與現場 CSV，依精確型號、硬體版次、版本與升級路徑自動比較。規則需人工轉錄覆核；不自動連線設備或下載公告。"),
            ("判讀範圍", "本機檔案的 PQC 作業依實際運算判定。設備通訊仍需核對指定設備、協定、設定與對端；既有韌體觀察不等同整機就緒。"),
            ("PQC 圖案", "量盾原創盾牌、金鑰與量子軌道的品牌識別。不是 IBM 產品、認證標章或設備就緒證明。"),
            ("鍵盤操作", "Tab 移動焦點，Enter 或空白鍵啟動按鈕。Ctrl+S 另存工作區、Ctrl+O 開啟工作區。日期使用 YYYY-MM-DD。")]:
            self.label(p, title, 12, BLUE, True).pack(anchor="w", padx=22, pady=(18, 5))
            self.label(p, text, 10, MUTED, wraplength=max(500, min(850, self.root.winfo_width()-340))).pack(anchor="w", padx=22)
        buttons = tk.Frame(p, bg="white"); buttons.pack(anchor="w", padx=22, pady=24)
        self.button(buttons, "開啟工作區", self.open_workspace).pack(side="left")
        self.button(buttons, "另存工作區", self.save_workspace, True).pack(side="left", padx=12)

    def load_demo(self):
        try:
            for c in m.demo_cards(): self.workspace.add_card(c)
            self.show("cards"); self.status.set("已載入合成示範；沒有真實設備或現場驗收")
        except ValueError as exc: self.error(exc)

    def save_workspace(self):
        path = self.ask_output("量盾_工作區")
        if path:
            try: self.workspace.save(path); self.status.set("工作區已保存於本機")
            except (ValueError, OSError, ProbeError) as exc: self.error(exc)

    def open_workspace(self):
        if self.busy: self.error("請先等待分析完成再開啟其他工作區"); return
        if self.workspace.dirty and not messagebox.askyesno("開啟工作區", "目前有未另存的內容，仍要選取其他工作區嗎？", parent=self.root): return
        path = filedialog.askopenfilename(parent=self.root, title="開啟桌面工作區 JSON", filetypes=[("JSON", "*.json")])
        if path:
            try:
                self.restore_workspace(path)
            except (ValueError, OSError, ProbeError, TypeError, KeyError) as exc: self.error(exc)

    def restore_workspace(self, path):
        self.workspace.load(path)
        self.source_paths = {}
        self.pqc_last_message = ('已載入工作區：'+str(len(self.workspace.pqc_operations))+
                                 ' 筆匯入歷史紀錄，未重新執行。請查看下方作業歷史。')
        self.show('overview'); self.status.set('已還原本機工作區；PQC 歷史未重新執行')

    def error(self, exc, parent=None):
        messagebox.showerror("量盾｜需要處理", str(exc), parent=parent or self.root)

    def close(self):
        if self.busy:
            messagebox.showinfo("分析進行中", "為保留 worker 清理與報告結果，請等待分析結束後再關閉。", parent=self.root); return
        if self.workspace.dirty and not messagebox.askyesno("關閉量盾", "工作區尚未另存。確定關閉並捨棄此工作區的未存修改？\n已另存的分析報告不受影響。", parent=self.root): return
        self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0
