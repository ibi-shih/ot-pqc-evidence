"""Offline desktop entry point using Python's standard Tk interface."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from threading import Thread
from queue import Queue, Empty
from .batch import run_batch

def main():
    app = tk.Tk()
    app.title("OT-PQC Evidence | v0.9 development")
    app.geometry("900x600")
    app.configure(bg="#101827")
    style = ttk.Style(app)
    style.theme_use("clam")
    style.configure("TFrame", background="#101827")
    style.configure("TLabel", background="#101827", foreground="#e2e8f0")
    style.configure("TButton", padding=8)
    panel = ttk.Frame(app, padding=24)
    panel.pack(fill="both", expand=True)
    ttk.Label(panel, text="OT-PQC Evidence", font=("Segoe UI", 24)).pack(anchor="w")
    ttk.Label(panel, text="本機離線靜態分析 / Offline static analysis").pack(anchor="w")
    source, output = tk.StringVar(), tk.StringVar()
    for label, var in (("韌體資料夾 / Input", source), ("報告資料夾 / Output", output)):
        row = ttk.Frame(panel)
        row.pack(fill="x", pady=8)
        ttk.Label(row, text=label).pack(anchor="w")
        ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="選擇 / Browse", command=lambda v=var: v.set(filedialog.askdirectory() or v.get())).pack(side="right")
    progress = ttk.Progressbar(panel, mode="determinate")
    progress.pack(fill="x", pady=8)
    log = tk.Text(panel, bg="#162235", fg="#e2e8f0", height=15, state="disabled")
    log.pack(fill="both", expand=True)
    events = Queue()
    def append(line):
        log.configure(state="normal")
        log.insert("end", line + "\n")
        log.see("end")
        log.configure(state="disabled")
    def start():
        if not source.get() or not output.get() or not Path(source.get()).is_dir():
            messagebox.showerror("Input", "請選擇有效資料夾")
            return
        src, dst = source.get(), output.get()
        button.configure(state="disabled")
        def work():
            try:
                count = run_batch(src, dst, lambda *args: events.put(("progress", args)))
                events.put(("done", count))
            except Exception as exc:
                events.put(("error", str(exc)))
        Thread(target=work, daemon=True).start()
    def poll():
        try:
            while True:
                kind, data = events.get_nowait()
                if kind == "progress":
                    i, total, name, status = data
                    progress.configure(maximum=max(total, 1), value=i)
                    append(f"{i}/{total} {status}: {name}")
                else:
                    append(f"{kind}: {data}")
                    button.configure(state="normal")
        except Empty:
            pass
        app.after(100, poll)
    button = ttk.Button(panel, text="開始批次掃描 / Scan", command=start)
    button.pack(pady=10)
    app.after(100, poll)
    app.mainloop()

if __name__ == "__main__":
    main()
