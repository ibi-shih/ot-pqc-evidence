"""Local batch scanner. No network probes or firmware execution."""
import json
import sqlite3
import hashlib
from pathlib import Path
from .firmware import scan_firmware_file
from .scanner import report

def run_batch(root, output, notify=lambda *args: None):
    root, output = Path(root).resolve(), Path(output).resolve()
    if output == root or root in output.parents or output in root.parents:
        raise ValueError("Input and output trees must be separate")
    output.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()
                   and p.resolve().is_relative_to(root)
                   and p.suffix.lower() not in {".pdf", ".txt", ".json", ".docx", ".csv"})
    with sqlite3.connect(output / "research.sqlite3") as db:
        db.execute("CREATE TABLE IF NOT EXISTS scans (source TEXT PRIMARY KEY, status TEXT, report TEXT)")
        for i, path in enumerate(files, 1):
            relative = path.relative_to(root).as_posix()
            key = hashlib.sha256(relative.encode()).hexdigest()
            dest = output / (key + ".json")
            try:
                obs = scan_firmware_file(path)
                result = report("UNCONFIRMED-" + key[:12], "unknown", "unknown", obs)
                result["batch_source"] = relative
                status = "report_created"
            except Exception as exc:
                result = {"batch_source": relative, "status": "error", "error": str(exc)[:1000]}
                status = "error"
            payload = json.dumps(result, ensure_ascii=False, indent=2)
            dest.write_text(payload, encoding="utf-8")
            db.execute("INSERT OR REPLACE INTO scans VALUES (?, ?, ?)", (relative, status, dest.name))
            db.commit()
            notify(i, len(files), relative, status)
    return len(files)
