"""Build-time native/frozen acceptance on generated non-firmware fixtures only."""
import hashlib
import json
import os
import socket
import sys
import tempfile
import traceback
import zipfile
from pathlib import Path


def main():
    output = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
    result = {"ui_version": "1.0.0-preview.2", "platform": sys.platform,
              "frozen": bool(getattr(sys, "frozen", False)), "checks": [], "status": "running"}
    def check(name, condition):
        if not condition: raise AssertionError(name)
        result["checks"].append({"name": name, "status": "PASS"})
    def no_network(*args, **kwargs):
        raise AssertionError("Desktop smoke unexpectedly attempted a network connection")
    # Application-level connection calls are denied in this acceptance run.
    socket.create_connection = no_network
    socket.socket.connect = no_network
    try:
        from desktop import model as m
        from desktop.app import App
        import tkinter as tk
        root = tk.Tk(); app = App(root); root.update()
        check("native_window_created", root.winfo_exists() and root.winfo_width() >= 940)
        result["window_geometry"] = root.geometry()
        result["screen_size"] = [root.winfo_screenwidth(), root.winfo_screenheight()]
        check("original_pqc_art_loaded", bool(app.images))
        app.load_demo(); root.update(); check("native_cards_table", len(app.table.get_children()) == 2)
        for page in ("overview", "analysis", "cards", "reports", "export", "settings"):
            app.show(page); root.update()
            check("native_page_" + page, bool(app.content.winfo_children()))
        app.show("overview"); root.update()
        # Optional actual native screenshot of the generated-data overview.
        try:
            from PIL import ImageGrab
            bounds = (root.winfo_rootx(), root.winfo_rooty(), root.winfo_rootx() + root.winfo_width(), root.winfo_rooty() + root.winfo_height())
            ImageGrab.grab(bbox=bounds).save(output / "desktop-native.png")
            result["screenshot"] = "desktop-native.png"
        except Exception as exc:
            result["screenshot_unavailable"] = str(exc)
        with tempfile.TemporaryDirectory(prefix="liangdun-native-acceptance-") as temp:
            folder = Path(temp)
            firmware = folder / "synthetic_fixture.zip"
            with zipfile.ZipFile(firmware, "w") as z:
                z.writestr("notes.txt", "Synthetic test bytes only; ML-KEM not proof of use.")
            observation = m.run_offline_analysis(firmware, "SYNTHETIC-001", "GENERATED-FIXTURE", "1")
            worker = observation["observations"][0]["worker_execution"]
            result["worker_execution"] = worker
            check("frozen_worker_completed", worker["status"] == "completed")
            check("worker_os_limits_applied", worker["os_limits_applied"] is True)
            check("input_hash_matches", observation["observations"][0]["file_sha256"] == hashlib.sha256(firmware.read_bytes()).hexdigest())
            check("readiness_remains_unknown", observation["overall_pqc_readiness"] == "unknown")
            path = folder / "report.json"; m.save_json(path, observation)
            app.workspace.add_report(path)
            check("produced_report_imported", len(app.workspace.reports) == 1)
            from ot_pqc.pack import build_pack
            from ot_pqc.cbom import export_cbom
            pack = build_pack([path]); cbom = export_cbom(pack, "a" * 64)
            check("partial_cbom_export", cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.7")
            backup = folder / "workspace.json"; app.workspace.save(backup)
            restored = m.Workspace(); restored.load(backup)
            check("workspace_roundtrip", len(restored.cards) == 2 and len(restored.reports) == 1)
        app.workspace.dirty = False
        root.destroy()
        result["status"] = "PASS"
        result["connection_calls_denied_during_test"] = True
        return_code = 0
    except Exception:
        result["status"] = "FAIL"
        result["error"] = traceback.format_exc()
        return_code = 1
    (output / "desktop-acceptance.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
