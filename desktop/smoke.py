"""Build-time native/frozen acceptance on generated non-firmware fixtures only."""
import hashlib
import json
import os
import socket
import sys
import tempfile
import time
import traceback
import zipfile
from pathlib import Path


def main():
    output = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
    result = {"ui_version": "1.0.0-preview.4", "platform": sys.platform,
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
        from desktop import pqc_core as pqc
        from desktop.app import App
        import tkinter as tk
        root = tk.Tk(); app = App(root, startup_selftest=False); root.update()
        ui_errors = []
        app.error = lambda message: ui_errors.append(str(message))
        def native_job(action, title, *, capability=False):
            app.pqc_job(action, title, capability=capability)
            deadline = time.monotonic() + 30
            while app.busy and time.monotonic() < deadline:
                root.update(); time.sleep(0.01)
            root.update()
            if app.busy or ui_errors: raise AssertionError("Native PQC job failed: " + repr(ui_errors))
            return app.pqc_capability if capability else app.workspace.pqc_operations[-1]
        check("native_window_created", root.winfo_exists() and root.winfo_width() >= 940)
        result["window_geometry"] = root.geometry()
        result["screen_size"] = [root.winfo_screenwidth(), root.winfo_screenheight()]
        check("original_pqc_art_loaded", bool(app.images))
        app.load_demo(); root.update(); check("native_cards_table", len(app.table.get_children()) == 2)
        capability = native_job(pqc.capability_selftest, "PQC 核心能力驗收", capability=True)
        check("frozen_real_pqc_13_cases", capability["result"] == "passed" and len(capability["checks"]) == 13)
        result["pqc_capability"] = capability
        check("native_pqc_capability_status_from_job", "自測通過" in app.pqc_sidebar.cget("text"))
        for page in ("overview", "analysis", "pqc", "cards", "reports", "export", "settings"):
            app.show(page); root.update()
            check("native_page_" + page, bool(app.content.winfo_children()))
        app.show("pqc"); root.update()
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
            from desktop import vendor_check as vc
            templates=vc.template_files(folder)
            bulletin=vc.import_bulletin(templates/'synthetic-rules.json')
            app.workspace.add_bulletin(bulletin)
            app.workspace.merge_inventory(vc.inventory_cards(templates/'synthetic-inventory.csv',kind='synthetic'))
            device=app.workspace.cards[-1]
            check('frozen_vendor_inventory_source_checked',device['field_evidence']['csv_sha256'] != '' and bulletin['source_sha256'] != '')
            initial=vc.check_card(device,app.workspace.vendor_bulletins)
            check('frozen_upgrade_needs_explicit_conditions',initial['status']=='needs_conditions' and initial['upgrade_path']==['1.0','1.5','2.0'])
            app.show('cards'); root.update()
            app.table.selection_set(device['id']); controls=app.selected_device_check(); root.update()
            dialogs=[w for w in root.winfo_children() if isinstance(w,tk.Toplevel)]
            check('native_per_device_result_dialog',len(dialogs)==1 and '逐設備核對' in dialogs[0].title())
            controls['book'].select(1)
            for var in controls['states'].values(): var.set('已確認符合')
            controls['reviewer'].set('synthetic-acceptance')
            controls['save_button'].invoke(); root.update()
            checked=vc.check_card(device,app.workspace.vendor_bulletins)
            check('frozen_upgrade_plan_ready_not_device_certification',checked['status']=='upgrade_plan_ready' and checked['device_pqc_verified'] is False)
            check('native_condition_confirmation_and_result_rendered',checked['label'] in controls['result_widget'].get('1.0','end'))
            check('native_per_device_comparison_table',len(app.table.get_children())==3 and checked['label'] in app.table.item(device['id'],'values'))
            result['device_record_comparison']=checked
            dialogs[0].destroy(); app.bulletin_manager(); root.update()
            managers=[w for w in root.winfo_children() if isinstance(w,tk.Toplevel)]
            check('native_vendor_bulletin_manager',len(managers)==1 and '原廠公告' in managers[0].title())
            managers[0].destroy(); root.update()
            try:
                from PIL import ImageGrab
                bounds=(root.winfo_rootx(),root.winfo_rooty(),root.winfo_rootx()+root.winfo_width(),root.winfo_rooty()+root.winfo_height())
                ImageGrab.grab(bbox=bounds).save(output/'desktop-device-cards.png')
                result['device_cards_screenshot']='desktop-device-cards.png'
            except Exception as exc: result['device_cards_screenshot_unavailable']=str(exc)
            plaintext = folder / "local-file.dat"
            plaintext.write_bytes(b"Liangdun synthetic PQC file migration acceptance\x00" * 120)
            password = "Temporary-smoke-only-password"
            keys, key_receipt = pqc.generate_keyset(folder, password)
            sealed, restored = folder/"protected.json", folder/"restored.dat"
            encryption = native_job(lambda: pqc.seal_file(plaintext, sealed, keys/"kem.public.json"), "PQC 檔案加密")
            recovery = native_job(lambda: pqc.restore_file(sealed, restored, keys/"kem.private.pem", password, original=plaintext), "PQC 遷移驗收")
            check("frozen_pqc_file_migration_verified", recovery["result"] == "migration_verified" and restored.read_bytes() == plaintext.read_bytes())
            check("native_pqc_migration_result_displayed", "遷移驗收通過" in app.pqc_last_message)
            signature = folder / "signature.json"
            signing = native_job(lambda: pqc.sign_file(plaintext, signature, keys/"sign.private.pem", password), "ML-DSA 檔案簽章")
            verification = native_job(lambda: pqc.verify_file(plaintext, signature, keys/"sign.public.json"), "ML-DSA 簽章驗證")
            check("frozen_mldsa_file_signature_verified", verification["result"] == "signature_valid")
            app.workspace.pqc_operations = [key_receipt, encryption, recovery, signing, verification]
            result["pqc_file_operations"] = app.workspace.pqc_operations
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
            check("workspace_roundtrip", len(restored.cards) == 3 and len(restored.reports) == 1)
            check('frozen_bulletin_and_device_check_roundtrip',len(restored.vendor_bulletins)==1 and vc.check_card(restored.cards[-1],restored.vendor_bulletins)['status']=='upgrade_plan_ready')
            check("pqc_imported_history_not_reexecuted", len(restored.pqc_operations) == 5 and all(r["verification_origin"] == "imported_record_not_reexecuted" for r in restored.pqc_operations))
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
