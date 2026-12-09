"""Build one native application folder, never a browser or onefile launcher."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    if sys.platform != "win32":
        raise SystemExit("Windows executable builds must run on Windows.")
    from PIL import Image
    sys.path.insert(0,str(ROOT))
    from desktop.model import UI_VERSION
    logo = ROOT / "desktop/assets/quantum-shield.png"
    ico = ROOT / "desktop/assets/quantum-shield.ico"
    Image.open(logo).save(ico, format="ICO", sizes=[(16,16),(32,32),(48,48),(64,64),(128,128),(256,256)])
    command = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--windowed",
               "--name", "量盾", "--icon", str(ico), "--add-data", str(logo) + ";desktop/assets",
               "--hidden-import", "ot_pqc.firmware_worker", "--hidden-import", "desktop.smoke",
               "--exclude-module", "pytest", "--exclude-module", "IPython", str(ROOT / "desktop_launch.py")]
    # CPython 3.15's combined abi3/abi3t cryptography wheel links python3t.dll.
    # On standard GIL builds the compatibility shim lives outside the DLL
    # search paths scanned by PyInstaller; bundle that official shim explicitly.
    shim = Path(sys.base_prefix) / "abi3t-compat/python3t.dll"
    if not shim.is_file():
        raise RuntimeError("CPython ABI compatibility shim not found: " + str(shim))
    command[3:3] = ["--add-binary", str(shim) + ";."]
    subprocess.run(command, cwd=ROOT, check=True)
    output = ROOT / "dist/量盾"
    exe = output / "量盾.exe"
    if not exe.is_file(): raise RuntimeError("Native executable missing")
    shutil.copyfile(ROOT / "desktop/README_桌面版.md", output / "使用說明.md")
    shutil.copyfile(ROOT / "LICENSE", output / "LICENSE.txt")
    # Preserve the build and locked input evidence alongside the application.
    shutil.copyfile(ROOT / "requirements.lock", output / "ENGINE_REQUIREMENTS.lock")
    shutil.copyfile(ROOT / "desktop/build-requirements.lock", output / "BUILD_REQUIREMENTS.lock")
    info = {"ui_version": UI_VERSION, "engine_version": "0.9.03",
            "source_commit": os.environ.get("GITHUB_SHA", "local_unrecorded"),
            "engine_baseline_commit": "866dc11d3729a32eaacb5526a45c657d9bfd23bd",
            "adapter": "frozen onedir worker dispatch; original OS resource limits retained",
            "build_python": sys.version, "entry_exe_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
            "source_manifest_sha256": hashlib.sha256((ROOT/'SOURCE_MANIFEST.json').read_bytes()).hexdigest(),
            "desktop_manifest_sha256": hashlib.sha256((ROOT/'desktop/DESKTOP_MANIFEST.json').read_bytes()).hexdigest(),
            "packaging": "native Windows onedir windowed application; no external Python required",
            "publisher_code_signature": "not_signed"}
    (output / "BUILD_INFO.json").write_text(json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    result = subprocess.run([str(exe), "--self-test"], cwd=output, timeout=240)
    report = output / "desktop-acceptance.json"
    if not report.exists(): raise RuntimeError("Frozen desktop acceptance did not produce a report")
    acceptance = json.loads(report.read_text(encoding="utf-8"))
    if result.returncode != 0 or acceptance.get("status") != "PASS":
        raise RuntimeError(json.dumps(acceptance, ensure_ascii=False))
    inventory = []
    for path in sorted(output.rglob("*")):
        if path.is_file(): inventory.append(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.relative_to(output).as_posix())
    (output / "SHA256SUMS.txt").write_text("\n".join(inventory) + "\n", encoding="utf-8")
    print("NATIVE_WINDOWS_ACCEPTANCE_PASS", len(acceptance["checks"]))


if __name__ == "__main__": main()
