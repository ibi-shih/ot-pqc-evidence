"""Run the full suite from exported source with the locked interpreter/receipt."""

import argparse
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--expected-commit", required=True)
    args = parser.parse_args()
    checkout = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="ot-pqc-export-test-") as temporary:
        exported = Path(temporary)
        with zipfile.ZipFile(args.archive) as archive:
            entries = archive.infolist()
            if sum(info.file_size for info in entries) > 10 * 1024 * 1024:
                raise ValueError("Source archive exceeds the test fixture budget")
            for info in entries:
                path, windows = PurePosixPath(info.filename), PureWindowsPath(info.filename)
                if (path.is_absolute() or windows.drive or windows.root
                        or ".." in path.parts or "\\" in info.filename
                        or stat.S_ISLNK(info.external_attr >> 16)):
                    raise ValueError("Unsafe source archive entry")
            archive.extractall(exported)
        revision = (exported / "SOURCE_REVISION.txt").read_text(encoding="ascii").strip()
        if revision != args.expected_commit:
            raise ValueError("Exported source commit mismatch")
        shutil.copyfile(checkout / "dependency_install_report.json",
                        exported / "dependency_install_report.json")
        print("ARCHIVE_COMMIT_PASS", revision, flush=True)
        # New interpreter process + exported cwd makes tests and CLI fixtures
        # import exported sources, even though the venv also has an editable install.
        result = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                                cwd=exported, check=False)
        if result.returncode == 0:
            print("EXPORTED_SOURCE_SUITE_PASS", flush=True)
        return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
