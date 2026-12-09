"""Maintainer-only manifest generation; operators verify, never regenerate."""

import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ot_pqc.provenance import _bytes, source_files


def main():
    manifest = {"schema": "ot-pqc-source-manifest/1", "algorithm": "sha256",
                "files": {name: hashlib.sha256(_bytes(ROOT / name)).hexdigest()
                          for name in source_files(ROOT)}}
    path = ROOT / "SOURCE_MANIFEST.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print("SOURCE_MANIFEST_SHA256:", hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
