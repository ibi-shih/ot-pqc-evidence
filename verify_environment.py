"""Verify source, pinned dependency artifacts and installed RECORD files offline."""

import argparse
import json
import sys
from pathlib import Path

from ot_pqc.provenance import ROOT, collect_provenance
from ot_pqc.safe_output import write_new


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-source-sha256", help="External SHA-256 anchor supplied with the fixed commit")
    parser.add_argument("--expected-source-commit", help="Exact 40-character commit supplied with the download")
    parser.add_argument("--output", type=Path, help="Write a private environment provenance JSON")
    args = parser.parse_args(argv)
    try:
        result = collect_provenance(expected_source_sha256=args.expected_source_sha256,
                                    expected_source_commit=args.expected_source_commit)
        if args.output:
            protected = {ROOT / name for name in result["source"]["files"]}
            protected.update({ROOT / "SOURCE_MANIFEST.json", ROOT / "SOURCE_REVISION.txt",
                              ROOT / "dependency_install_report.json"})
            if args.output.resolve() in protected:
                raise ValueError("Provenance output would overwrite a protected source or receipt")
            write_new(args.output,(json.dumps(result, indent=2) + "\n").encode("utf-8"))
        print("SOURCE_OK:", result["source"]["manifest_sha256"])
        print("SOURCE_ANCHOR:", result["source"]["external_anchor"])
        print("SOURCE_COMMIT:", result["source"]["revision"]["commit"] or "unknown")
        print("DEPENDENCIES_OK:", len(result["dependencies"]["packages"]))
        print("ENVIRONMENT_PASS")
        return 0
    except (OSError, ValueError, LookupError) as exc:
        print("ENVIRONMENT_FAIL:", str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
