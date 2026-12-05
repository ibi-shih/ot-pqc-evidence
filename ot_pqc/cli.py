"""CLI with an explicit opt-in for one active lab connection."""

import argparse
import json
import sys
from pathlib import Path

from .scanner import ProbeError, probe_ssh, probe_tls, report, scan_certificate_file


def build_parser():
    top = argparse.ArgumentParser(
        prog="ot-pqc", description="Limited PQC evidence inventory for one lab device")
    sub = top.add_subparsers(dest="command", required=True)
    cert = sub.add_parser("cert", help="Inspect local PEM/DER certificate offline")
    cert.add_argument("file", type=Path)
    probe = sub.add_parser("probe", help="Connect once to an authorized lab endpoint")
    probe.add_argument("protocol", choices=["tls", "ssh"])
    probe.add_argument("host")
    probe.add_argument("--port", type=int)
    probe.add_argument("--timeout", type=float, default=5)
    probe.add_argument("--active-lab", action="store_true",
                       help="Confirm authorization and lab scope; required for probe")
    for cmd in (cert, probe):
        cmd.add_argument("--asset-id", required=True)
        cmd.add_argument("--model", required=True)
        cmd.add_argument("--firmware", required=True)
        cmd.add_argument("--output", type=Path, help="Write JSON to path instead of stdout")
    return top


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "cert":
            observation = scan_certificate_file(args.file)
        else:
            if not args.active_lab:
                raise ProbeError("Active probes require --active-lab and an authorized lab target")
            if args.port is not None and not 1 <= args.port <= 65535:
                raise ProbeError("Port must be 1–65535")
            if not 0 < args.timeout <= 30:
                raise ProbeError("Timeout must be >0 and <=30 seconds")
            observation = (probe_tls(args.host, args.port or 443, args.timeout)
                           if args.protocol == "tls" else
                           probe_ssh(args.host, args.port or 22, args.timeout))
        rendered = json.dumps(report(args.asset_id, args.model, args.firmware,
                                     observation), ensure_ascii=False, indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    except (ProbeError, OSError, ValueError) as exc:
        print(f"ot-pqc: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
