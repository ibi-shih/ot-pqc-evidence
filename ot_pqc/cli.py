"""CLI with an explicit opt-in for one active lab connection."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .cbom import export_cbom, load_pack
from .compare import compare_firmware_reports
from .isolated_firmware import scan_firmware_isolated
from .worker_limits import WorkerLimits
from .pack import build_pack
from .scanner import ProbeError, probe_ssh, probe_tls, report, scan_certificate_file
from .target import approved_lab_ip
from .safe_output import check_new_output, write_new


def build_parser():
    top = argparse.ArgumentParser(
        prog="ot-pqc", description="Limited PQC evidence inventory for one lab device")
    top.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = top.add_subparsers(dest="command", required=True)
    cert = sub.add_parser("cert", help="Inspect local PEM/DER certificate offline")
    cert.add_argument("file", type=Path)
    firmware = sub.add_parser("firmware", help="Inspect supplied firmware/update bytes offline")
    firmware.add_argument("file", type=Path)
    firmware.add_argument("--source-url", help="Operator-supplied HTTPS source URL; not fetched or verified")
    firmware.add_argument("--expected-sha256", help="Optional operator-supplied SHA-256 to compare")
    firmware.add_argument("--expected-sha512", help="Optional operator-supplied SHA-512 to compare")
    firmware.add_argument("--select-member", metavar="EXACT_ZIP_PATH",
                          help="Inspect one selected nested ZIP within a top-level package")
    firmware.add_argument("--worker-wall-seconds", type=float, default=120,
                          help="Parser worker wall-clock budget, including startup (default: 120)")
    firmware.add_argument("--worker-cpu-seconds", type=int, default=60,
                          help="Parser worker CPU budget (default: 60)")
    firmware.add_argument("--worker-memory-mib", type=int, default=512,
                          help="Worker OS allocation budget and sampled RSS ceiling (default: 512 MiB)")
    probe = sub.add_parser("probe", help="Connect once to an authorized lab endpoint")
    probe.add_argument("protocol", choices=["tls", "ssh"])
    probe.add_argument("host")
    probe.add_argument("--port", type=int)
    probe.add_argument("--timeout", type=float, default=5)
    probe.add_argument("--active-lab", action="store_true",
                       help="Confirm authorization and lab scope; required for probe")
    probe.add_argument("--allowlist", type=Path, metavar="FILE",
                       help="Local UTF-8 file of exact authorized lab IPs; required for probe")
    probe.add_argument("--sni", metavar="HOSTNAME",
                       help="Optional TLS server name; the connection still goes to the allowed IP")
    pack = sub.add_parser("pack", help="Combine v0.1 reports into one offline v0.2 evidence pack")
    pack.add_argument("reports", nargs="+", type=Path, help="Local v0.1 observation reports")
    pack.add_argument("--vendor-statement", action="append", type=Path, default=[], metavar="TXT",
                      help="UTF-8 vendor statement supplied by the operator; unverified")
    pack.add_argument("--vendor-document", action="append", type=Path, default=[], metavar="FILE",
                      help="Reference a vendor document by filename and SHA-256; not parsed")
    pack.add_argument("--output", type=Path, help="Write JSON to path instead of stdout")
    cbom = sub.add_parser("export-cbom", help="Export a partial CycloneDX 1.7 CBOM offline")
    cbom.add_argument("evidence_pack", type=Path, help="Local v0.2 evidence pack")
    cbom.add_argument("--output", type=Path, help="Write JSON to path instead of stdout")
    comparison = sub.add_parser("compare-firmware", help="Compare two offline firmware reports")
    comparison.add_argument("before", type=Path, help="Older v0.1 firmware observation report")
    comparison.add_argument("after", type=Path, help="Newer v0.1 firmware observation report")
    comparison.add_argument("--output", type=Path, help="Write JSON to path instead of stdout")
    for cmd in (cert, firmware, probe):
        cmd.add_argument("--asset-id", required=True)
        cmd.add_argument("--model", required=True)
        cmd.add_argument("--firmware", required=True)
        cmd.add_argument("--output", type=Path, help="Write JSON to path instead of stdout")
    return top


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.output:
            check_new_output(args.output)
        if args.command == "compare-firmware":
            if args.output and args.output.resolve() in (args.before.resolve(), args.after.resolve()):
                raise ProbeError("Output path must not overwrite an input file")
            result = compare_firmware_reports(args.before, args.after)
        elif args.command == "export-cbom":
            if args.output and args.output.resolve() == args.evidence_pack.resolve():
                raise ProbeError("Output path must not overwrite an input file")
            packed, digest = load_pack(args.evidence_pack)
            result = export_cbom(packed, digest)
        elif args.command == "pack":
            inputs = [*args.reports, *args.vendor_statement, *args.vendor_document]
            if args.output and any(args.output.resolve() == path.resolve() for path in inputs):
                raise ProbeError("Output path must not overwrite an input file")
            result = build_pack(args.reports, args.vendor_statement, args.vendor_document)
        elif args.command in ("cert", "firmware"):
            if args.output and args.output.resolve() == args.file.resolve():
                raise ProbeError("Output path must not overwrite an input file")
            observation = (scan_certificate_file(args.file) if args.command == "cert" else
                           scan_firmware_isolated(args.file, source_url=args.source_url,
                                              expected_sha256=args.expected_sha256,
                                              expected_sha512=args.expected_sha512,
                                              select_member=args.select_member,
                                              limits=WorkerLimits(args.worker_wall_seconds,
                                                                  args.worker_cpu_seconds,
                                                                  args.worker_memory_mib)))
        else:
            if not args.active_lab:
                raise ProbeError("Active probes require --active-lab and an authorized lab target")
            if args.allowlist is None:
                raise ProbeError("Active probes require --allowlist with the exact lab IP")
            if args.sni and args.protocol != "tls":
                raise ProbeError("--sni applies to TLS only")
            if args.port is not None and not 1 <= args.port <= 65535:
                raise ProbeError("Port must be 1–65535")
            if not 0 < args.timeout <= 30:
                raise ProbeError("Timeout must be >0 and <=30 seconds")
            ip = approved_lab_ip(args.host, args.allowlist)
            observation = (probe_tls(ip, args.port or 443, args.timeout, sni=args.sni)
                           if args.protocol == "tls" else
                           probe_ssh(ip, args.port or 22, args.timeout))
        if args.command in ("cert", "firmware", "probe"):
            result = report(args.asset_id, args.model, args.firmware, observation)
        rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            write_new(args.output, rendered.encode("utf-8"))
        else:
            sys.stdout.write(rendered)
        if args.command == "firmware" and observation["worker_execution"]["status"] != "completed":
            print("ot-pqc: Worker incomplete; captured hashes retained in partial report", file=sys.stderr)
            return 3
        return 0
    except (ProbeError, OSError, ValueError) as exc:
        print(f"ot-pqc: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
