"""Supervise bounded firmware parser processes; retain hashes after failures."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

from . import firmware
from .firmware_worker import CONTROL_LIMIT, RESULT_LIMIT, atomic_payload, read_control
from .input_snapshot import capture_input
from .scanner import ProbeError
from .worker_limits import WorkerLimits, controller_for, readonly_snapshot


POLL_SECONDS = 0.02
EXPECTED_CONSISTENCY = {
    "mode": "private_temporary_snapshot", "hash_and_inspection_same_capture": True,
    "source_metadata_checks": "passed", "source_authenticity": "unknown",
}
FAILURE_STATES = {"wall_timeout", "cpu_limit", "memory_limit", "crashed", "setup_failed",
                  "protocol_error", "monitor_failed"}


class _MonitorFailure(Exception):
    pass


def _worker_python():
    """Start the interpreter itself, preserving a Windows venv's site packages.

    Windows venv python.exe is a redirector which creates another process.
    Putting that redirector in our one-process Job blocks interpreter startup
    (launcher exit 101), and measuring it would miss the parser's resources.
    Use the same base executable and venv-path handoff as CPython's redirector,
    without the extra launcher process. Never relax the Job's process limit.
    """
    if getattr(sys, "frozen", False):
        # The native onedir desktop entry dispatches only our fixed worker.
        # Do not use onefile: its launcher child violates the one-process Job.
        return sys.executable, None
    if sys.platform == "win32" and sys.prefix != sys.base_prefix:
        executable = getattr(sys, "_base_executable", None)
        if not executable:
            raise OSError("Cannot locate the base interpreter for the Windows virtual environment")
        environment = os.environ.copy()
        environment["__PYVENV_LAUNCHER__"] = sys.executable
        return executable, environment
    return sys.executable, None


def _supervise(snapshot, path, options, limits, *, worker_module="ot_pqc.firmware_worker", extra_request=None):
    start = time.monotonic()
    process = controller = None
    payload = None
    status, detail, allowed = "setup_failed", "", False
    execution = {
        "status": "setup_failed", "backend": "unknown", "os_limits_applied": False,
        "isolation_scope": "separate_process_resource_limits",
        "wall_seconds_limit": limits.wall_seconds, "cpu_seconds_limit": limits.cpu_seconds,
        "memory_bytes_limit": limits.memory_bytes, "rss_bytes_monitor_limit": limits.memory_bytes,
        "memory_limit_kind": "unknown", "cpu_limit_kind": "unknown",
        "cpu_seconds_observed": 0.0, "peak_rss_bytes_observed": 0,
        "rss_metric_source": "unknown", "monitor_poll_seconds": POLL_SECONDS,
        "worker_pid": None, "exit_code": None, "events": [],
    }

    def event(name):
        execution["events"].append({"event": name, "elapsed_seconds": round(time.monotonic() - start, 4)})

    def sample():
        try:
            measured = controller.sample()
        except (OSError, ValueError, IndexError, KeyError) as exc:
            raise _MonitorFailure(str(exc)) from exc
        if measured is None:
            return
        cpu, rss, peak = measured
        execution["cpu_seconds_observed"] = max(execution["cpu_seconds_observed"], cpu)
        execution["peak_rss_bytes_observed"] = max(execution["peak_rss_bytes_observed"], peak, rss)

    with tempfile.TemporaryDirectory(prefix="ot-pqc-worker-") as temporary:
        directory = Path(temporary)
        request = {"name": path.name, "size": snapshot.size, "sha256": snapshot.sha256,
                   "sha512": snapshot.sha512, "options": options, "limits": asdict(limits)}
        if extra_request:
            request.update(extra_request)  # Internal synthetic worker fixtures only; no CLI hook.
        try:
            atomic_payload(directory / "request.json", request, limit=CONTROL_LIMIT)
            with readonly_snapshot(snapshot) as inherited:
                executable, environment = _worker_python()
                process = subprocess.Popen(
                    [executable, "-m", worker_module, "--directory", str(directory)],
                    env=environment,
                    stdin=inherited, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    start_new_session=sys.platform != "win32", close_fds=True)
                execution["worker_pid"] = process.pid
                event("started")
                controller = controller_for(process, limits)
                execution.update(backend=controller.backend, memory_limit_kind=controller.memory_kind,
                                 cpu_limit_kind=controller.cpu_kind, rss_metric_source=controller.rss_source)
                while True:
                    sample()
                    elapsed = time.monotonic() - start
                    if execution["cpu_seconds_observed"] >= limits.cpu_seconds:
                        status, detail = "cpu_limit", "Observed worker CPU budget reached"
                        break
                    if execution["peak_rss_bytes_observed"] > limits.memory_bytes:
                        status, detail = "memory_limit", "Observed worker RSS budget exceeded"
                        break
                    if elapsed >= limits.wall_seconds:
                        status, detail = "wall_timeout", "Worker wall-clock budget reached"
                        break
                    if not allowed and (directory / "ready.json").exists():
                        ready = read_control(directory / "ready.json")
                        if ready != {"ready": True, "backend": controller.backend}:
                            raise ValueError("Worker did not confirm the expected limit backend")
                        execution["os_limits_applied"] = True
                        event("limits_applied")
                        (directory / "gate").write_bytes(b"run")
                        allowed = True
                        event("parsing_allowed")
                    if (directory / "result.json").exists():
                        sample()  # Child waits for release, retaining OS peak counters.
                        (directory / "release").write_bytes(b"release")
                    if process.poll() is not None:
                        sample()
                        status = "crashed"
                        if sys.platform != "win32" and process.returncode == -signal.SIGXCPU:
                            status = "cpu_limit"
                        elif execution["cpu_seconds_observed"] >= limits.cpu_seconds:
                            status = "cpu_limit"
                        if (directory / "result.json").exists():
                            with (directory / "result.json").open("rb") as stream:
                                data = stream.read(RESULT_LIMIT + 1)
                            if len(data) > RESULT_LIMIT:
                                raise ValueError("Worker result exceeds bounded response size")
                            payload = json.loads(data)
                            if not isinstance(payload, dict) or payload.get("status") not in (
                                    "completed", "parser_error", "memory_limit", "setup_failed", "protocol_error"):
                                raise ValueError("Malformed worker result status")
                            status, detail = payload["status"], str(payload.get("detail", ""))[:512]
                            if status in ("completed", "parser_error") and not allowed:
                                raise ValueError("Worker returned parser output before the limit gate")
                            if status == "completed" and process.returncode != 0:
                                raise ValueError("Worker claimed completion with a nonzero exit code")
                        break
                    time.sleep(POLL_SECONDS)
        except _MonitorFailure as exc:
            status, detail = "monitor_failed", str(exc)[:512]
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            status = "protocol_error" if allowed else "setup_failed"
            detail = str(exc)[:512]
        finally:
            try:
                if controller is not None:
                    controller.terminate()
            finally:
                if controller is not None:
                    controller.close()
                if process is not None:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
            if process is not None:
                execution["exit_code"] = process.returncode
        event(status)
    execution.update(status=status, detail=detail,
                     wall_elapsed_seconds=round(time.monotonic() - start, 4),
                     cpu_seconds_observed=round(execution["cpu_seconds_observed"], 4))
    return execution, payload


def _partial(snapshot, path, options, matched, execution):
    return {
        "kind": "firmware_file_inspection", "source": path.name,
        "source_url": options["source_url"], "source_url_verified": False,
        "file_sha256": snapshot.sha256, "file_sha512": snapshot.sha512,
        "size_bytes": snapshot.size, "hash_bytes_read": snapshot.size,
        "operator_supplied_hash_matches": matched, "input_consistency": dict(EXPECTED_CONSISTENCY),
        "file_format": "uninspected", "file_extension": path.suffix.lower(),
        "inspection_mode": "hash_only_worker_incomplete", "inspected_regions": 0,
        "archive_member_scan_status": "not_inspected_worker_failure",
        "archive_member_limit_reached": None, "archive_member_entries_seen": None,
        "selected_member": firmware._display_name(options["select_member"]) if options["select_member"] else None,
        "skipped_members": [{"member": firmware._display_name(path.name), "reason": "worker_" + execution["status"]}],
        "candidate_crypto_strings": [], "candidate_strings_truncated": False,
        "embedded_certificates": [], "certificates_truncated": False, "invalid_pem_candidates": 0,
        "member_inventory": [], "cms_objects": [], "package_metadata_claims": [],
        "worker_execution": execution,
        "interpretation": "Captured file hashes only. Worker inspection is incomplete; empty finding lists mean unobserved, not absent. Source authenticity and whole-device PQC readiness remain unknown.",
    }


def scan_firmware_isolated(path, *, source_url=None, expected_sha256=None,
                           expected_sha512=None, select_member=None, limits=None,
                           _worker_module="ot_pqc.firmware_worker", _extra_request=None):
    limits = (limits or WorkerLimits()).validate()
    source_url = firmware._source_url(source_url)
    options = dict(source_url=source_url, expected_sha256=expected_sha256,
                   expected_sha512=expected_sha512, select_member=select_member)
    # Hash/capture remains in the trusted parent; only parser work is budgeted.
    with capture_input(path, file_limit=firmware.FILE_LIMIT, buffer_limit=0,
                       chunk_size=firmware.CHUNK_SIZE) as snapshot:
        matched = {"sha256": firmware._check_expected(expected_sha256, snapshot.sha256, 64, "SHA-256"),
                   "sha512": firmware._check_expected(expected_sha512, snapshot.sha512, 128, "SHA-512")}
        execution, payload = _supervise(snapshot, path, options, limits,
                                        worker_module=_worker_module, extra_request=_extra_request)
        if execution["status"] == "parser_error":
            raise ProbeError(execution["detail"] or "Worker rejected the supplied firmware")
        if execution["status"] == "completed":
            observation = payload.get("observation")
            if (not isinstance(observation, dict) or observation.get("kind") != "firmware_file_inspection"
                    or observation.get("file_sha256") != snapshot.sha256
                    or observation.get("file_sha512") != snapshot.sha512
                    or observation.get("size_bytes") != snapshot.size
                    or observation.get("input_consistency") != EXPECTED_CONSISTENCY):
                execution.update(status="protocol_error", detail="Worker observation does not match the captured file")
            else:
                observation["worker_execution"] = execution
                return observation
        return _partial(snapshot, path, options, matched, execution)
