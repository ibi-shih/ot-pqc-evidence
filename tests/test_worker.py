"""Real OS worker budgets and partial-evidence acceptance tests."""

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ot_pqc import isolated_firmware as isolated
from ot_pqc.cli import main
from ot_pqc.firmware import scan_firmware_file
from ot_pqc.input_snapshot import capture_input
from ot_pqc.scanner import ProbeError
from ot_pqc.worker_limits import WorkerLimits, readonly_snapshot


class WorkerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "synthetic.bin"
        self.content = b"openssl original synthetic bytes"
        self.source.write_bytes(self.content)

    def fixture(self, behavior, limits=None, **extra):
        return isolated.scan_firmware_isolated(
            self.source, limits=limits or WorkerLimits(5, 3, 128),
            _worker_module="tests.worker_fixture",
            _extra_request={"fixture_behavior": behavior, **extra})

    def partial(self, result, expected):
        self.assertEqual(result["worker_execution"]["status"], expected, result["worker_execution"])
        self.assertEqual(result["file_sha256"], hashlib.sha256(self.content).hexdigest())
        self.assertEqual(result["file_sha512"], hashlib.sha512(self.content).hexdigest())
        self.assertEqual(result["inspection_mode"], "hash_only_worker_incomplete")
        self.assertEqual(result["archive_member_scan_status"], "not_inspected_worker_failure")
        self.assertIsNone(result["archive_member_limit_reached"])
        self.assertEqual(result["inspected_regions"], 0)

    def test_completed_worker_matches_direct_observation_and_has_os_metrics(self):
        direct = scan_firmware_file(self.source)
        result = isolated.scan_firmware_isolated(self.source)
        worker = result.pop("worker_execution")
        self.assertEqual(result, direct)
        self.assertEqual(worker["status"], "completed")
        self.assertTrue(worker["os_limits_applied"])
        self.assertNotEqual(worker["worker_pid"], os.getpid())
        self.assertGreater(worker["peak_rss_bytes_observed"], 0)
        self.assertGreater(worker["cpu_seconds_observed"], 0)
        events = [entry["event"] for entry in worker["events"]]
        self.assertLess(events.index("limits_applied"), events.index("parsing_allowed"))
        self.assertEqual(worker["backend"], "windows_job" if os.name == "nt" else "linux_rlimit")
        print("WORKER_OS_METRICS " + json.dumps({key: worker[key] for key in (
            "backend", "memory_limit_kind", "cpu_limit_kind", "peak_rss_bytes_observed",
            "cpu_seconds_observed", "rss_metric_source")}, sort_keys=True))

    def test_worker_is_measured_interpreter_and_preserves_virtual_environment(self):
        from importlib.metadata import version
        context_path = self.root / "runtime_context.json"
        result = self.fixture("runtime_context", context_path=str(context_path))
        self.partial(result, "protocol_error")
        self.assertEqual(result["worker_execution"]["detail"], "Synthetic runtime context captured")
        context = json.loads(context_path.read_text(encoding="utf-8"))
        self.assertEqual(context["pid"], result["worker_execution"]["worker_pid"])
        self.assertEqual(context["executable"], sys.executable)
        self.assertEqual(context["prefix"], sys.prefix)
        self.assertEqual(context["base_prefix"], sys.base_prefix)
        self.assertEqual(context["distribution_version"], version("ot-pqc-evidence"))
        print("WORKER_RUNTIME_CONTEXT " + json.dumps({
            "venv": sys.prefix != sys.base_prefix, "measured_pid_is_interpreter": True,
            "preserved_environment": True}, sort_keys=True))

    def test_worker_uses_original_snapshot_after_source_replacement(self):
        supervise = isolated._supervise

        def replace(*args, **kwargs):
            other = self.root / "replacement.bin"
            other.write_bytes(b"wolfssl substituted content")
            os.replace(other, self.source)
            return supervise(*args, **kwargs)

        with patch.object(isolated, "_supervise", side_effect=replace):
            result = isolated.scan_firmware_isolated(self.source)
        self.assertEqual(result["file_sha256"], hashlib.sha256(self.content).hexdigest())
        self.assertEqual(result["candidate_crypto_strings"], [{"marker": "openssl", "location": self.source.name}])

    def test_transferred_os_handle_is_read_only(self):
        with capture_input(self.source, file_limit=1024, buffer_limit=0, chunk_size=64) as captured:
            with readonly_snapshot(captured) as stream:
                self.assertEqual(stream.read(), self.content)
                with self.assertRaises(OSError):
                    os.write(stream.fileno(), b"X")
                if os.name == "nt":
                    import ctypes
                    import msvcrt
                    from ctypes import wintypes as w
                    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                    kernel.WriteFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD,
                                                 ctypes.POINTER(w.DWORD), ctypes.c_void_p]
                    written = w.DWORD()
                    self.assertFalse(kernel.WriteFile(msvcrt.get_osfhandle(stream.fileno()),
                                                       ctypes.c_char_p(b"X"), 1, ctypes.byref(written), None))
        self.assertEqual(self.source.read_bytes(), self.content)

    def test_wall_timeout_retains_hashes_and_terminates_worker(self):
        result = self.fixture("sleep", WorkerLimits(1, 3, 128))
        self.partial(result, "wall_timeout")
        self.assertLess(result["worker_execution"]["wall_elapsed_seconds"], 5)
        self.assertIsNotNone(result["worker_execution"]["exit_code"])

    def test_real_cpu_budget_stops_busy_child(self):
        result = self.fixture("cpu", WorkerLimits(6, 1, 128))
        self.partial(result, "cpu_limit")
        self.assertTrue(result["worker_execution"]["os_limits_applied"])

    def test_real_memory_budget_rejects_large_allocation(self):
        result = self.fixture("memory", WorkerLimits(6, 3, 64))
        self.partial(result, "memory_limit")
        self.assertTrue(result["worker_execution"]["os_limits_applied"])
        self.assertGreater(result["worker_execution"]["peak_rss_bytes_observed"], 0)

    def test_worker_crash_retains_only_captured_evidence(self):
        result = self.fixture("crash")
        self.partial(result, "crashed")
        self.assertEqual(result["worker_execution"]["exit_code"], 77)

    def test_bounded_transport_rejects_invalid_oversized_and_forged_observations(self):
        for behavior in ("bad_json", "oversized", "empty_observation"):
            with self.subTest(behavior=behavior):
                self.partial(self.fixture(behavior), "protocol_error")

    def test_setup_failure_never_releases_parser_gate(self):
        with patch.object(isolated, "controller_for", side_effect=OSError("injected limit setup failure")):
            result = isolated.scan_firmware_isolated(self.source)
        self.partial(result, "setup_failed")
        worker = result["worker_execution"]
        self.assertFalse(worker["os_limits_applied"])
        self.assertNotIn("parsing_allowed", [entry["event"] for entry in worker["events"]])

    def test_invalid_budgets_and_hash_mismatch_stop_before_worker(self):
        with patch.object(isolated, "_supervise", side_effect=AssertionError("must not start")):
            for limits in (WorkerLimits(float("nan")), WorkerLimits(memory_mib=1), WorkerLimits(cpu_seconds=0)):
                with self.assertRaises(ValueError):
                    isolated.scan_firmware_isolated(self.source, limits=limits)
            with self.assertRaises(ProbeError):
                isolated.scan_firmware_isolated(self.source, expected_sha256="0" * 64)

    def test_failed_os_monitor_does_not_silently_accept_worker(self):
        actual = isolated.controller_for

        def controller(process, limits):
            result = actual(process, limits)

            def broken_sample():
                raise OSError("injected OS counter failure")

            result.sample = broken_sample
            return result

        with patch.object(isolated, "controller_for", side_effect=controller):
            result = isolated.scan_firmware_isolated(self.source)
        self.partial(result, "monitor_failed")
        self.assertNotIn("parsing_allowed", [x["event"] for x in result["worker_execution"]["events"]])

    def test_partial_cli_report_nonzero_and_cbom_refuses_completed_claim(self):
        actual = isolated.scan_firmware_isolated
        output, packed, cbom = (self.root / name for name in ("partial.json", "pack.json", "cbom.json"))

        def fail_worker(path, **options):
            options.update(limits=WorkerLimits(0.5, 3, 128), _worker_module="tests.worker_fixture",
                           _extra_request={"fixture_behavior": "sleep"})
            return actual(path, **options)

        with patch("ot_pqc.cli.scan_firmware_isolated", side_effect=fail_worker):
            self.assertEqual(main(["firmware", str(self.source), "--asset-id", "TEST", "--model", "fixture",
                                   "--firmware", "1", "--output", str(output)]), 3)
        document = json.loads(output.read_text())
        self.assertEqual(document["overall_pqc_readiness"], "unknown")
        self.partial(document["observations"][0], "wall_timeout")
        self.assertEqual(main(["pack", str(output), "--output", str(packed)]), 0)
        self.assertEqual(main(["export-cbom", str(packed), "--output", str(cbom)]), 2)
        self.assertFalse(cbom.exists())

    def test_job_child_creation_or_same_group_cleanup(self):
        heartbeat = self.root / "heartbeat.txt"
        result = self.fixture("descendant", WorkerLimits(1, 3, 128), heartbeat=str(heartbeat))
        if os.name == "nt":
            self.partial(result, "protocol_error")
            self.assertIn("Child creation blocked", result["worker_execution"]["detail"])
        else:
            self.partial(result, "wall_timeout")
            self.assertTrue(heartbeat.exists())
            value = heartbeat.read_bytes()
            time.sleep(0.2)
            self.assertEqual(heartbeat.read_bytes(), value)


if __name__ == "__main__":
    unittest.main()
