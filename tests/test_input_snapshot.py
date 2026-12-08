"""Adversarial byte-consistency tests; fixtures contain no vendor firmware."""

import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ot_pqc import firmware
from ot_pqc.cli import main
from ot_pqc.input_snapshot import capture_input
from ot_pqc.scanner import ProbeError


def archive_bytes(payload):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("payload.txt", payload)
        archive.comment = b"padding" * 80
    return stream.getvalue()


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "source.zip"
        self.original = archive_bytes(b"openssl original")
        self.source.write_bytes(self.original)
        self.output = self.root / "result.json"

    def capture(self):
        return capture_input(self.source, file_limit=4096, buffer_limit=128,
                             chunk_size=16)

    def cli(self):
        return main(["firmware", str(self.source), "--asset-id", "TEST",
                     "--model", "synthetic", "--firmware", "test",
                     "--output", str(self.output)])

    def test_post_capture_path_changes_cannot_change_hash_or_large_zip_inspection(self):
        # Force the large-file branch without allocating a 64 MiB fixture.
        real_check = zipfile.is_zipfile
        for action in ("replace", "truncate", "delete", "overwrite", "symlink"):
            with self.subTest(action=action):
                if self.source.is_symlink():
                    self.source.unlink()
                self.source.write_bytes(self.original)
                attacked = False

                def attack(stream):
                    nonlocal attacked
                    self.assertFalse(isinstance(stream, (str, Path)))
                    if not attacked:
                        attacked = True
                        other = self.root / "other.zip"
                        other.write_bytes(archive_bytes(b"wolfssl replaced"))
                        if action == "replace":
                            os.replace(other, self.source)
                        elif action == "truncate":
                            self.source.write_bytes(b"")
                        elif action == "delete":
                            self.source.unlink()
                        elif action == "overwrite":
                            self.source.write_bytes(other.read_bytes())
                        else:
                            self.source.unlink()
                            try:
                                self.source.symlink_to(other)
                            except (OSError, NotImplementedError):
                                # Windows may require Developer Mode for symlinks.
                                self.source.write_bytes(b"fallback replacement")
                    return real_check(stream)

                with patch.object(firmware, "BUFFER_LIMIT", 128), \
                        patch("ot_pqc.firmware.zipfile.is_zipfile", side_effect=attack):
                    finding = firmware.scan_firmware_file(self.source)
                self.assertTrue(attacked)
                self.assertEqual(finding["file_sha256"], hashlib.sha256(self.original).hexdigest())
                self.assertEqual(finding["file_sha512"], hashlib.sha512(self.original).hexdigest())
                self.assertEqual(finding["member_inventory"][0]["sha256"],
                                 hashlib.sha256(b"openssl original").hexdigest())
                self.assertEqual(finding["candidate_crypto_strings"],
                                 [{"marker": "openssl", "location": "payload.txt"}])

    def test_changes_during_copy_are_rejected(self):
        real_read = os.read
        for action in ("truncate", "grow", "overwrite"):
            with self.subTest(action=action):
                self.source.write_bytes(self.original)
                timestamp = self.source.stat()
                attacked = False

                def read(descriptor, count):
                    nonlocal attacked
                    chunk = real_read(descriptor, count)
                    if not attacked:
                        attacked = True
                        if action == "truncate":
                            self.source.write_bytes(b"cut")
                        elif action == "grow":
                            with self.source.open("ab") as target:
                                target.write(b"grown")
                        else:
                            with self.source.open("r+b") as target:
                                target.write(b"X" * 16)
                            # Force an observable timestamp change even when
                            # Windows coalesces two writes into the same tick.
                            os.utime(self.source, ns=(timestamp.st_atime_ns,
                                                     timestamp.st_mtime_ns + 1000000000))
                    return chunk

                with patch("ot_pqc.input_snapshot.os.read", side_effect=read):
                    with self.assertRaises(ProbeError):
                        with self.capture():
                            self.fail("changed source must not reach parser")

    def test_restored_mtime_never_makes_hash_describe_different_captured_bytes(self):
        # Windows ctime may be creation time. If metadata cannot expose an
        # in-place change, only byte consistency is promised, not atomicity.
        real_read = os.read
        timestamp = self.source.stat()
        attacked = False
        captured = bytearray()

        def read(fd, n):
            nonlocal attacked
            chunk = real_read(fd, n)
            captured.extend(chunk)
            if not attacked:
                attacked = True
                with self.source.open("r+b") as target:
                    target.seek(16)
                    target.write(b"X" * 16)
                os.utime(self.source, ns=(timestamp.st_atime_ns, timestamp.st_mtime_ns))
            return chunk

        with patch("ot_pqc.input_snapshot.os.read", side_effect=read):
            try:
                with self.capture() as snapshot:
                    self.assertEqual(snapshot.stream.read(), bytes(captured))
                    self.assertEqual(snapshot.sha256, hashlib.sha256(captured).hexdigest())
            except ProbeError as exc:
                self.assertIn("changed during capture", str(exc))

    def test_replacement_between_lstat_and_open_is_rejected(self):
        real_open = os.open
        other = self.root / "replacement.zip"
        other.write_bytes(self.original)  # Same bytes and size, different identity.

        def attack(path, flags, *args, **kwargs):
            os.replace(other, self.source)
            return real_open(path, flags, *args, **kwargs)

        with patch("ot_pqc.input_snapshot.os.open", side_effect=attack):
            with self.assertRaises(ProbeError):
                with self.capture():
                    self.fail("replacement must not be parsed")

    def test_symlink_before_capture_and_symlink_open_race_are_rejected(self):
        target = self.root / "target.zip"
        target.write_bytes(self.original)
        link = self.root / "link.zip"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Symlink creation unavailable: {exc}")
        with self.assertRaises(ProbeError):
            firmware.scan_firmware_file(link)
        real_open = os.open

        def attack(path, flags, *args, **kwargs):
            self.source.unlink()
            self.source.symlink_to(target)
            return real_open(path, flags, *args, **kwargs)

        with patch("ot_pqc.input_snapshot.os.open", side_effect=attack):
            with self.assertRaises(ProbeError):
                with self.capture():
                    self.fail("symlink race must not be parsed")

    def test_directory_and_fifo_are_rejected_without_open(self):
        directory = self.root / "directory"
        directory.mkdir()
        paths = [directory]
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            paths.append(fifo)
        with patch("ot_pqc.input_snapshot.os.open", side_effect=AssertionError("must not open")):
            for path in paths:
                with self.subTest(path=path.name), self.assertRaises(ProbeError):
                    firmware.scan_firmware_file(path)

    def test_short_positive_reads_are_accumulated(self):
        real_read = os.read
        with patch("ot_pqc.input_snapshot.os.read", side_effect=lambda fd, n: real_read(fd, min(n, 3))):
            with self.capture() as snapshot:
                self.assertEqual(snapshot.stream.read(), self.original)
                self.assertEqual(snapshot.sha256, hashlib.sha256(self.original).hexdigest())
                self.assertEqual(snapshot.head, self.original[:128])
                self.assertFalse(hasattr(snapshot.stream, "write"))

    def test_unchanged_rewritten_path_is_not_falsely_rejected(self):
        for i in range(20):
            payload = ("openssl stable fixture " + str(i)).encode()
            self.source.write_bytes(payload)
            finding = firmware.scan_firmware_file(self.source)
            self.assertEqual(finding["file_sha256"], hashlib.sha256(payload).hexdigest())

    def test_windows_cross_api_ctime_difference_preserves_same_api_checks(self):
        real_lstat, real_read = Path.lstat, os.read

        def lstat(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if path != self.source:
                return info
            fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
            values = {key: getattr(info, key) for key in fields}
            values["st_file_attributes"] = getattr(info, "st_file_attributes", 0)
            values["st_ctime_ns"] += 1000000000
            return SimpleNamespace(**values)

        with patch("ot_pqc.input_snapshot._PATH_CTIME_COMPARABLE", False), \
                patch.object(Path, "lstat", autospec=True, side_effect=lstat):
            with self.capture() as snapshot:
                self.assertEqual(snapshot.stream.read(), self.original)

            changed = False

            def truncate(fd, n):
                nonlocal changed
                chunk = real_read(fd, n)
                if not changed:
                    changed = True
                    self.source.write_bytes(b"cut")
                return chunk

            with patch("ot_pqc.input_snapshot.os.read", side_effect=truncate):
                with self.assertRaises(ProbeError):
                    with self.capture():
                        self.fail("copy-time checks must still reject changed input")

    def test_early_eof_is_rejected(self):
        real_read = os.read
        reads = 0

        def read(fd, n):
            nonlocal reads
            reads += 1
            return real_read(fd, n) if reads == 1 else b""

        with patch("ot_pqc.input_snapshot.os.read", side_effect=read):
            with self.assertRaises(ProbeError):
                with self.capture():
                    self.fail("short capture must not be parsed")

    def test_read_error_creates_no_report_and_closes_capture(self):
        real_read, real_temp = os.read, tempfile.TemporaryFile
        captures = []
        reads = 0

        def temporary(*args, **kwargs):
            handle = real_temp(*args, **kwargs)
            captures.append(handle)
            return handle

        def read(fd, n):
            nonlocal reads
            reads += 1
            if reads > 1:
                raise OSError("injected source read failure")
            return real_read(fd, n)

        with patch("ot_pqc.input_snapshot.os.read", side_effect=read), \
                patch("ot_pqc.input_snapshot.tempfile.TemporaryFile", side_effect=temporary):
            self.assertEqual(self.cli(), 2)
        self.assertFalse(self.output.exists())
        self.assertTrue(captures and all(x.closed for x in captures))

    def test_snapshot_storage_failures_create_no_report_and_close_handles(self):
        real_temp = tempfile.TemporaryFile
        for failure in ("short_write", "disk_full", "read_error"):
            with self.subTest(failure=failure):
                captures = []

                def temporary(*args, **kwargs):
                    handle = real_temp(*args, **kwargs)
                    captures.append(handle)

                    class FaultyStorage:
                        def __enter__(self):
                            return self

                        def __exit__(self, *exc):
                            handle.close()

                        def __getattr__(self, name):
                            return getattr(handle, name)

                        def write(self, chunk):
                            if failure == "short_write":
                                return handle.write(chunk[:-1])
                            if failure == "disk_full":
                                raise OSError("injected disk full")
                            return handle.write(chunk)

                        def read(self, size=-1):
                            raise OSError("injected snapshot read failure")

                    return FaultyStorage()

                with patch.object(firmware, "BUFFER_LIMIT", 128), \
                        patch("ot_pqc.input_snapshot.tempfile.TemporaryFile", side_effect=temporary):
                    if failure == "read_error":
                        # Exercise the low-level read wrapper directly: the
                        # supervised CLI now transfers an OS read-only handle.
                        with self.assertRaises(ProbeError):
                            firmware.scan_firmware_file(self.source)
                    else:
                        self.assertEqual(self.cli(), 2)
                self.assertFalse(self.output.exists())
                self.assertTrue(captures and all(x.closed for x in captures))

    def test_capture_closes_and_expected_hash_failure_preserves_source(self):
        with self.capture() as snapshot:
            reader = snapshot.stream
            self.assertEqual(snapshot.stream.read(5), self.original[:5])
        with self.assertRaises(ProbeError):
            reader.read(1)
        with self.assertRaises(ProbeError):
            firmware.scan_firmware_file(self.source, expected_sha256="0" * 64)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_raw_small_and_large_input_keep_hashes_and_unknown_authenticity(self):
        payload = b"openssl synthetic firmware data"
        self.source.write_bytes(payload)
        for threshold in (8, 128):
            with self.subTest(threshold=threshold), patch.object(firmware, "BUFFER_LIMIT", threshold):
                finding = firmware.scan_firmware_file(self.source)
                self.assertEqual(finding["file_sha256"], hashlib.sha256(payload).hexdigest())
                self.assertEqual(finding["hash_bytes_read"], len(payload))
                self.assertEqual(finding["input_consistency"]["source_authenticity"], "unknown")
                self.assertEqual(finding["inspection_mode"],
                                 "hash_only" if threshold < len(payload) else "bounded_static")

    def test_success_closes_snapshot_and_preserves_source(self):
        self.assertEqual(self.cli(), 0)
        report = json.loads(self.output.read_text())
        self.assertEqual(report["overall_pqc_readiness"], "unknown")
        self.assertEqual(self.source.read_bytes(), self.original)


if __name__ == "__main__":
    unittest.main()
