"""Real file/link/race and failed-publication protection for report outputs."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ot_pqc import safe_output as safe
from ot_pqc.cli import main
import verify_environment


class SafeOutputTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        self.output=self.root/"report.json"

    def no_staging(self, directory=None):
        self.assertEqual(list((directory or self.root).glob(".ot-pqc-*.tmp")),[])

    def fixture_command(self, command):
        # Native Windows tools may emit an OEM/ANSI code page even when Python
        # defaults to UTF-8. Keep diagnostics as bytes; no text is parsed here.
        result=subprocess.run(command,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,repr((result.stdout,result.stderr)))
        return result

    def directory_link(self, link, target):
        if os.name=="nt":
            self.fixture_command(["cmd.exe","/d","/c","mklink","/J",str(link),str(target)])
        else:
            link.symlink_to(target,target_is_directory=True)
        self.addCleanup(lambda:os.rmdir(link) if os.name=="nt" else link.unlink())
        self.assertTrue(os.path.samefile(link,target))

    def test_native_fixture_output_preserves_non_utf8_bytes_and_failure_status(self):
        # CP950 byte sequences are deliberately invalid UTF-8. Exercise a real
        # subprocess through the same capture path as mklink, not a mocked run.
        command=[sys.executable,"-c",
                 "import os,sys; os.write(1,bytes.fromhex('a4a4a4e5')); "
                 "os.write(2,bytes.fromhex('b4fab8d5')); sys.exit(int(sys.argv[1]))"]
        result=self.fixture_command([*command,"0"])
        self.assertEqual(result.stdout,bytes.fromhex("a4a4a4e5"))
        self.assertEqual(result.stderr,bytes.fromhex("b4fab8d5"))
        with self.assertRaises(self.failureException) as failure:
            self.fixture_command([*command,"7"])
        self.assertIn("7 != 0",str(failure.exception))
        self.assertIn(repr(result.stdout),str(failure.exception))
        self.assertIn(repr(result.stderr),str(failure.exception))

    def test_new_report_is_complete_and_existing_regular_file_is_preserved(self):
        safe.write_new(self.output,b'{"complete":true}\n')
        self.assertEqual(self.output.read_bytes(),b'{"complete":true}\n')
        with self.assertRaisesRegex(safe.OutputError,"already exists"):
            safe.write_new(self.output,b"replacement")
        self.assertEqual(self.output.read_bytes(),b'{"complete":true}\n')
        self.no_staging()

    def test_existing_hardlink_cannot_overwrite_an_input(self):
        source=self.root/"input.bin"
        source.write_bytes(b"original input")
        os.link(source,self.output)
        with self.assertRaisesRegex(safe.OutputError,"already exists"):
            safe.write_new(self.output,b"report")
        self.assertEqual(source.read_bytes(),b"original input")
        self.assertEqual(self.output.read_bytes(),b"original input")

    def test_linked_parent_and_existing_directory_are_rejected(self):
        target=self.root/"target"
        target.mkdir()
        linked=self.root/"linked"
        self.directory_link(linked,target)
        with self.assertRaises((OSError,safe.OutputError)):
            safe.write_new(linked/"report.json",b"report")
        self.assertFalse((target/"report.json").exists())
        with self.assertRaises(safe.OutputError):
            safe.write_new(target,b"report")

    def test_destination_appearing_at_publication_is_preserved(self):
        actual=safe._Parent.link
        def raced(parent,source,target):
            self.output.write_bytes(b"concurrent existing file")
            return actual(parent,source,target)
        with patch.object(safe._Parent,"link",raced):
            with self.assertRaises(FileExistsError):
                safe.write_new(self.output,b"new report")
        self.assertEqual(self.output.read_bytes(),b"concurrent existing file")
        self.no_staging()

    def test_staging_collision_never_truncates_the_existing_file(self):
        source=self.root/"source.bin"
        source.write_bytes(b"preserved source")
        staging=self.root/".ot-pqc-collision.tmp"
        os.link(source,staging)
        with patch.object(safe.secrets,"token_hex",return_value="collision"):
            with self.assertRaises(FileExistsError):
                safe.write_new(self.output,b"new report")
        self.assertFalse(self.output.exists())
        self.assertEqual(staging.read_bytes(),b"preserved source")
        self.assertEqual(source.read_bytes(),b"preserved source")

    def test_disk_or_producer_failure_never_publishes_partial_outputs(self):
        with patch.object(safe.os,"fsync",side_effect=OSError("injected fsync failure")):
            with self.assertRaises(OSError):
                safe.write_new(self.output,b"new report")
        self.assertFalse(self.output.exists())
        self.no_staging()
        def incomplete(stream):
            stream.write(b"partial ZIP")
            raise OSError("injected archive producer failure")
        with self.assertRaises(OSError):
            safe.publish_new(self.output,incomplete)
        self.assertFalse(self.output.exists())
        self.no_staging()

    def test_checkpoint_updates_require_the_original_owned_identity(self):
        owner=safe.OutputOwner()
        owner.write(self.output,b"first")
        owner.write(self.output,b"second")
        with patch.object(safe.os,"fsync",side_effect=OSError("injected failure")):
            with self.assertRaises(OSError):owner.write(self.output,b"third")
        self.assertEqual(self.output.read_bytes(),b"second")
        moved=self.root/"retained.json"
        self.output.rename(moved)
        self.output.write_bytes(b"different existing file")
        with self.assertRaisesRegex(safe.OutputError,"checkpoint changed"):
            owner.write(self.output,b"overwrite")
        self.assertEqual(moved.read_bytes(),b"second")
        self.assertEqual(self.output.read_bytes(),b"different existing file")
        self.no_staging()

    def test_checkpoint_with_an_added_hardlink_stops_without_truncation(self):
        owner=safe.OutputOwner()
        owner.write(self.output,b"first")
        alias=self.root/"alias.json"
        os.link(self.output,alias)
        with self.assertRaisesRegex(safe.OutputError,"checkpoint changed"):
            owner.write(self.output,b"second")
        self.assertEqual(alias.read_bytes(),b"first")
        self.assertEqual(self.output.read_bytes(),b"first")

    def test_parent_rename_is_blocked_or_detected_before_publication(self):
        directory=self.root/"parent"
        directory.mkdir()
        moved=self.root/"moved"
        output=directory/"report.json"
        def producer(stream):
            stream.write(b"complete report")
            if os.name=="nt":
                with self.assertRaises(PermissionError):directory.rename(moved)
            else:
                directory.rename(moved)
                directory.mkdir()
                (directory/"decoy").write_bytes(b"preserved")
        if os.name=="nt":
            safe.publish_new(output,producer)
            self.assertEqual(output.read_bytes(),b"complete report")
            directory.rename(moved)  # All guard handles were released.
        else:
            with self.assertRaisesRegex(safe.OutputError,"parent changed"):
                safe.publish_new(output,producer)
            self.assertFalse(output.exists())
            self.assertFalse((moved/"report.json").exists())
            self.assertEqual((directory/"decoy").read_bytes(),b"preserved")
        self.no_staging(moved)

    def test_unsupported_publication_does_not_fall_back_to_direct_writes(self):
        with patch.object(safe.os,"link",side_effect=NotImplementedError("unsupported")):
            with self.assertRaisesRegex(safe.OutputError,"cannot atomically publish"):
                safe.write_new(self.output,b"new report")
        self.assertFalse(self.output.exists())
        self.no_staging()

    def test_cli_refuses_existing_output_before_parsing_or_active_probing(self):
        self.output.write_bytes(b"existing report")
        common=["--asset-id","TEST","--model","fixture","--firmware","1"]
        cases=[["cert","missing.pem",*common],["firmware","missing.bin",*common],
               ["probe","tls","127.0.0.1",*common],["pack","missing.json"],
               ["export-cbom","missing.json"],["compare-firmware","old.json","new.json"]]
        with patch("socket.create_connection",side_effect=AssertionError("must not connect")):
            for args in cases:
                with self.subTest(command=args[0]):
                    self.assertEqual(main([*args,"--output",str(self.output)]),2)
                    self.assertEqual(self.output.read_bytes(),b"existing report")

    def test_environment_report_does_not_overwrite_a_previous_report(self):
        self.output.write_bytes(b"existing environment report")
        self.assertEqual(verify_environment.main(["--output",str(self.output)]),2)
        self.assertEqual(self.output.read_bytes(),b"existing environment report")

    def test_result_reader_rejects_hardlinks_and_detects_or_blocks_modification(self):
        self.output.write_bytes(b"report")
        alias=self.root/"alias.json"
        os.link(self.output,alias)
        with self.assertRaises(safe.OutputError):
            with safe.read_output(self.output):self.fail("linked file must not be read")
        alias.unlink()
        if os.name=="nt":
            with safe.read_output(self.output) as stream:
                self.assertEqual(stream.read(),b"report")
                with self.assertRaises(PermissionError):self.output.write_bytes(b"changed")
        else:
            with self.assertRaisesRegex(safe.OutputError,"changed while"):
                with safe.read_output(self.output) as stream:
                    self.assertEqual(stream.read(),b"report")
                    self.output.write_bytes(b"changed report length")

    def test_windows_stream_device_and_ambiguous_names_are_rejected(self):
        for name in ("report.json:stream","CON","NUL.txt","folder./report.json",
                     "folder /report.json",r"C:relative.json",r"\\?\C:\report.json"):
            with self.subTest(name=name),patch.object(safe.sys,"platform","win32"):
                with self.assertRaises(safe.OutputError):safe._path(name)


if __name__=="__main__":
    unittest.main()
