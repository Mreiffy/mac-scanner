import contextlib
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import scanner


class FakeUpdate:
    def __init__(self, output, code=0):
        self.output = output.encode()
        self.returncode = code

    def communicate(self, timeout):
        return self.output, None

    def poll(self):
        return self.returncode


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.files = self.root / "samples"
        self.files.mkdir()

    def update(self, lines, code=0, available=scanner.DATABASES):
        for name in available:
            (self.root / (name + ".cvd")).touch()
        with patch.object(scanner, "executable", return_value="freshclam"), \
             patch.object(scanner.subprocess, "Popen", return_value=FakeUpdate(lines, code)):
            return scanner.update_definitions(self.root, self.root)

    def test_updated_and_current_are_both_valid(self):
        output = ("main.cvd database is up-to-date (version: 63)\n"
                  "bytecode.cvd updated (version: 339)\n"
                  "daily.cld updated (version: 28199)")
        self.assertEqual(self.update(output)["versions"]["daily"], "28199")

    def test_zero_exit_without_confirmation_blocks_scan(self):
        with self.assertRaisesRegex(RuntimeError, "cool-down until"):
            self.update("WARNING: You are still on cool-down until after: tomorrow")

    def test_nonzero_update_blocks_scan(self):
        positive = "\n".join(f"{n}.cvd updated (version: 2)" for n in scanner.DATABASES)
        with self.assertRaises(RuntimeError):
            self.update(positive, 1)

    def test_missing_database_blocks_scan(self):
        positive = "\n".join(f"{n}.cvd updated (version: 2)" for n in scanner.DATABASES)
        with self.assertRaises(RuntimeError):
            self.update(positive, available=["main"])

    def test_each_run_checks_first_and_records_failures(self):
        with patch.object(scanner, "update_definitions", side_effect=RuntimeError("Offline")) as refresh, \
             patch.object(scanner, "private_engine") as engine:
            for _ in range(2):
                r = scanner.run_scan("custom", [self.files], lambda e: None, self.data)
                self.assertEqual((r["state"], r["checked"], r["definitions"]), ("failed", 0, None))
            self.assertEqual(refresh.call_count, 2)
            engine.assert_not_called()
            self.assertEqual(len(list((self.data / "history").glob("*.json"))), 2)

    def test_scope_coverage_and_symlinks(self):
        (self.files / "flag\nme").write_text("marker")
        (self.files / "clean").write_text("sample")
        (self.files / "link").symlink_to(self.root)
        os.mkfifo(self.files / "pipe")
        with (self.files / "large").open("wb") as f:
            f.truncate(scanner.FILE_LIMIT + 1)
        def engine(_endpoint, fd):
            if os.read(fd, 64) == b"marker":
                return "detected", "Test.Marker"
            return "clear", ""
        with patch.object(scanner, "update_definitions", return_value={"checked": scanner.now(), "versions": {}}), \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("endpoint")), \
             patch.object(scanner, "inspect_file", side_effect=engine):
            r = scanner.run_scan("custom", [self.files, self.root / "missing"], lambda e: None, self.data)
        self.assertEqual((r["state"], r["checked"], r["detections"], r["skipped"], r["links"]),
                         ("finished", 2, 1, 3, 1))
        self.assertEqual(r["findings"][0]["path"], str(self.files / "flag\nme"))

    def test_replaced_path_is_reported_as_uninspected(self):
        path = self.files/"document"
        path.write_text("first version")
        def replace(_endpoint, _fd):
            path.rename(self.root/"moved")
            path.write_text("new version")
            return "clear", ""
        r = scanner.new_report("custom", [path])
        with patch.object(scanner, "inspect_file", side_effect=replace):
            scanner.scan_paths("fixture", [path], r, lambda e: None, set())
        self.assertEqual((r["checked"], r["skipped"]), (0, 1))

    def test_overlapping_selections_check_each_file_once(self):
        folder = self.files/"nested"
        folder.mkdir()
        path = folder/"sample"
        path.write_text("fixture")
        targets = [path, folder, self.files]
        r = scanner.new_report("custom", targets)
        with patch.object(scanner, "inspect_file", return_value=("detected", "Test")) as inspect:
            scanner.scan_paths("fixture", targets, r, lambda e: None, set())
        inspect.assert_called_once()
        self.assertEqual((r["checked"], r["detections"]), (1, 1))

    def test_explicit_alias_to_private_scanner_data_is_excluded(self):
        self.data.mkdir()
        entry = self.data/"private-report"
        entry.write_text("fixture")
        alias = self.files/"alias"
        alias.symlink_to(self.data, target_is_directory=True)
        target = alias/entry.name
        r = scanner.new_report("custom", [target])
        with patch.object(scanner, "inspect_file") as inspect:
            scanner.scan_paths("fixture", [target], r, lambda e: None, {self.data})
        inspect.assert_not_called()
        self.assertEqual(r["skipped"], 1)

    def test_reports_findings_when_history_write_fails(self):
        sample = self.files/"harmless"
        sample.write_text("fixture")
        events = []
        with patch.object(scanner, "update_definitions", return_value={}), \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("endpoint")), \
             patch.object(scanner, "inspect_file", return_value=("detected","Test.Marker")), \
             patch.object(scanner, "save", side_effect=OSError("test volume full")):
            r = scanner.run_scan("custom", [sample], events.append, self.data)
        self.assertEqual(r["detections"], 1)
        self.assertFalse(r["saved"])
        self.assertEqual(events[-1], {"event":"result","report":r})

    def test_competing_scan_leaves_running_scan_alone(self):
        self.data.mkdir()
        with (self.data / "scan.lock").open("w") as lock, patch.object(scanner, "update_definitions") as update:
            scanner.fcntl.flock(lock, scanner.fcntl.LOCK_EX)
            r = scanner.run_scan("custom", [self.files], lambda e: None, self.data)
            update.assert_not_called()
            self.assertIn("already running", r["message"])

    def test_truncated_engine_reply_is_an_error(self):
        one, two = socket.socketpair()
        with one, two:
            two.sendall(b"fd[2]: OK")
            two.shutdown(socket.SHUT_WR)
            with self.assertRaises(RuntimeError):
                scanner.reply(one)


if __name__ == "__main__":
    unittest.main()
