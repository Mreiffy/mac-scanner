import contextlib
import errno
import json
import os
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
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

    def test_local_daily_header_version_and_publish_time(self):
        database = self.data / "definitions"
        database.mkdir(parents=True)
        self.assertEqual(scanner.definition_health(self.data)["missing"], list(scanner.DATABASES))
        for ext, version, epoch in [("cld", 22, "1700000000"), ("cvd", 21, "1690000000")]:
            header = f"ClamAV-VDB:human-readable:{version}:100:90:checksum:signature:publisher:{epoch}"
            (database / ("daily." + ext)).write_bytes(header.encode().ljust(512) + b"contents")
        health = scanner.definition_health(self.data)
        self.assertEqual(health["daily"], {"version": "22", "published": "2023-11-14T22:13:20+00:00"})
        self.assertEqual(health["missing"], ["main", "bytecode"])
        self.assertNotIn("success", health)
        (database / "daily.cld").write_bytes(b"ClamAV-VDB:old-format:23")
        self.assertEqual(scanner.definition_health(self.data)["daily"], {"version": "23"})

    def test_failed_update_preserves_verified_check_until_a_success(self):
        success = {"checked":"2025-01-01T00:00:00+00:00", "versions":{"daily":"42"}}
        prior = scanner.new_report("quick", [])
        prior["definitions"] = success
        scanner.save(prior, self.data / "history")
        self.assertEqual(scanner.last_check(self.data), {"success": success})
        message = "WARNING: You are still on cool-down until after: 2030-12-03 08:30:00"
        with self.assertRaises(scanner.UpdateFailure) as failed:
            self.update(message)
        self.assertEqual(failed.exception.retry_after, "2030-12-03T08:30:00+00:00")
        with patch.object(scanner, "update_definitions", side_effect=failed.exception), \
             patch.object(scanner, "private_engine") as engine:
            report = scanner.run_scan("quick", [], lambda _: None, self.data)
        engine.assert_not_called()
        self.assertEqual(scanner.last_check(self.data), {"success": success, "failure": report["definition_failure"]})
        with patch.object(scanner, "update_definitions", return_value={"checked": scanner.now(), "versions":{"daily":"43"}}):
            result = scanner.check_for_scan({}, self.root, self.root, self.data)
        self.assertEqual(scanner.last_check(self.data), {"success": result})

    def test_coverage_counts_past_example_limit_and_preserves_other_categories(self):
        for n in range(scanner.MAX_COVERAGE_EXAMPLES + 3):
            os.mkfifo(self.files / str(n))
        missing = self.files / "missing"
        r = scanner.new_report("custom", [self.files, missing])
        scanner.scan_paths("fixture", [self.files, missing], r, lambda _: None, set())
        self.assertEqual(r["coverage"], {"special": scanner.MAX_COVERAGE_EXAMPLES + 3, "missing": 1})
        self.assertEqual(r["skipped"], sum(r["coverage"].values()))
        self.assertEqual(len(r["issues"]), scanner.MAX_COVERAGE_EXAMPLES + 1)
        self.assertIn(str(missing), [issue["path"] for issue in r["issues"]])

    def test_multiple_inspection_limits_on_one_file_count_once(self):
        path = self.files / "partial"
        path.touch()
        r = scanner.new_report("custom", [path])
        with patch.object(scanner, "inspect_file", return_value=("skipped", "Heuristics.Encrypted.Zip")), \
             patch.object(scanner, "inspect_resource_fork", return_value=("skipped", "Heuristics.Limits.Exceeded.MaxScanSize")):
            scanner.scan_paths("fixture", [path], r, lambda _: None, set())
        self.assertEqual((r["coverage"], r["skipped"], r["checked"]), ({"encrypted": 1}, 1, 0))
        self.assertIn("MaxScanSize", r["issues"][0]["reason"])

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

    def test_each_mode_scans_its_own_targets_after_update(self):
        disk = self.root / "startup"
        home = disk / "Users/fixture"
        data_volume = disk / "System/Volumes/Data"
        quick = [home/"Downloads/inbox", home/"Library/LaunchAgents/agent",
                 disk/"Library/LaunchDaemons/daemon"]
        system = disk/"System/Library/system-file"
        data = data_volume/"private/data-file"
        external = disk/"Volumes/USB/selected.txt"
        network = data_volume/"Network/share/remote.txt"
        for path in [*quick, system, data, external, network]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(path.name)
        for scope, selection, expected in [
            ("quick", [], quick), ("home", [], quick[:2]),
            ("custom", [external, home/"Downloads", quick[0]], [external, quick[0]]),
            ("full", [], [*quick, system, data])
        ]:
            with self.subTest(scope=scope):
                seen, events = [], []
                def inspect(_endpoint, fd):
                    self.assertEqual([e["phase"] for e in events if e["event"] == "phase"],
                                     ["updating", "loading", "scanning"])
                    seen.append(os.read(fd, 128).decode())
                    return "clear", ""
                roots = scanner.scan_roots(scope, selection, home, disk)
                with patch.object(scanner, "update_definitions", return_value={"versions": {}}), \
                     patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
                     patch.object(scanner, "inspect_file", side_effect=inspect):
                    r = scanner.run_scan(scope, roots, events.append, self.data)
                self.assertEqual((r["state"], r["skipped"], r["checked"]), ("finished", 0, len(expected)))
                self.assertCountEqual(seen, [p.name for p in expected])
                self.assertEqual(events[0]["scope"], scope)
                self.assertTrue(any(e["event"] == "progress" for e in events))

    def test_full_scan_bounds_and_partial_directory_coverage(self):
        labels = ["local", "denied/file", "mounted/file", "cloud/file", "placeholder"]
        for label in labels:
            path = self.files/label
            path.parent.mkdir(exist_ok=True)
            path.touch()
        denied = (self.files/"denied").stat()
        real_list, real_stat = os.listdir, os.stat
        def listing(fd):
            if os.path.samestat(os.fstat(fd), denied):
                raise PermissionError(errno.EACCES, "Permission denied")
            return real_list(fd)
        def metadata(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if isinstance(path, str) and kwargs.get("dir_fd") is not None:
                if path == "mounted":
                    return SimpleNamespace(st_dev=info.st_dev + 1)
                if path in ("cloud", "placeholder"):
                    return SimpleNamespace(st_dev=info.st_dev, st_mode=info.st_mode, st_flags=scanner.SF_DATALESS)
            return info
        r = scanner.new_report("full", [self.files])
        with patch.object(os, "listdir", side_effect=listing), patch.object(os, "stat", side_effect=metadata), \
             patch.object(scanner, "inspect_file", return_value=("clear", "")):
            scanner.scan_paths("fixture", [self.files], r, lambda e: None, set())
        self.assertEqual((r["checked"], r["skipped"]), (1, 3))
        self.assertEqual(r["coverage"], {"cloud": 2, "folder_access": 1})
        self.assertCountEqual([Path(i["path"]).name for i in r["issues"]], ["cloud", "placeholder", "denied"])

    def test_full_scan_visits_a_directory_identity_once(self):
        (self.files/"item").touch()
        alias = self.root/"alternate"
        alias.symlink_to(self.root, target_is_directory=True)
        roots = [self.files, alias/self.files.name]
        r = scanner.new_report("full", roots)
        with patch.object(scanner, "inspect_file", return_value=("clear", "")) as inspect:
            scanner.scan_paths("fixture", roots, r, lambda e: None, set())
        inspect.assert_called_once()
        self.assertEqual(r["checked"], 1)

    def test_transport_error_stops_full_scan(self):
        (self.files/"item").touch()
        with patch.object(scanner, "update_definitions", return_value={}), \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
             patch.object(scanner, "inspect_file", side_effect=ConnectionResetError("Engine disconnected")):
            r = scanner.run_scan("full", [self.files], lambda e: None, self.data)
        self.assertEqual((r["state"], r["checked"]), ("failed", 0))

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

    def test_skill_preflight_runs_during_full_scan_and_serializes_definition_loading(self):
        self.data.mkdir()
        def exclusive_available(path):
            with path.open("a") as check:
                try:
                    scanner.fcntl.flock(check, scanner.fcntl.LOCK_EX | scanner.fcntl.LOCK_NB)
                    return True
                except BlockingIOError:
                    return False
        @contextlib.contextmanager
        def engine(*args):
            self.assertFalse(exclusive_available(self.data/"definitions.lock"))
            yield "test"
        def inspect(*args):
            self.assertTrue(exclusive_available(self.data/"definitions.lock"))
            self.assertFalse(exclusive_available(self.data/"preflight-scan.lock"))
        with (self.data/"scan.lock").open("a") as normal, patch.object(scanner,"check_for_scan",return_value={}), \
                patch.object(scanner,"private_engine",engine), patch.object(scanner,"scan_paths",inspect):
            scanner.fcntl.flock(normal,scanner.fcntl.LOCK_EX)
            report = scanner.run_scan("custom",[self.files],lambda e: None,self.data,preflight=True)
        self.assertEqual(report["state"],"finished")
        self.assertFalse((self.data/"history").exists())

    def test_pause_is_scoped_to_the_current_scan_and_keeps_buffered_commands(self):
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as reader, os.fdopen(write_fd, "wb", buffering=0) as writer:
            commands = scanner.WindowCommands(reader)
            events = []
            writer.write(b'{"id":"scan","scope":"quick","paths":[]}\n{"id":"prior","paused":true}\n'
                         b'{"id":"scan","paused":true}\n{"id":"scan","paused":false}\n')
            self.assertEqual(commands.receive()["scope"], "quick")
            commands.checkpoint("scan", events.append)
            self.assertEqual(events, [{"event":"scanPaused","paused":value,"id":"scan"} for value in (True,False)])
            writer.write(b'{"id":"scan","paused":')
            self.assertIsNone(commands.receive(0))
            writer.write(b'true}\n')
            writer.close()
            with self.assertRaises(KeyboardInterrupt):
                commands.checkpoint("scan", events.append)
            self.assertTrue(events[-1]["paused"])

    def test_large_window_request(self):
        request = {"id":"scan", "paths":["/sample/file.txt"] * 10000}
        with tempfile.TemporaryFile() as stream:
            stream.write(json.dumps(request).encode() + b"\n")
            stream.seek(0)
            self.assertEqual(scanner.WindowCommands(stream).receive(), request)

    def test_window_engine_reuses_only_the_verified_unchanged_database(self):
        database = self.data / "definitions"
        database.mkdir(parents=True)
        for name in scanner.DATABASES:
            (database / (name + ".cvd")).write_bytes(b"database fixture")
        (self.files / "one").touch()
        definitions = {"versions": dict.fromkeys(scanner.DATABASES, "1")}
        loads, releases = [], []
        @contextlib.contextmanager
        def engine(_, scratch):
            loads.append(scratch)
            try:
                yield str(scratch / "engine.sock")
            finally:
                releases.append(scratch)
        pool = scanner.WindowEngine()
        self.addCleanup(pool.close)
        with patch.object(scanner, "private_engine", side_effect=engine), patch.object(scanner, "reply", return_value="PONG"), \
             patch.object(scanner.socket, "socket"), patch.object(scanner, "executable", return_value=__file__), \
             patch.object(scanner, "inspect_file", return_value=("clear", "")) as inspect, \
             patch.object(scanner, "update_definitions", return_value=definitions) as update:
            def run():
                return scanner.run_scan("custom", [self.files], lambda _:None, self.data, pool)
            self.assertFalse(run()["engine_reused"])
            self.assertTrue(run()["engine_reused"])
            (database / "daily.cvd").write_bytes(b"replacement with the same version")
            self.assertFalse(run()["engine_reused"])
            pool.deadline = 0
            self.assertFalse(run()["engine_reused"])
            self.assertEqual(inspect.call_count, 4)
            self.assertEqual(len(loads), 3)
            update.side_effect = RuntimeError("offline")
            self.assertEqual(run()["state"], "failed")
            self.assertEqual(update.call_count, 5)
            self.assertEqual(inspect.call_count, 4)
            self.assertEqual(releases, loads)
            self.assertIsNone(pool.endpoint)

    def test_truncated_engine_reply_is_an_error(self):
        one, two = socket.socketpair()
        with one, two:
            two.sendall(b"fd[2]: OK")
            two.shutdown(socket.SHUT_WR)
            with self.assertRaises(RuntimeError):
                scanner.reply(one)


if __name__ == "__main__":
    unittest.main()
