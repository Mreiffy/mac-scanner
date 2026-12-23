import contextlib
import errno
import json
import os
import signal
import select
import shutil
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import scanner
import care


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

    def test_manual_scan_resolves_only_complete_download_checks(self):
        checked, missed, other = self.files/"ok", self.files/"too large", self.root/"not selected"
        checked.write_bytes(b"sample")
        other.write_bytes(b"other")
        with missed.open("wb") as stream:
            stream.truncate(scanner.FILE_LIMIT + 1)
        events = []
        with patch.object(scanner, "update_definitions", return_value={}), \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
             patch.object(scanner, "inspect_file", return_value=("clear","")) as inspect:
            report = scanner.run_scan("quick", [self.files], events.append, self.data,
                                      recheck_downloads=[other, checked, missed])
        self.assertEqual((report["state"], report["checked"], report["skipped"]), ("finished", 1, 1))
        self.assertEqual(events[-1]["recheckedDownloads"], [1])
        self.assertNotIn("recheckedDownloads", report)
        self.assertNotIn(str(other), json.dumps(events))
        self.assertEqual(json.loads((self.data/"history"/(report["id"]+".json")).read_text()), report)
        inspect.assert_called_once()

    def test_partial_detection_cancel_error_and_unsaved_scan_keep_download_warning(self):
        path = self.files/"candidate"
        path.touch()
        for failure in ("partial", "cancel", "error", "unsaved"):
            events = []
            result = scanner.Inspection(checked=True)
            if failure == "partial":
                result.finding = {"path":str(path), "reason":"Test"}
                result.issue = ("Resource fork not checked", "access")
            with self.subTest(failure=failure), patch.object(scanner, "update_definitions", return_value={}), \
                 patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
                 patch.object(scanner, "inspect_candidate", return_value=result), \
                 patch.object(scanner, "save", side_effect=OSError("full") if failure=="unsaved" else None), \
                 patch.object(scanner, "next_completed", wraps=scanner.next_completed,
                              side_effect={"cancel":KeyboardInterrupt(), "error":OSError("stopped")}.get(failure)):
                report = scanner.run_scan("custom", [path], events.append, self.data, recheck_downloads=[path])
                self.assertFalse(events[-1].get("recheckedDownloads"))
                if failure == "partial":
                    self.assertEqual((report["detections"], report["skipped"]), (1, 1))
                if failure == "unsaved":
                    self.assertFalse(report["saved"])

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
        real_list, real_stat = os.scandir, os.stat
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
        with patch.object(os, "scandir", side_effect=listing), patch.object(os, "stat", side_effect=metadata), \
             patch.object(scanner, "inspect_file", return_value=("clear", "")):
            scanner.scan_paths("fixture", [self.files], r, lambda e: None, set())
        self.assertEqual((r["checked"], r["skipped"]), (1, 3))
        self.assertEqual(r["coverage"], {"cloud": 2, "folder_access": 1})
        self.assertCountEqual([Path(i["path"]).name for i in r["issues"]], ["cloud", "placeholder", "denied"])

    def test_recent_limits_only_downloads_and_quick_still_scans_every_age(self):
        downloads = self.root / "Downloads"
        startup = self.root / "Library/LaunchAgents"
        (downloads / "nested").mkdir(parents=True)
        startup.mkdir(parents=True)
        for item in (startup/"agent", downloads/"older", downloads/"nested"/"fresh", downloads/"touched"):
            item.write_text(item.name)
        (downloads/"link").symlink_to(downloads/"older")
        # Move the clock forward. Even the old startup file must be checked.
        now = time.time() + scanner.RECENT_SECONDS + 100
        os.utime(downloads/"nested"/"fresh", (now, now))
        real_stat = os.stat
        def metadata(path, *args, **kwargs):
            st = real_stat(path, *args, **kwargs)
            if path == "touched" and kwargs.get("dir_fd") is not None:
                # Metadata change with a preserved, older modification date.
                return SimpleNamespace(st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino,
                                       st_size=st.st_size, st_ctime=now, st_mtime=st.st_mtime)
            return st
        for scope in ("recent", "quick"):
            roots = scanner.scan_roots(scope, [], self.root, self.root/"system")
            r = scanner.new_report(scope, roots)
            seen = []
            def inspect(_, fd):
                seen.append(os.read(fd, 100).decode())
                return "clear", ""
            with patch.object(scanner.time, "time", return_value=now), \
                 patch.object(os, "stat", side_effect=metadata), \
                 patch.object(scanner, "worker_budget", return_value=1), \
                 patch.object(scanner, "inspect_file", side_effect=inspect):
                scanner.scan_paths("fixture", roots, r, lambda _:None, set())
            self.assertEqual(seen[0], "agent")
            self.assertCountEqual(seen, ["agent", "fresh", "touched"] + (["older"] if scope == "quick" else []))
            self.assertEqual((r["checked"], r["skipped"], r["links"]), (len(seen), 0, 1))
            if scope == "recent":
                self.assertEqual(r["olderDownloads"], 1)
                self.assertIn("since", r)
            else:
                self.assertNotIn("olderDownloads", r)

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

    def test_session_keeps_request_numbers_and_rejects_mismatches(self):
        with patch.object(scanner.socket,"socket") as make:
            socket = make.return_value
            socket.sendmsg.return_value = 1
            socket.recv.side_effect = [b"1: fd[1]: OK\0", b"2: fd[1]: Fixture FOUND\0",
                                       b"2: fd[1]: OK\0"]
            session = scanner.WorkerConnections("fixture")
            self.assertEqual(scanner.inspect_file(session,1), ("clear",""))
            self.assertEqual(scanner.inspect_file(session,1), ("detected","Fixture"))
            with self.assertRaises(RuntimeError):
                scanner.inspect_file(session,1)
            self.assertEqual(socket.connect.call_count,1)
            self.assertEqual(socket.sendmsg.call_count,3)

    def test_bounded_parallel_workers_return_every_finding_once(self):
        rendezvous = threading.Barrier(3, timeout=5)
        coordinator = threading.get_ident()
        lock = threading.Lock()
        active = peak = 0
        events = []
        for i in range(12):
            folder = self.files / str(i)
            folder.mkdir()
            (folder/"item").write_text(str(i))

        def inspect(endpoint, fd):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(active, peak)
            try:
                rendezvous.wait()
                return "detected", os.read(fd, 10).decode()
            finally:
                with lock:
                    active -= 1

        r = scanner.new_report("full", [self.files])
        with patch.object(scanner, "worker_budget", return_value=3), \
             patch.object(scanner, "inspect_file", side_effect=inspect):
            scanner.scan_paths("fixture", [self.files], r, lambda _:events.append(threading.get_ident()), set())
        self.assertEqual(peak, 3)
        self.assertEqual(set(events), {coordinator})
        self.assertEqual((r["checked"], r["detections"], r["skipped"]), (12, 12, 0))
        for hit in r["findings"]:
            f = Path(hit["path"])
            self.assertEqual(hit["reason"], f.read_text())
            self.assertEqual(hit["parent"][1], str(f.parent.stat().st_ino))

    def test_every_match_remains_actionable_beyond_the_first_250(self):
        for count in (251, 1000):
            folder = self.files / str(count)
            folder.mkdir()
            for index in range(count):
                (folder / str(index)).write_text(str(index))
            report = scanner.new_report("custom", [folder])
            with patch.object(scanner, "inspect_file", return_value=("detected","Fixture")):
                scanner.scan_paths("fixture", [folder], report, lambda _:None, set())
            self.assertEqual((report["detections"], len(report["findings"])), (count,count))
            scanner.save(report, self.data/"history")
            ref = {"source":"finding","id":report["id"],"index":count-1}
            target = Path(report["findings"][-1]["path"])
            self.assertEqual(care.find_item(self.data, ref)["path"], str(target))
            care.execute(self.data, ref, "quarantine", str(target), [])
            self.assertFalse(target.exists())
            self.assertTrue(Path(report["findings"][0]["path"]).exists())
            item, = care.vault_list(self.data)
            self.assertEqual(item["finding"], ref)
            care.execute(self.data, {"source":"vault","id":item["id"]}, "restore", str(target), [])
            self.assertEqual(target.read_text(), target.name)

    def test_longer_retention_needs_consent_and_normal_memory_pressure(self):
        engine = scanner.WindowEngine()
        with patch.object(scanner.sys,"platform","darwin"), patch.object(
                scanner.subprocess, "check_output",side_effect=["1\n","2\n",OSError()]) as status:
            engine.set_retention(None)
            engine.set_retention("yes")
            self.assertEqual(engine.idle_seconds,30)
            status.assert_not_called()
            for expected in [300,30,30]:
                engine.set_retention(True)
                self.assertEqual(engine.idle_seconds,expected)

    def test_quick_rechecks_content_forks_and_versions_even_after_idle(self):
        file = self.files/"sample"
        file.write_text("first")
        db = self.data/"definitions"
        db.mkdir(parents=True)
        daily = db/"daily.cvd"
        daily.write_bytes(b"fixture")
        definitions = {"versions":dict.fromkeys(scanner.DATABASES,"1")}
        engine = scanner.WindowEngine()
        self.addCleanup(engine.close)
        def run(scope="quick"):
            engine.close()  # Model the 30-second idle timeout.
            return scanner.run_scan(scope,[self.files],lambda _:None,self.data,engine)
        with patch.object(scanner, "update_definitions", return_value=definitions) as update, \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
             patch.object(scanner, "executable", return_value=__file__), \
             patch.object(scanner, "inspect_resource_fork", return_value=None) as fork, \
             patch.object(scanner, "inspect_file", return_value=("clear","")) as inspect:
            self.assertEqual(run()["timing"]["reused"],0)
            self.assertEqual(run()["timing"]["reused"],1)
            self.assertEqual(inspect.call_count,1)
            self.assertEqual(run("custom")["timing"]["reused"],0)
            self.assertEqual(run("full")["timing"]["reused"],0)
            fork.return_value = ("detected","Test")
            self.assertEqual(run()["detections"],1)
            fork.return_value = None
            daily.write_bytes(b"new database")
            self.assertEqual(run()["timing"]["reused"],0)
            inspect.return_value = ("detected","Test")
            file.write_text("other")
            self.assertEqual(run()["detections"],1)
            self.assertEqual(run()["detections"],1)
            self.assertEqual(update.call_count,8)
            update.side_effect = RuntimeError("offline")
            self.assertEqual(run()["state"],"failed")
            self.assertEqual(engine.clean,{})

    def test_cancelled_quick_scan_reverifies_completed_files_only(self):
        paths = [self.files / str(n) for n in range(4)]
        for item in paths:
            item.write_text("test data")
        engine = scanner.WindowEngine()
        self.addCleanup(engine.close)
        events = []
        def checkpoint(*_):
            if events[-1]["checked"] == 2:
                raise KeyboardInterrupt
            return 0
        with patch.object(scanner, "worker_budget", return_value=1), \
             patch.object(scanner.time, "monotonic", side_effect=range(2000)), \
             patch.object(scanner, "update_definitions", return_value={}) as update, \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
             patch.object(scanner, "engine_key", return_value=("verified",)), \
             patch.object(scanner, "inspect_file", return_value=("clear", "")) as inspect:
            partial = scanner.run_scan("quick", paths, events.append, self.data, engine, checkpoint=checkpoint)
            self.assertEqual((partial["state"], partial["checked"]), ("cancelled", 2))
            self.assertTrue(events[-1]["canReverify"])
            self.assertIsNone(engine.endpoint)
            self.assertEqual(len(engine.clean), 2)
            paths[0].write_text("different")
            def verdict(_, fd):
                if os.read(fd, 10) == b"different":
                    return "detected", "Test"
                return "clear", ""
            inspect.side_effect = verdict
            result = scanner.run_scan("quick", paths, events.append, self.data, engine)
            self.assertEqual((result["state"], result["checked"], result["detections"]), ("finished", 4, 1))
            self.assertEqual((result["timing"]["reused"], inspect.call_count, update.call_count), (1, 5, 2))
            self.assertEqual(result["findings"][0]["path"], str(paths[0]))

    def test_metadata_alone_is_never_a_cache_hit(self):
        sample = self.files/"content"
        sample.write_text("first")
        meta = sample.stat()
        with sample.open("rb") as f:
            key = scanner.fingerprint(f.fileno(),meta)
            self.assertEqual(f.tell(),0)
        sample.write_text("other")
        with sample.open("rb") as f:
            self.assertNotEqual(scanner.fingerprint(f.fileno(),meta),key)

    def test_skipped_and_changed_files_do_not_enter_cache(self):
        sample = self.files/"item"
        sample.write_text("data")
        def inspect(*args):
            sample.write_text("different")
            return "clear",""
        cache = {}
        for callback in (inspect,lambda *_:("skipped","Encrypted")):
            r = scanner.new_report("quick",[sample])
            with patch.object(scanner,"inspect_file",side_effect=callback):
                scanner.scan_paths("fixture",[sample],r,lambda _:None,set(),cache)
            self.assertEqual((r["skipped"],r["checked"],cache),(1,0,{}))

    def test_power_and_memory_bound_concurrency(self):
        with patch.object(scanner.sys,"platform","darwin"), patch.object(os,"cpu_count",return_value=16), \
             patch.object(scanner.shutil,"disk_usage",return_value=SimpleNamespace(free=20*1024**3)) as usage, \
             patch.object(scanner.subprocess,"check_output") as query:
            for ram, source, mode, workers in [(48,"AC Power","lowpowermode 0",8),
                                               (48,"Battery Power\n84%; discharging","powermode 0",6),
                                               (48,"Battery Power\n20%; discharging","powermode 0",2),
                                               (48,"AC Power","lowpowermode 1",2),
                                               (48,"Battery Power","powermode 1",2),
                                               (8,"AC Power","lowpowermode 0",2)]:
                query.side_effect=[str(ram*1024**3)+"\n1",source,mode]
                self.assertEqual(scanner.worker_budget(),workers)
            query.side_effect=[str(48*1024**3)+"\n2"]
            self.assertEqual(scanner.worker_budget(),1)
            usage.return_value = SimpleNamespace(free=3*1024**3)
            query.side_effect=[str(48*1024**3)+"\n1","AC Power","lowpowermode 0"]
            self.assertEqual(scanner.worker_budget(),1)

    def test_large_files_share_the_bounded_worker_budget(self):
        for index in range(3):
            with (self.files / str(index)).open("wb") as stream:
                stream.truncate(128 * scanner.MIB)
        barrier = threading.Barrier(3, timeout=5)
        def inspect(*_):
            barrier.wait()
            return "clear", ""
        report = scanner.new_report("custom", [self.files])
        with patch.object(scanner, "worker_budget", return_value=3), \
             patch.object(scanner, "inspect_file", side_effect=inspect):
            scanner.scan_paths("fixture", [self.files], report, lambda _:None, set())
        self.assertEqual(report["checked"], 3)
        self.assertEqual(report["timing"]["bytes"], 384 * scanner.MIB)

    def test_expanded_file_limit_and_partial_coverage(self):
        for n in (401 * scanner.MIB, scanner.FILE_LIMIT+1):
            with (self.files / str(n)).open("wb") as stream:
                stream.truncate(n)
        r = scanner.new_report("custom",[self.files])
        with patch.object(scanner,"inspect_file",return_value=("clear","")) as inspect:
            scanner.scan_paths("fixture",[self.files],r,lambda _:None,set())
        self.assertEqual((inspect.call_count,r["checked"],r["coverage"]),(1,1,{"oversized":1}))

    def test_auto_check_only_opens_regular_files_in_downloads(self):
        downloads = self.root/"Downloads"
        downloads.mkdir()
        (downloads/"real").write_text("ordinary")
        (downloads/"folder").mkdir()
        (downloads/"folder/nested").touch()
        (downloads/"link").symlink_to(downloads/"real")
        paths = list(downloads.iterdir())
        r = dict(scanner.new_report("custom",paths),automatic=True)
        with patch.object(Path,"home",return_value=self.root), \
             patch.object(scanner,"inspect_file",return_value=("clear","")) as inspect:
            scanner.scan_paths("fixture",paths,r,lambda _:None,set())
            self.assertEqual((r["checked"],r["coverage"],inspect.call_count),(1,{"changed":2},1))
            with self.assertRaises(ValueError):
                scanner.scan_paths("fixture",[self.root/"elsewhere"],r,lambda _:None,set())

    def test_pause_drains_inflight_inspections_before_acknowledgment(self):
        files = [self.files/f"{n}" for n in range(5)]
        for path in files: path.touch()
        events = []
        seen = []
        def checkpoint(settle, check_cancel):
            if not seen and any(e["inFlight"] for e in events):
                settle()
                seen.append(events[-1])
            return 0
        r = scanner.new_report("custom",files)
        with patch.object(scanner,"worker_budget",return_value=3), \
             patch.object(scanner.time,"monotonic",side_effect=range(1000)), \
             patch.object(scanner,"inspect_file",return_value=("clear","")):
            scanner.scan_paths("fixture",files,r,events.append,set(),checkpoint=checkpoint)
        self.assertEqual((seen[0]["inFlight"],seen[0]["checked"],r["checked"]),(0,1,5))

    def test_cancel_does_not_interrupt_future_locks_or_leave_signals_changed(self):
        prior = signal.getsignal(signal.SIGTERM)
        reached = []
        real_wait = scanner.next_completed
        def during_wait(*args, **kwargs):
            signal.raise_signal(signal.SIGTERM)
            reached.append(True)
            return real_wait(*args,**kwargs)
        (self.files/"sample").touch()
        with patch.object(scanner, "update_definitions", return_value={}), \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
             patch.object(scanner, "inspect_file", return_value=("clear","")), \
             patch.object(scanner,"next_completed",side_effect=during_wait):
            report = scanner.run_scan("custom",[self.files],lambda _:None,self.data)
        self.assertTrue(reached)
        self.assertEqual(report["state"],"cancelled")
        self.assertEqual(signal.getsignal(signal.SIGTERM),prior)

    def test_cancel_while_paused_without_a_resume_command(self):
        events = []
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd,"rb") as reader, os.fdopen(write_fd,"wb",buffering=0) as writer:
            writer.write(b'{"id":"scan","paused":true}\n')
            def emit(event):
                events.append(event)
                signal.raise_signal(signal.SIGTERM)
            with self.assertRaises(KeyboardInterrupt), scanner.inspection_cancellation() as cancel:
                scanner.WindowCommands(reader).checkpoint("scan",emit,check_cancel=cancel)
        self.assertEqual(len(events),1)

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

    def test_scheduled_scan_waits_then_refreshes_once_even_after_wake(self):
        self.data.mkdir()
        waiting = threading.Event()
        results = []
        def emit(event):
            if event.get("phase") == "waiting":
                waiting.set()
        def run():
            results.append(scanner.scheduled_quick(emit, self.data))
        with patch.object(scanner, "scan_roots", return_value=[self.files]) as resolve, \
             patch.object(scanner, "update_definitions", return_value={"versions":{}}) as update, \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
             patch.object(scanner, "inspect_file", return_value=("clear","")):
            with (self.data/"scan.lock").open("a") as foreground:
                scanner.fcntl.flock(foreground, scanner.fcntl.LOCK_EX)
                job = threading.Thread(target=run)
                job.start()
                self.assertTrue(waiting.wait(5))
                (self.files/"arrived").touch()
                self.assertIsNone(scanner.scheduled_quick(emit,self.data))
                resolve.assert_not_called()
                update.assert_not_called()
            job.join(10)
            self.assertFalse(job.is_alive())
            self.assertIsNone(scanner.scheduled_quick(emit,self.data))
            self.assertEqual(update.call_count,1)
            self.assertEqual(len(list((self.data/"history").glob("*.json"))),1)
            self.assertEqual((results[0]["scheduled"],results[0]["state"],results[0]["checked"]),(True,"finished",1))
            scanner.atomic(self.data/"daily-completed.json", "2000-01-01")
            update.side_effect = RuntimeError("offline")
            self.assertEqual(scanner.scheduled_quick(emit,self.data)["state"],"failed")
            update.side_effect = None
            self.assertEqual(scanner.scheduled_quick(emit,self.data)["state"],"finished")

    def test_scheduled_command_cancels_while_waiting_and_releases_lock(self):
        state = self.root/"Library/Application Support/Mac File Scanner"
        state.mkdir(parents=True)
        with (state/"scan.lock").open("a") as busy:
            scanner.fcntl.flock(busy, scanner.fcntl.LOCK_EX)
            with subprocess.Popen([sys.executable,"-IB",scanner.__file__,"--scheduled-quick"],
                                  env=dict(os.environ, HOME=str(self.root)),stdout=subprocess.PIPE) as job:
                try:
                    self.assertTrue(select.select([job.stdout], [], [], 8)[0])
                    self.assertEqual(job.stdout.readline(), b"Waiting for the current scan.\n")
                    job.terminate()
                    self.assertEqual(job.wait(timeout=5), 2)
                    self.assertEqual(job.stdout.read(), b"")
                    with (state/"daily.lock").open("a") as daily:
                        scanner.fcntl.flock(daily, scanner.fcntl.LOCK_EX | scanner.fcntl.LOCK_NB)
                finally:
                    if job.poll() is None: job.kill()
        self.assertFalse((state/"daily-completed.json").exists())
        report = json.loads(next((state/"history").glob("*.json")).read_bytes())
        self.assertEqual(report["state"],"cancelled")

    def test_priority_downloads_recheck_definitions_and_use_only_matching_engine(self):
        downloads = self.root/"Downloads"
        downloads.mkdir()
        sample = downloads/"new"
        sample.write_text("test data")
        self.data.mkdir()
        engine = SimpleNamespace(key="verified",endpoint="socket")
        def run():
            return scanner.run_scan("custom",[sample],lambda _:None,self.data,automatic=True,borrowed=engine)
        with (self.data/"scan.lock").open("a") as foreground, \
             patch.object(Path,"home",return_value=self.root), \
             patch.object(scanner,"engine_key",return_value="verified") as key, \
             patch.object(scanner,"update_definitions",return_value={"versions":{}}) as update, \
             patch.object(scanner,"private_engine",side_effect=AssertionError("second engine")), \
             patch.object(scanner,"inspect_file",return_value=("clear","")) as inspect:
            scanner.fcntl.flock(foreground,scanner.fcntl.LOCK_EX)
            report = run()
            self.assertTrue(report["engine_reused"] and report["automatic"] and report["priority"])
            self.assertEqual((report["state"],report["checked"],report["skipped"]),("finished",1,0))
            for lock in ("definitions.lock","preflight-scan.lock"):
                with (self.data/lock).open("a") as held:
                    scanner.fcntl.flock(held,scanner.fcntl.LOCK_EX)
                    with self.assertRaises(scanner.DeferDownloads):
                        run()
            key.return_value = "updated"
            with self.assertRaises(scanner.DeferDownloads):
                run()
            self.assertEqual((update.call_count,inspect.call_count),(2,1))
            self.assertEqual(len(list((self.data/"history").glob("*.json"))),1)
            key.return_value = "verified"
            update.side_effect = RuntimeError("offline")
            self.assertIn("definition_failure",run())
            self.assertEqual(inspect.call_count,1)

    def test_priority_commands_are_scoped_to_the_current_scan_and_downloads(self):
        commands = scanner.WindowCommands(None)
        order = []
        message = {"priorityDownloads":["/elsewhere"],"batch":"batch","id":"running"}
        with patch.object(commands,"receive",side_effect=[dict(message,id="other"),message,None]), \
             patch.object(scanner,"run_scan",side_effect=AssertionError("outside Downloads")):
            commands.checkpoint("running",order.append,lambda:order.append("settled"),
                                priority=lambda req:scanner.priority_downloads(req,None,order.append))
        self.assertEqual(order,["settled",{"event":"downloadReport","id":"batch"}])

    def test_priority_worker_keeps_the_eight_file_limit(self):
        paths = [Path.home()/"Downloads"/f"sample-{i}.txt" for i in range(9)]
        engine = object()
        results = []
        with patch.object(scanner, "run_scan", return_value={"state":"finished"}) as run:
            for count in (0, 8, 9):
                command = {"batch":str(count), "priorityDownloads":[str(p) for p in paths[:count]]}
                scanner.priority_downloads(command, engine, results.append)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[:2], ("custom", paths[:8]))
        self.assertIs(run.call_args.kwargs["borrowed"], engine)
        self.assertTrue(run.call_args.kwargs["automatic"])
        self.assertEqual([(r["id"], "report" in r) for r in results],
                         [("0", False), ("8", True), ("9", False)])

    def test_before_opening_is_independent_and_never_expands_a_selection(self):
        self.data.mkdir()
        item = self.files / "example.txt"
        item.write_text("Harmless sample")
        with (self.data/"scan.lock").open("a") as foreground, \
             patch.object(scanner, "update_definitions", return_value={"versions":{}}) as update, \
             patch.object(scanner, "private_engine", return_value=contextlib.nullcontext("fixture")), \
             patch.object(scanner, "inspect_file", return_value=("clear","")) as inspect:
            scanner.fcntl.flock(foreground, scanner.fcntl.LOCK_EX)
            report=care.dispatch({"op":"beforeOpening","paths":[str(item)]}, self.data)
            self.assertEqual((report["state"],report["checked"]),("finished",1))
            stored=json.loads((self.data/"history"/(report["id"]+".json")).read_bytes())
            self.assertTrue(stored["beforeOpening"])
            item.unlink()
            item.mkdir()
            (item/"inner.txt").write_text("Unselected file")
            partial=care.dispatch({"op":"beforeOpening","paths":[str(item)]}, self.data)
            self.assertEqual((partial["checked"],partial["skipped"]),(0,1))
            self.assertEqual(update.call_count,2)
            inspect.assert_called_once()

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

    def test_automatic_retry_can_reuse_the_window_session_after_an_update_failure(self):
        home = self.root.resolve()
        path = home/"Downloads/watch-test.txt"
        path.parent.mkdir()
        path.write_text("Fixture")
        (home/"Library/Application Support/Mac File Scanner/history").mkdir(parents=True)
        request = dict(scope="custom", automatic=True, paths=[str(path)])
        frames = "".join(json.dumps(dict(request,id=str(uuid.uuid4())))+"\n" for _ in range(2))
        worker = Path(__file__).with_name("window_worker.py")
        # The native test advances the retry clock immediately. Its fixture
        # must accept two frames even if the first process is still running.
        result = subprocess.run([sys.executable,"-I","-B",str(worker),"--window-session"],
            input=frames, text=True, capture_output=True, check=True, timeout=10,
            env=dict(os.environ,HOME=str(home),CFFIXED_USER_HOME=str(home)))
        reports = [json.loads(line)["report"] for line in result.stdout.splitlines()]
        self.assertEqual([r["state"] for r in reports],["failed","finished"])
        self.assertIn("definition_failure",reports[0])
        self.assertEqual(reports[1]["checked"],1)
        # Verify the production command loop also keeps both requests.
        with tempfile.TemporaryFile() as stream, patch.object(Path,"home",return_value=home), \
             patch.object(scanner,"run_scan",side_effect=reports) as run:
            stream.write(frames.encode())
            stream.seek(0)
            self.assertEqual(scanner.window_session(stream,lambda _:None),0)
            self.assertEqual(run.call_count,2)
            self.assertTrue(all(call.kwargs["automatic"] for call in run.call_args_list))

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

    def engine(self, *behaviours):
        """A local engine whose connections each follow one behaviour, in order."""
        folder = Path(tempfile.mkdtemp(prefix="ms-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, folder)
        (folder/"engine.log").write_text("loaded\nout of memory\n")
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(str(folder/"engine.sock"))
        server.listen()
        def requested(client, data=b""):
            # A request is its name, then one byte carrying the file.
            while not data.partition(b"zFILDES\0")[2]:
                more = client.recv(64)
                if not more:
                    return False
                data += more
            return True

        def serve():
            for behaviour in behaviours:
                try:
                    client, _ = server.accept()
                except OSError:
                    return
                with client:
                    client.settimeout(5)
                    first, number = client.recv(64), 0
                    if first.startswith(b"zPING"):
                        client.sendall(b"PONG\0")
                        continue
                    while requested(client, first):
                        first, number = b"", number + 1
                        if behaviour == "late":
                            client.sendall(b"COMMAND READ TIMED OUT\n")
                            break
                        client.sendall(f"{number}: fd[9]: OK\0".encode())
                        if behaviour == "once":
                            break
            server.close()
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        def finished():
            thread.join(6)
            self.assertFalse(thread.is_alive(), "The test engine is still running")
        self.addCleanup(finished)
        return str(folder/"engine.sock")

    def test_lost_connection_is_retried_and_never_ends_the_scan(self):
        sample = self.files/"sample"
        sample.write_text("fixture")
        with sample.open("rb") as file:
            fd = file.fileno()
            # The engine hangs up during a file, then between two files.
            pool = scanner.connection_pool(self.engine("late", "once", "once"))
            self.assertEqual(scanner.inspect_file(pool, fd), ("clear", ""))
            time.sleep(.05)
            self.assertEqual(scanner.inspect_file(pool, fd), ("clear", ""))
            # It answers other requests but never this file.
            pool = scanner.connection_pool(self.engine("late", "late", "ping"))
            result, reason = scanner.inspect_file(pool, fd)
            self.assertEqual((result, scanner.engine_category(reason)), ("skipped", "engine_error"))
            # It is gone.
            pool = scanner.connection_pool(self.engine("late"))
            with self.assertRaisesRegex(RuntimeError, "engine stopped.*out of memory"):
                scanner.inspect_file(pool, fd)

    def test_one_unfinished_file_does_not_stop_the_others(self):
        for name in ("a", "b", "c"):
            (self.files/name).write_text(name)
        report = scanner.new_report("custom", [self.files])
        endpoint = self.engine("late", "late", "ping", "answer")
        with patch.object(scanner, "worker_budget", return_value=1), patch.object(scanner, "MAX_WORKERS", 1):
            scanner.scan_paths(endpoint, [self.files], report, lambda event: None, set())
        self.assertEqual((report["checked"], report["skipped"], report["coverage"]), (2, 1, {"engine_error":1}))

    def test_engine_keeps_connections_open_longer_than_any_file(self):
        self.assertGreater(scanner.ENGINE_WAIT, scanner.SCAN_SECONDS)
        self.assertGreater(scanner.SESSION_SECONDS, scanner.ENGINE_WAIT)
        folder = Path(tempfile.mkdtemp(prefix="ms-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, folder)
        with patch.object(scanner, "executable", return_value="/usr/bin/false"), self.assertRaises(RuntimeError):
            with scanner.private_engine(folder, folder):
                pass
        settings = dict(line.split(None, 1) for line in (folder/"clamd.conf").read_text().splitlines())
        self.assertEqual(settings["ReadTimeout"], str(scanner.SESSION_SECONDS))
        self.assertEqual(settings["MaxScanTime"], str(scanner.SCAN_SECONDS * 1000))

    def test_truncated_engine_reply_is_an_error(self):
        one, two = socket.socketpair()
        with one, two:
            two.sendall(b"fd[2]: OK")
            two.shutdown(socket.SHUT_WR)
            with self.assertRaises(RuntimeError):
                scanner.reply(one)


if __name__ == "__main__":
    unittest.main()
