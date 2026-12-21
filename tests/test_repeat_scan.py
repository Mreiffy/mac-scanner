import contextlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import scanner


class ReleasedEngineTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name).resolve()
        self.files = self.root/"files"
        self.files.mkdir()
        self.state = self.root/"state"
        self.sample = self.files/"sample"
        self.sample.write_bytes(b"verified input")
        self.engine = scanner.WindowEngine()
        self.addCleanup(self.engine.close)
        self.events = []
        self.updates = self.mock("update_definitions", return_value={"versions":dict.fromkeys(scanner.DATABASES,"1")})
        self.version = self.mock("engine_key", return_value=("same verified definitions",))
        self.load = self.mock("private_engine", return_value=contextlib.nullcontext("fake-local-engine"))
        self.inspect = self.mock("inspect_file", return_value=("clear",""))
        self.mock("worker_budget", return_value=2)

    def mock(self,name,**kwargs):
        mock = patch.object(scanner,name,**kwargs)
        self.addCleanup(mock.stop)
        return mock.start()

    def scan(self, scope="quick"):
        self.engine.close()
        self.events.clear()
        return scanner.run_scan(scope,[self.files],self.events.append,self.state,self.engine)

    def test_repeated_idle_release_still_rehashes_and_rechecks_forks(self):
        self.scan()
        with patch.object(scanner,"fingerprint",wraps=scanner.fingerprint) as hash_file, \
             patch.object(scanner,"inspect_resource_fork",return_value=None) as forks:
            for mode in ["quick","recent","quick"]:
                result = self.scan(mode)
                self.assertEqual(result["state"],"finished")
                self.assertTrue(result["no_reload"])
                self.assertEqual(result["timing"]["reused"],1)
                self.assertEqual(self.engine.endpoint,None)
                self.assertFalse(any(e["engineReady"] for e in self.events if e["event"] == "progress"))
                self.assertNotIn("loading",[event.get("phase") for event in self.events])
            self.assertEqual((self.updates.call_count,self.load.call_count,self.inspect.call_count),(4,1,1))
            self.assertEqual((hash_file.call_count,forks.call_count),(3,3))
        self.updates.side_effect = RuntimeError("offline")
        self.assertEqual(self.scan()["state"], "failed")
        self.assertFalse(self.engine.clean)

    def test_changed_files_start_one_engine_and_remain_actionable(self):
        self.scan()
        for name in ("added", "extra"):
            (self.files/name).write_text("extra")
        self.sample.write_text("changed")
        def verdict(_, fd):
            return ("detected","Test") if os.pread(fd,8,0) == b"changed" else ("clear","")
        self.inspect.side_effect = verdict
        result = self.scan()
        self.assertEqual((result["checked"], result["detections"],result["skipped"]), (3,1,0))
        self.assertEqual(result["findings"][0]["path"], str(self.sample))
        self.assertIn("identity",result["findings"][0])
        self.assertIn("deferredLoad",result["timing"])
        readiness = [e["engineReady"] for e in self.events if e["event"] == "progress"]
        self.assertFalse(readiness[0])
        self.assertTrue(readiness[-1])
        self.assertEqual(self.load.call_count,2)
        self.assertEqual([e.get("phase") for e in self.events].count("loading"),1)

    def test_fork_never_reuses_data_verdict(self):
        self.scan()
        def fork(endpoint, *_):
            if endpoint is None:
                raise scanner.NeedsEngine
            return "detected", "Inert fork test"
        with patch.object(scanner,"inspect_resource_fork",side_effect=fork):
            result = self.scan()
        self.assertEqual(result["detections"],1)
        self.assertEqual(self.load.call_count,2)
        self.assertIn("resource fork",result["findings"][0]["reason"])

    def test_definition_change_during_reverification_refuses_mixed_report(self):
        self.scan()
        self.version.side_effect = [self.engine.clean_key, ("other",)]
        result = self.scan()
        self.assertEqual(result["state"], "failed")
        self.assertIn("Definitions changed", result["message"])
        self.assertFalse(self.engine.clean)

    def test_database_change_before_miss_refuses_stale_engine(self):
        self.scan()
        self.sample.write_text("new")
        self.version.side_effect = [self.engine.clean_key, ("other",)]
        result = self.scan()
        self.assertEqual(result["state"],"failed")
        self.assertFalse(self.engine.clean)
        self.assertEqual(self.load.call_count,1)

    def test_digest_mismatch_and_read_errors_force_inspection(self):
        self.scan()
        with patch.object(scanner,"fingerprint",return_value=("different",)):
            self.assertEqual(self.scan()["timing"]["reused"],0)
        with patch.object(scanner,"fingerprint",side_effect=OSError("unavailable")):
            self.assertEqual(self.scan()["timing"]["reused"],0)
        self.assertEqual((self.load.call_count,self.inspect.call_count),(3,3))

    def test_file_changed_during_digest_check_is_incomplete(self):
        self.scan()
        old = scanner.fingerprint
        def replace(*args):
            value = old(*args)
            self.sample.write_text("replaced")
            return value
        with patch.object(scanner,"fingerprint",side_effect=replace):
            result = self.scan()
        self.assertEqual(result["coverage"],{"changed":1})
        self.assertEqual(result["checked"],0)
        self.assertEqual(self.scan()["timing"]["reused"],0)

    def test_cancellation_during_deferred_load_preserves_only_verified_records(self):
        self.scan()
        self.sample.write_text("changed")
        self.load.side_effect = KeyboardInterrupt
        self.assertEqual(self.scan()["state"],"cancelled")
        self.load.side_effect = None
        self.assertEqual(self.scan()["timing"]["reused"],0)
