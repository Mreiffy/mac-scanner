from concurrent.futures import ThreadPoolExecutor
from threading import Event
import fcntl
import hashlib
import unicodedata
import os
import plistlib
import sys
from pathlib import Path
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

import care


class CareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name).resolve()
        self.state = self.home / "state"
        self.p = self.home / "sample.txt"
        self.p.write_bytes(b"A harmless test")
        self.p.chmod(0o751)
        self.report = str(uuid.uuid4())
        self.ref = {"source":"finding","id":self.report,"index":0}
        self.item = care.record(self.p, self.p.lstat(), "finding", "Test signature")
        care.atomic(self.state/"history"/(self.report + ".json"), {"findings":[self.item]})

    def test_independent_writes_and_lock_order(self):
        other = self.home / "other"
        other.write_text("ordinary")
        with care.operation_locks({"op":"updates"}, self.state), (self.state/"scan.lock").open("a") as scan:
            fcntl.flock(scan, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with care.operation_locks({"op":"apply","action":"quarantine","target":str(self.p)}, self.state):
                with care.operation_locks({"op":"overview"}, self.state) as reseal:
                    self.assertFalse(reseal)
                with care.operation_locks({"op":"inventory"}, self.state):
                    pass
            with (self.state / "care.lock").open("a") as installer, self.assertRaises(BlockingIOError):
                fcntl.flock(installer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        def lock(target, entered, keeper=None):
            with care.target_locks(self.state, str(target), {"keeper": keeper}):
                entered.set()
        for overlapping in (self.p, self.p.parent):
            waiting, independent = Event(), Event()
            with ThreadPoolExecutor(max_workers=2) as pool:
                with care.target_locks(self.state, str(self.p), {}):
                    queued = pool.submit(lock, overlapping, waiting)
                    free = pool.submit(lock, other, independent)
                    free.result(timeout=3)
                    self.assertTrue(independent.is_set())
                    self.assertFalse(waiting.is_set())
                queued.result(timeout=3)
                self.assertTrue(waiting.is_set())

    def test_independent_actions_with_same_legacy_bucket(self):
        names = {}
        for n in range(4097):
            right = self.home/f"candidate-{n}"
            key = "path:" + unicodedata.normalize("NFD",str(right)).casefold()
            bucket = hashlib.sha256(os.fsencode(key)).hexdigest()[:3]
            if bucket in names:
                left = names[bucket]
                break
            names[bucket] = right
        left.touch()
        right.touch()
        def second():
            with care.target_locks(self.state,str(right),{}):
                return True
        with ThreadPoolExecutor(max_workers=1) as pool:
            with care.target_locks(self.state,str(left),{}):
                self.assertTrue(pool.submit(second).result(timeout=3))
        self.assertEqual(list((self.state/"item-locks").iterdir()),[])

    def test_contending_writers_never_enter_a_retired_lock(self):
        alias = self.home/"alias"
        os.link(self.p,alias)
        inside = Event()
        def action(i):
            path = alias if i % 2 else self.p
            with care.target_locks(self.state,str(path),{}):
                self.assertFalse(inside.is_set())
                inside.set()
                time.sleep(0.002)
                inside.clear()
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(action,range(40)))
        self.assertEqual(list((self.state/"item-locks").iterdir()),[])

    def test_concurrent_dispositions_and_duplicate_keeper(self):
        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(lambda i: care.record_disposition(self.state,dict(self.ref,index=i),"quarantined"),range(20)))
        ledger = care.read(self.state/"finding-actions"/(self.report+".json"))
        self.assertEqual(len(ledger),20)
        acquired = Event()
        def remove_keeper():
            with care.target_locks(self.state, str(self.p), {}):
                acquired.set()
        with ThreadPoolExecutor() as pool:
            with care.target_locks(self.state,str(self.home/"copy"),{"keeper":self.item}):
                pending = pool.submit(remove_keeper)
                self.assertFalse(acquired.wait(0.05))
            pending.result(timeout=3)
            self.assertTrue(acquired.is_set())

    def test_quarantine_restore_without_overwrite(self):
        care.execute(self.state,self.ref,"quarantine",str(self.p),[])
        ledger = self.state/"finding-actions"/(self.report + ".json")
        self.assertEqual(care.read(ledger), {"0":"quarantined"})
        self.assertFalse(self.p.exists())
        v, = care.vault_list(self.state)
        self.assertEqual(v["finding"], self.ref)
        payload = self.state/"quarantine"/v["id"]/"payload.disabled"
        self.assertEqual(payload.stat().st_mode & 0o777, 0)
        self.p.write_text("newer file")
        ref = {"source":"vault","id":v["id"]}
        with self.assertRaisesRegex(ValueError,"occupied"):
            care.execute(self.state,ref,"restore",str(self.p),[])
        self.assertEqual(self.p.read_text(),"newer file")
        self.p.unlink()
        care.execute(self.state,ref,"restore",str(self.p),[])
        self.assertEqual(care.read(ledger), {"0":"restored"})
        self.assertEqual(self.p.read_bytes(),b"A harmless test")
        self.assertEqual(self.p.stat().st_mode & 0o777,0o751)
        self.assertEqual(care.vault_list(self.state),[])

    def test_changed_and_old_reports_require_rescan(self):
        self.p.write_bytes(b"different content")
        with self.assertRaisesRegex(ValueError,"changed"): care.action_plan(self.state,self.ref,"trash")
        care.atomic(self.state/"history"/(self.report+".json"),{"findings":[{"path":str(self.p),"reason":"legacy"}]})
        with self.assertRaisesRegex(ValueError,"Rescan"): care.action_plan(self.state,self.ref,"trash")

    def test_modified_vault_payload_stays_isolated(self):
        care.quarantine(self.item,self.state)
        v, = care.vault_list(self.state)
        payload=self.state/"quarantine"/v["id"]/"payload.disabled"
        payload.chmod(0o600)
        payload.write_bytes(b"altered after quarantine")
        with self.assertRaisesRegex(ValueError,"contents changed"):
            care.vault_action(v,self.state,"restore")
        self.assertFalse(self.p.exists())
        self.assertEqual(payload.stat().st_mode & 0o777,0)

    def test_quarantine_permission_failure_restores_source(self):
        with patch.object(care.os, "fchmod", side_effect=PermissionError("Test permission failure")):
            with self.assertRaises(PermissionError):
                care.quarantine(self.item, self.state)
        self.assertEqual(self.p.read_bytes(), b"A harmless test")
        self.assertEqual(self.p.stat().st_mode & 0o777, 0o751)
        self.assertEqual(care.vault_list(self.state), [])

    def test_can_finish_an_interrupted_restore(self):
        care.quarantine(self.item, self.state)
        entry, = care.vault_list(self.state)
        with patch.object(care.os, "fchmod", side_effect=PermissionError("fixture")):
            with self.assertRaisesRegex(ValueError, "Finish restore"):
                care.vault_action(entry, self.state, "restore")
        self.assertEqual(self.p.stat().st_mode & 0o777, 0o400)
        interrupted, = care.vault_list(self.state)
        self.assertTrue(interrupted["interrupted"])
        with self.assertRaises(ValueError):
            care.vault_action(interrupted, self.state, "erase")
        care.vault_action(interrupted, self.state, "restore")
        self.assertEqual(self.p.stat().st_mode & 0o777, 0o751)
        self.assertEqual(care.vault_list(self.state), [])

    def test_overview_reseals_a_partly_quarantined_file(self):
        care.quarantine(self.item, self.state)
        entry, = care.vault_list(self.state)
        payload = self.state/"quarantine"/entry["id"]/"payload.disabled"
        payload.chmod(0o751)
        result = care.dispatch({"op":"overview"}, self.state)
        self.assertEqual(payload.stat().st_mode & 0o777, 0)
        self.assertEqual(result["vault"][0]["id"], entry["id"])

    def test_erase_refuses_changed_content(self):
        care.quarantine(self.item, self.state)
        entry, = care.vault_list(self.state)
        payload = self.state/"quarantine"/entry["id"]/"payload.disabled"
        payload.chmod(0o600)
        payload.write_bytes(b"Different contents")
        with self.assertRaisesRegex(ValueError, "contents changed"):
            care.vault_action(entry, self.state, "erase")
        self.assertTrue(payload.exists())
        self.assertEqual(payload.stat().st_mode & 0o777, 0)

    def test_malformed_app_metadata_does_not_abort_review(self):
        info = self.home/"Applications/Fixture.app/Contents/Info.plist"
        info.parent.mkdir(parents=True)
        for invalid in ([], {"CFBundleIdentifier":123}):
            info.write_bytes(plistlib.dumps(invalid))
            with patch.object(care, "HOME", self.home):
                review = care.inventory(self.state)
            self.assertGreaterEqual(review["warnings"]["inaccessible"], 1)

    def test_app_data_requires_an_uninstall_receipt(self):
        bid = "org.example.fixture"
        data = self.home/"Library/Caches"/bid
        data.mkdir(parents=True)
        item = care.record(data, data.stat(), "app-data", "Cache", bundle=bid,
                           app=str(self.home/"Applications/Fixture.app"))
        care.atomic(self.state/"care-review.json", {"groups":{"leftovers":[item]}})
        ref = {"source":"catalog", "id":item["id"]}
        with self.assertRaisesRegex(ValueError, "uninstall record"):
            care.action_plan(self.state, ref, "trash")
        self.assertTrue(data.exists())

    @unittest.skipUnless(sys.platform == "darwin", "Requires native macOS resource forks")
    def test_resource_fork_is_preserved_and_checked(self):
        fork = self.p/"..namedfork/rsrc"
        fork.write_bytes(b"resource contents")
        item = care.record(self.p, self.p.lstat(), "finding", "fixture")
        with self.assertRaisesRegex(ValueError, "resource fork"):
            care.duplicate_digest(item)
        care.quarantine(item, self.state)
        entry, = care.vault_list(self.state)
        payload = self.state/"quarantine"/entry["id"]/"payload.disabled"
        payload.chmod(0o600)
        (payload/"..namedfork/rsrc").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "resource fork changed"):
            care.vault_action(entry, self.state, "restore")
        self.assertFalse(self.p.exists())
        self.assertTrue(payload.exists())

    def test_vault_is_accessible_when_cached_review_is_corrupt(self):
        care.quarantine(self.item,self.state)
        (self.state/"care-review.json").write_text("incomplete")
        overview = care.dispatch({"op":"overview"}, self.state)
        self.assertEqual(len(overview["vault"]), 1)
        self.assertIsNone(overview["review"])
        self.assertTrue(overview["notices"])

    def test_system_and_self_bundle_identifiers_are_case_insensitive(self):
        self.assertTrue(care.protected_bundle("COM.Apple.Finder"))
        self.assertTrue(care.protected_bundle("IO.GITHUB.MREIFFY.MAC-FILE-SCANNER"))
        self.assertFalse(care.protected_bundle("org.example.Fixture"))

    def test_hardlinks_are_not_quarantined(self):
        os.link(self.p,self.home/"other")
        item = care.record(self.p,self.p.lstat(),"finding","Test")
        with self.assertRaisesRegex(ValueError,"regular files"): care.quarantine(item,self.state)
        self.assertTrue(self.p.exists())

    def test_legacy_entry_can_be_restored_but_cannot_be_erased_without_checksum(self):
        care.quarantine(self.item, self.state)
        item, = care.vault_list(self.state)
        item.pop("sha256")
        care.atomic(self.state/"quarantine"/item["id"]/"receipt.json", item)
        with self.assertRaisesRegex(ValueError, "no saved checksum"):
            care.vault_action(item, self.state, "erase")
        care.vault_action(item, self.state, "restore")
        self.assertEqual(self.p.read_bytes(), b"A harmless test")

    def test_vault_erase_only_removes_isolated_item(self):
        care.quarantine(self.item,self.state)
        self.p.write_text("separate file at original path")
        v, = care.vault_list(self.state)
        care.vault_action(v,self.state,"erase")
        self.assertEqual(self.p.read_text(),"separate file at original path")
        self.assertEqual(care.vault_list(self.state),[])

    def test_bulk_cleanup_reports_partial_failure_and_keeps_changed_file(self):
        other=self.home/"other.txt"
        other.write_text("another harmless fixture")
        rows=[care.record(p,p.lstat(),"junk","Old cache") for p in (self.p,other)]
        care.atomic(self.state/"care-review.json",{"groups":{"cleanup":rows}})
        refs=[{"source":"catalog","id":r["id"]} for r in rows]
        plan=care.dispatch({"op":"planBatch","refs":refs},self.state)
        other.write_text("replacement contents")
        with patch.object(care,"command") as native:
            result=care.dispatch({"op":"applyBatch",**plan},self.state)
        self.assertEqual(result["moved"],[rows[0]["id"]])
        self.assertEqual(result["failed"][0]["path"],str(other))
        native.assert_called_once()
        self.assertEqual(other.read_text(),"replacement contents")

    def test_inventory_is_read_only_and_rechecks_duplicate_keeper(self):
        downloads = self.home/"Downloads"
        downloads.mkdir()
        for name in ["a", "b"]:
            (downloads/name).write_bytes(b"x"*6000)
        (downloads/"link").symlink_to(downloads/"a")
        old = self.home/"Library/Caches/demo/data"
        old.parent.mkdir(parents=True)
        old.write_bytes(b"temporary cache")
        when=time.time()-40*care.DAY
        os.utime(old,(when,when))
        with patch.object(care,"HOME",self.home):
            catalog=care.inventory(self.state)
        self.assertEqual([r["path"] for r in catalog["groups"]["cleanup"]],[str(old)])
        dupe,=catalog["groups"]["duplicates"]
        ref={"source":"catalog","id":dupe["id"]}
        keeper=Path(dupe["keeper"]["path"])
        keeper.write_bytes(b"changed since review")
        with patch.object(care,"command") as native, self.assertRaises(ValueError):
            care.execute(self.state,ref,"trash",dupe["path"],dupe["identity"])
        native.assert_not_called()
        self.assertTrue(Path(dupe["path"]).is_file())
        self.assertTrue(old.is_file())


if __name__=="__main__":
    unittest.main()
