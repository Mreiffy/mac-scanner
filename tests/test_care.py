import os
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

    def test_quarantine_restore_without_overwrite(self):
        care.execute(self.state,self.ref,"quarantine",str(self.p),[])
        self.assertFalse(self.p.exists())
        v, = care.vault_list(self.state)
        payload = self.state/"quarantine"/v["id"]/"payload.disabled"
        self.assertEqual(payload.stat().st_mode & 0o777, 0)
        self.p.write_text("newer file")
        ref = {"source":"vault","id":v["id"]}
        with self.assertRaisesRegex(ValueError,"occupied"):
            care.execute(self.state,ref,"restore",str(self.p),[])
        self.assertEqual(self.p.read_text(),"newer file")
        self.p.unlink()
        care.execute(self.state,ref,"restore",str(self.p),[])
        self.assertEqual(self.p.read_bytes(),b"A harmless test")
        self.assertEqual(self.p.stat().st_mode & 0o777,0o751)
        self.assertEqual(care.vault_list(self.state),[])

    def test_changed_and_old_reports_require_rescan(self):
        self.p.write_bytes(b"different content")
        with self.assertRaisesRegex(ValueError,"changed"): care.action_plan(self.state,self.ref,"trash")
        care.atomic(self.state/"history"/(self.report+".json"),{"findings":[{"path":str(self.p),"reason":"legacy"}]})
        with self.assertRaisesRegex(ValueError,"Rescan"): care.action_plan(self.state,self.ref,"trash")

    def test_hardlinks_are_not_quarantined(self):
        os.link(self.p,self.home/"other")
        item = care.record(self.p,self.p.lstat(),"finding","Test")
        with self.assertRaisesRegex(ValueError,"regular files"): care.quarantine(item,self.state)
        self.assertTrue(self.p.exists())

    def test_vault_erase_only_removes_isolated_item(self):
        care.quarantine(self.item,self.state)
        self.p.write_text("separate file at original path")
        v, = care.vault_list(self.state)
        care.vault_action(v,self.state,"erase")
        self.assertEqual(self.p.read_text(),"separate file at original path")
        self.assertEqual(care.vault_list(self.state),[])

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
