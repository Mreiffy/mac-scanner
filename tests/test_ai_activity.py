import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import ai_activity
import care
import security_review
import skill_preflight


class WatchSummaries(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.home = Path(root.name).resolve()
        self.state = self.home/"private"
        self.state.mkdir()
        self.file = self.home/".mcp.json"
        self.log = self.state/ai_activity.FILE
        self.change(0)

    def change(self,index):
        settings = {"url":f"https://service-{index}.invalid", "headers":{"auth":"private-key"}}
        self.file.write_text(json.dumps({"mcpServers":{"Private Server":settings}}))

    def check(self,**args):
        return security_review.review_ai(self.state,self.home,**args)

    def test_only_monitoring_records_and_same_warning_new_endpoint_is_retained(self):
        earlier = self.check()
        self.assertEqual(earlier["activity"], [])
        self.assertFalse(self.log.exists())
        session = earlier["sessionReference"]
        check = lambda: self.check(watching=True,session=session)
        for _ in range(3):
            result = check()
            self.assertEqual(len(result["activity"]),1)
        self.change(1)
        result = check()
        self.assertEqual(len(result["activity"]),2)
        self.assertEqual(result["activity"][0]["connectionChanges"],1)
        self.assertEqual(result["activity"][0]["signals"],["mcp-credentials","mcp-remote"])
        self.change(2)
        self.assertEqual(len(check()["activity"]),3)
        self.assertEqual(len(check()["activity"]),3)
        raw = self.log.read_text()
        for value in ("private-key","Private Server","url","invalid","mcpServers",str(self.file),".mcp.json","paths","reviewToken"):
            self.assertNotIn(value,raw)
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode),0o600)
        self.assertNotIn("latest",json.dumps(result["activity"]))
        self.change(3)
        self.assertEqual(len(self.check()["activity"]),3)
        self.assertEqual(self.log.read_text(),raw)

    def test_bounded_history_and_clear_preserve_saved_reference(self):
        self.check(save_token=self.check()["baselineToken"])
        for i in range(1,ai_activity.LIMIT+5):
            self.change(i)
            result = self.check(watching=True)
        self.assertEqual(len(result["activity"]),ai_activity.LIMIT)
        req = {"op":"clearAIHistory"}
        with care.operation_locks(req,self.state):
            self.assertTrue(care.dispatch(req,self.state)["done"])
        self.assertFalse(self.log.exists())
        self.assertEqual(self.check()["changes"],1)
        self.assertTrue(self.check()["savedReference"])

    def test_partial_review_and_malformed_log_do_not_hide_live_warnings(self):
        self.check(watching=True)
        link = self.home/".claude.json"
        link.symlink_to(self.state)
        result = self.check(watching=True)
        self.assertEqual(result["activity"][0]["skipped"],1)
        raw = json.loads(self.log.read_text())
        raw["items"][0]["signals"].append("private-query-marker")
        self.log.write_text(json.dumps(raw))
        result = self.check(watching=True)
        self.assertTrue(result["activityIssue"])
        self.assertEqual(result["activity"],[])
        self.assertEqual(result["flagged"],1)
        self.assertNotIn("private-query-marker",json.dumps(result))
        self.log.unlink()
        self.log.symlink_to(self.file)
        self.assertTrue(self.check(watching=True)["activityIssue"])
        ai_activity.clear(self.state)
        self.assertTrue(self.file.exists())

    def test_feed_date_requires_success_for_the_same_rules(self):
        self.assertIsNone(self.check()["rulesChecked"])
        feed = (skill_preflight.ROOT/"definitions/skill-rules.json").read_bytes()
        with patch.object(skill_preflight,"fetch",return_value=(feed,"","")):
            skill_preflight.current_rules(self.state)
        stamp = self.check()["rulesChecked"]
        self.assertIsNotNone(stamp)
        with patch.object(skill_preflight,"fetch",side_effect=OSError):
            with self.assertRaises(skill_preflight.Incomplete):
                skill_preflight.current_rules(self.state)
        self.assertEqual(self.check()["rulesChecked"],stamp)
        data = json.loads(feed)
        data["version"] += 1
        (self.state/"skill-rules.json").write_text(json.dumps(data))
        self.assertIsNone(self.check()["rulesChecked"])
