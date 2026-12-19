import json
from pathlib import Path
import plistlib
import tempfile
import unittest

import system_review as audit


class StartupReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.library = self.home/"TestLibrary"
        self.state = self.home/"state"
        self.state.mkdir()
        self.agent = self.home/"Library/LaunchAgents/example.plist"
        self.agent.parent.mkdir(parents=True)
        self.agent.write_bytes(plistlib.dumps({"Program":"/Applications/Example"}))
        self.vendor = self.home/"Library/Application Support/Google/Chrome"
        self.extension = self.vendor/"Profile 2/Extensions"/("a"*32)/"1.0_0/manifest.json"
        self.extension.parent.mkdir(parents=True)
        self.extension.write_text(json.dumps({"name":"Example", "manifest_version":3}))

    def review(self,token=None):
        return audit.review_startup(self.state,self.home,library=self.library,save_token=token)

    def test_comparison_requires_current_complete_inventory(self):
        (self.vendor/"SingletonLock").symlink_to(self.home/"other")
        (self.vendor/"Default").mkdir()
        (self.vendor/"Default"/"History").write_text("private")
        result = self.review()
        self.assertEqual((result["checked"],result["skipped"],result["flagged"]),(2,0,0))
        token = result["baselineToken"]
        self.assertTrue(token)
        self.assertIsNone(self.review()["reference"])
        saved = self.review(token)
        self.assertTrue(saved["reference"])
        reference = (self.state/"startup-reference.json").read_text()
        self.assertNotIn("Example",reference)
        self.assertNotIn("example.plist",reference)
        self.assertNotIn(str(self.home),reference)
        self.agent.chmod(0o666)
        self.extension.unlink()
        new = self.library/"LaunchDaemons/example.plist"
        new.parent.mkdir(parents=True)
        new.write_bytes(plistlib.dumps({"ProgramArguments":["/bin/sh","private-value"],"KeepAlive":True}))
        result = self.review()
        self.assertEqual((result["changes"],result["removed"]),(2,1))
        self.assertNotIn("private-value",json.dumps(result))
        reasons = {k for row in result["rows"] for k in row["reasons"]}
        self.assertTrue({"startup-writable","startup-keepalive","startup-script","startup-new","startup-changed"} <= reasons)
        with self.assertRaises(ValueError):
            self.review(token)
        self.assertEqual((self.state/"startup-reference.json").read_text(),reference)
        after = self.review(result["baselineToken"])
        self.assertEqual((after["changes"],after["removed"],after["flagged"]),(0,0,2))

    def test_no_trust_for_partial_or_malformed_items(self):
        self.review(self.review()["baselineToken"])
        self.agent.write_text('<?xml version="1.0"?><plist><dict>')
        self.extension.unlink()
        self.extension.symlink_to(self.agent)
        result = self.review()
        self.assertIsNone(result["removed"])
        self.assertEqual(result["skipped"],2)
        self.assertIsNone(result["baselineToken"])
        with self.assertRaises(ValueError):
            self.review("bad")
        (self.state/"startup-reference.json").write_text("broken")
        with self.assertRaises(ValueError):
            self.review()

    def test_sensitive_permissions_without_contents(self):
        self.extension.write_text(json.dumps({"manifest_version":3,"name":"Example",
            "optional_permissions":["cookies"],"host_permissions":["file:///*"],
            "content_scripts":[{"matches":["<all_urls>"],"js":["private.js"]}]}))
        value = self.review()
        self.assertEqual(value["flagged"],1)
        self.assertNotIn("private.js",json.dumps(value))
        self.assertEqual(value["rows"][0]["reasons"],["extension-all-sites","extension-files","extension-sensitive"])
        self.assertEqual(value["rows"][0]["name"],"Example")
        self.extension.write_text('{"manifest_version":3,"name":"x","permissions":[],"permissions":[]}')
        self.assertEqual(self.review()["skipped"],1)
