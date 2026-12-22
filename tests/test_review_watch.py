"""Idle monitoring tests use only disposable files and a private application state."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import security_review
import system_review


class ReviewWatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.state = self.home/"state"
        self.state.mkdir()
        self.skill = self.home/".codex/skills/test/SKILL.md"
        self.skill.parent.mkdir(parents=True)
        self.skill.write_text("Unchanged instructions")

    def capture(self):
        return security_review.review_ai(self.state, self.home, capture=True)["_watch"]

    def test_only_native_opt_in_gets_paths_and_missing_roots(self):
        self.assertNotIn("_watch", security_review.review_ai(self.state, self.home))
        self.assertNotIn("_watch", security_review.review_ai(self.state, self.home, [self.skill], capture=True))
        inventory = dict(self.capture())
        for path in (self.skill, self.skill.parent, self.skill.parent.parent):
            self.assertNotEqual(inventory[str(path)], "missing")
        for path in (self.home/".claude/skills", self.state/"ai-indicators.signed", self.state/"skill-rules.json"):
            self.assertEqual(inventory[str(path)], "missing")
        self.assertNotIn("Unchanged instructions", json.dumps(inventory))
        self.assertFalse(list(self.state.iterdir()))

    def test_uncertain_results_never_suppress_a_retry(self):
        with patch.object(security_review, "MAX_ENTRIES", 1):
            result = security_review.review_ai(self.state,self.home,capture=True)
            self.assertTrue(result["limited"])
            self.assertNotIn("_watch", result)
        for reason in ("changed", "access"):
            review = security_review.Review(capture=True)
            review.observe(self.skill, self.skill.lstat())
            review.add("Codex", self.skill, {reason})
            self.assertNotIn("_watch", review.result())

    def test_startup_includes_supported_manifest_but_no_history(self):
        profile = self.home/"Library/Application Support/Google/Chrome/Default"
        manifest = profile/"Extensions"/("a"*32)/"1.0"/"manifest.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text('{"manifest_version":3,"name":"Fixture"}')
        (profile/"History").write_text("Private")
        result = system_review.review_startup(self.state,self.home,library=self.home/"Library",capture=True)
        paths = dict(result["_watch"])
        self.assertIn(str(manifest),paths)
        self.assertIn(str(manifest.parent),paths)
        self.assertNotIn(str(profile/"History"),paths)

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin metadata")
    def test_native_comparison_handles_changes_gaps_and_links(self):
        exe = self.home/"probe"
        subprocess.run(["xcrun","swiftc","-O","ReviewSnapshot.swift","tests/ReviewProbe.swift","-o",str(exe)],check=True)

        def compare(entries, expected, measure=False):
            result = subprocess.run([str(exe)] + (["--measure"] if measure else []),
                                    input=json.dumps(entries),text=True,capture_output=True,check=True)
            self.assertIn(f"unchanged={expected} ",result.stdout)
            if measure:
                print("Idle metadata benchmark", result.stdout.strip())

        nearby = self.skill.parent/"other.md"
        index = self.capture()
        compare(index, 1)
        self.skill.read_bytes()
        compare(index, 1)
        # Same length and mtime. The inode change time still has to match.
        old = self.skill.stat()
        self.skill.write_bytes(b"x"*old.st_size)
        os.utime(self.skill, ns=(old.st_atime_ns,old.st_mtime_ns))
        compare(index, 0)
        index = self.capture()
        self.skill.chmod(0o700)
        compare(index, 0)
        index = self.capture()
        nearby.write_text("New")
        compare(index, 0)
        index = self.capture()
        nearby.unlink()
        compare(index, 0)
        index = self.capture()
        (self.state/"ai-indicators.signed").touch()
        compare(index, 0)
        index = self.capture()
        (self.home/".claude/skills").mkdir(parents=True)
        compare(index, 0)
        old_parent = self.skill.parent
        original = old_parent.with_name("relocated")
        only_leaf = [row for row in self.capture() if row[0] == str(self.skill)]
        old_parent.rename(original)
        old_parent.symlink_to(original)
        compare(only_leaf, 0)  # unchanged file behind a new linked ancestor
        compare(self.capture(), 1)
        for i in range(700):
            (original/f"{i}.md").write_text("Notes")
        compare(self.capture(), 60, measure=True)
