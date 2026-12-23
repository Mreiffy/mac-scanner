import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import care
import storage_map


class StorageTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()/"home"
        self.state = self.home/"state"
        self.state.mkdir(parents=True)
        for change in (patch.object(care, "HOME", self.home), patch.object(storage_map, "SMALLEST", 1),
                       patch.object(storage_map, "GIB", 1), patch.object(storage_map, "MIB", 1),
                       patch.object(storage_map, "APPLICATIONS", self.home/"Applications"),
                       patch.object(storage_map, "PACKAGES", 1), patch.object(storage_map, "SHARED", ()),
                       patch.object(storage_map, "snapshots", lambda: 0)):
            change.start()
            self.addCleanup(change.stop)

    def put(self, name, size=20000, days=0):
        path = self.home/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(size))
        self.age(path, days)
        return path

    def age(self, path, days):
        if days:
            when = time.time() - days * 86400
            while path != self.home:
                os.utime(path, (when, when))
                path = path.parent

    def items(self):
        self.result = care.storage_review(self.state)
        return {(item["place"], item["name"]):item for item in self.result["items"]}

    def test_levels_decide_what_can_move(self):
        self.put(".npm/_cacache/data")
        self.put(".ollama/models/blob")
        self.put("Library/Containers/com.docker.docker/Docker.raw")
        self.put("Library/Caches/Builds/one")
        self.put("Library/Caches/com.apple.demo/one")
        self.put("Documents/letter")
        found = self.items()
        self.assertEqual({key for key, item in found.items() if item["clear"]}, {("cache", "npm"), ("appcache", "Builds")})
        self.assertEqual(found["cache", "npm"]["level"], "rebuild")
        self.assertEqual(found["appcache", "Builds"]["level"], "choose")
        self.assertNotIn(("appcache", "com.apple.demo"), found)
        for item in found.values():
            ref = {"source":"space", "id":item["id"]}
            if item["clear"]:
                self.assertEqual(care.action_plan(self.state, ref, "trash")[1], item["path"])
            else:
                self.assertNotIn("identity", item)
                with self.assertRaises(ValueError):
                    care.action_plan(self.state, ref, "trash")

    def test_saved_review_cannot_widen_what_is_removable(self):
        self.put("Documents/letter")
        self.put(".codex/worktrees/a/project/code")
        self.items()
        for path, place in ((self.home/"Documents", "personal"), (self.home/"Documents", "cache"),
                            (self.home/".codex/worktrees/a", "packages"), (self.home/"Library", "appcache")):
            path.mkdir(exist_ok=True, parents=True)
            row = care.record(path, path.lstat(), "space", "", clear=True, place=place, level="rebuild")
            care.atomic(self.state/"storage-review.json", {"time":care.now(), "items":[row]})
            with self.assertRaises(ValueError):
                care.action_plan(self.state, {"source":"space", "id":row["id"]}, "trash")

    def test_only_packages_in_older_tasks_are_easy_to_clear(self):
        for name, days in (("old", 40), ("new", 0)):
            self.put(f".codex/worktrees/{name}/project/node_modules/lib/index.js", days=days)
            self.put(f".codex/worktrees/{name}/project/code.py", 50000, days)
        # Files deep in a project can change without changing any folder's date.
        self.put(".codex/worktrees/edited/project/node_modules/lib/index.js", days=40)
        edited = self.put(".codex/worktrees/edited/project/src/components/view.ts", days=40)
        os.utime(edited)
        # Committing changes only the shared Git folder.
        self.put(".codex/worktrees/commit/project/node_modules/lib/index.js", days=40)
        self.put("repo/.git/worktrees/commit/index")
        link = self.home/".codex/worktrees/commit/project/.git"
        link.write_text("gitdir: " + str(self.home/"repo/.git/worktrees/commit") + "\n")
        self.age(link, 40)
        found = self.items()
        levels = {name:item["level"] for (place, name), item in found.items() if place == "packages"}
        self.assertEqual(levels, {"old":"rebuild", "new":"choose", "edited":"choose", "commit":"choose"})
        # Unfinished checks must not look like an unused task.
        with patch.object(storage_map, "TASK_ENTRIES", 1):
            self.assertEqual({item["level"] for item in self.items().values() if item["place"] == "packages"}, {"choose"})
        # Git cleanup rewrites a log without new work. A new entry is new work.
        log = self.put("repo/.git/worktrees/tidied/logs/HEAD")
        self.put(".codex/worktrees/tidied/project/node_modules/lib/index.js", days=40)
        link = self.home/".codex/worktrees/tidied/project/.git"
        link.write_text("gitdir: " + str(log.parent.parent) + "\n")
        self.age(link, 40)
        for days, level in ((40, "rebuild"), (1, "choose")):
            log.write_text(f"{'0'*40} {'1'*40} A Person <a@example.com> {int(time.time() - days*86400)} +0100\tcommit: x > 1\n")
            self.assertEqual(self.items()["packages", "tidied"]["level"], level)
        found = self.items()
        # The task row leaves out its packages, so nothing is counted twice.
        task = found["tasks", "Codex"]
        whole = int(subprocess.run(["du", "-sk", self.home/".codex/worktrees"], capture_output=True, text=True).stdout.split()[0]) * 1024
        packages = sum(item["bytes"] for (place, _), item in found.items() if place == "packages")
        self.assertAlmostEqual(task["bytes"] + packages, whole, delta=4096)
        self.assertFalse(task["clear"])

    def test_links_are_never_followed(self):
        outside = self.put("elsewhere/data").parent
        (self.home/".npm").mkdir()
        (self.home/".npm/_cacache").symlink_to(outside)
        (self.home/"Library/Caches").mkdir(parents=True)
        (self.home/"Library/Caches/App").symlink_to(outside)
        (self.home/".codex/worktrees/a").mkdir(parents=True)
        (self.home/".codex/worktrees/a/node_modules").symlink_to(outside)
        self.assertFalse([item for item in self.items().values() if item["clear"]])
        self.assertFalse(storage_map.removable(self.home/".npm/_cacache", "cache", self.home))

    def test_link_above_a_reviewed_folder_stops_removal(self):
        self.put(".npm/_cacache/data")
        item = self.items()["cache", "npm"]
        (self.home/".npm").rename(self.home/"moved")
        (self.home/".npm").symlink_to(self.home/"moved")
        with self.assertRaises(ValueError):
            care.action_plan(self.state, {"source":"space", "id":item["id"]}, "trash")

    def test_large_app_cache_lists_its_folders(self):
        self.put("Library/Caches/Builds/1.0/app", days=5)
        self.put("Library/Caches/Builds/1.1/app")
        found = self.items()
        self.assertFalse(found["appcache", "Builds · 1.0"]["newest"])
        self.assertTrue(found["appcache", "Builds · 1.1"]["newest"])
        self.assertNotIn(("appcache", "Builds"), found)

    def test_loose_files_keep_a_large_cache_on_the_list(self):
        self.put("Library/Caches/Builds/a/one")
        self.put("Library/Caches/Builds/b/one")
        self.put("Library/Caches/Builds/loose", 500000)
        found = self.items()
        self.assertIn(("appcache", "Builds"), found)
        self.assertNotIn(("appcache", "Builds · a"), found)

    def test_every_folder_is_counted_once(self):
        for name in (".codex/worktrees/a/project/node_modules/lib/index.js", ".codex/worktrees/a/project/code.py",
                     ".codex/sessions/one", ".npm/_cacache/data", ".npm/logs/one", ".tool/data", "Projects/app/code",
                     "Library/Application Support/Notes/Models/one", "Library/Application Support/Notes/data",
                     "Library/Application Support/com.apple.private/data", "Library/Caches/Builds/one/app",
                     "Library/Caches/Builds/two/app", "Library/Caches/com.apple.demo/one", "Library/Logs/one"):
            self.put(name, 200000)
        self.put("Downloads/old.dmg", 200000, days=40)
        self.items()
        listed = sum(item["bytes"] for item in self.result["items"])
        whole = sum(path.lstat().st_blocks * 512 for path in self.home.rglob("*"))
        self.assertAlmostEqual(listed, whole, delta=whole * .02)
        names = {item["name"] for item in self.result["items"]}
        self.assertLessEqual({".codex", ".tool", "Projects", "Library/Logs"}, names)
        self.assertFalse([name for name in names if name.startswith("com.apple.")])
        self.assertFalse([item for item in self.result["items"] if item["place"] in ("folder", "system") and item["clear"]])

    def test_old_installers_need_a_choice(self):
        self.put("Downloads/old.dmg", days=40)
        self.put("Downloads/new.dmg")
        self.put("Downloads/old.zip", days=40)
        found = self.items()
        self.assertEqual([name for place, name in found if place == "installer"], ["old.dmg"])
        self.assertEqual(found["installer", "old.dmg"]["level"], "choose")
        # Downloads leaves out the installer that has its own row.
        self.assertLess(found["personal", "Downloads"]["bytes"], 3 * found["installer", "old.dmg"]["bytes"])

    def test_batch_moves_reviewed_folders_and_reports_changes(self):
        self.put(".npm/_cacache/data")
        self.put(".cache/uv/data")
        found = self.items()
        refs = [{"source":"space", "id":found["cache", name]["id"]} for name in ("npm", "uv")]
        plan = care.dispatch({"op":"planBatch", "refs":refs}, self.state)["items"]
        self.put(".cache/uv/another")
        with patch.object(care, "command") as native:
            result = care.dispatch({"op":"applyBatch", "items":plan}, self.state)
        self.assertEqual(result["moved"], [refs[0]["id"]])
        self.assertEqual(len(result["failed"]), 1)
        self.assertEqual(native.call_args.args[0][1:3], ["trash", str(self.home/".npm/_cacache")])
        self.assertTrue((self.home/".cache/uv/data").is_file())

    def test_stalled_and_blocked_folders_are_reported(self):
        self.put(".npm/_cacache/data")
        self.put("Library/Caches/PrivateService/data")
        script = self.home/"du"
        script.write_text("#!/bin/sh\nexec sleep 30\n")
        script.chmod(0o755)
        with patch.object(storage_map, "DU", str(script)), patch.object(storage_map, "PLACE_SECONDS", .2):
            started = time.monotonic()
            self.assertFalse(self.items())
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(self.result["unmeasured"], ["npm", "some app data", "some protected folders"])

    def test_cancelling_stops_measurement(self):
        script = self.home/"du"
        script.write_text("#!/bin/sh\nexec sleep 30\n")
        script.chmod(0o755)
        started, real = [], subprocess.Popen
        def launch(*args, **kwargs):
            started.append(real(*args, **kwargs))
            return started[-1]
        with patch.object(storage_map, "DU", str(script)), patch.object(storage_map.subprocess, "Popen", launch), \
                patch.object(storage_map.time, "sleep", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            storage_map.measure([self.home])
        self.assertIsNotNone(started[0].poll())

    def test_overview_returns_the_saved_review(self):
        self.put(".npm/_cacache/data")
        self.items()
        value = care.dispatch({"op":"overview"}, self.state)
        self.assertEqual(value["storage"]["items"], self.result["items"])
        (self.home/".npm/_cacache").rename(self.home/"cleared")
        saved = care.dispatch({"op":"overview"}, self.state)["storage"]["items"]
        self.assertFalse([item for item in saved if item["place"] == "cache"])
        (self.state/"storage-review.json").write_text('{"time":"now","items":[4]}')
        value = care.dispatch({"op":"overview"}, self.state)
        self.assertIsNone(value["storage"])
        self.assertEqual(len(value["notices"]), 1)

    def test_build_includes_every_file_the_app_loads(self):
        root = Path(storage_map.__file__).parent
        build = (root/"build-mac.sh").read_text().split()
        for name in re.findall(r'(?:src|href)="([a-z]+\.(?:js|css))"', (root/"ui/index.html").read_text()):
            self.assertIn("ui/" + name, build)
        self.assertIn("storage_map.py", build)


if __name__ == "__main__":
    unittest.main()
