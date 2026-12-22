"""Offline release preparation tests. All image contents here are inert fixtures."""

from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("prepare_downloads", ROOT / "packaging/prepare_downloads.py")
downloads = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(downloads)
TEAM = "TEST123456"


class DownloadTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.version, self.build = downloads.metadata()
        self.images = {}
        self.app = self.base / "volume/Mac Scanner.app"
        self.app.mkdir(parents=True)
        (self.app.parent / "Applications").symlink_to("/Applications")
        self.info = plistlib.loads((ROOT / "Info.plist").read_bytes())
        self.info["LSMinimumSystemVersion"] = "14.8"
        self.wrong_arch = False
        for arch in downloads.ARCHES:
            path = self.base / f"Mac-Scanner-{self.version}-{arch}.dmg"
            path.write_text("inert fixture " + arch)
            self.images[arch] = path
        for name in ("MacOS/MacScanner", "MacOS/CareHelper", "MacOS/VerifyIndicators", "MacOS/SkillCheck", "MacOS/VerifiedInstaller",
                     "Resources/runtime/python/bin/python3.13", "Resources/runtime/clamav/bin/clamd",
                     "Resources/runtime/clamav/bin/freshclam"):
            self.write(name, b"fixture")
        for source, name in downloads.resources():
            self.write(name, source.read_bytes())
        self.policy = []
        self.failure = None

    def write(self, name, content):
        path = self.app / "Contents" / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(content)

    @contextmanager
    def volume(self, image):
        self.arch = next(arch for arch, path in self.images.items() if image == path)
        self.write("Info.plist", plistlib.dumps(self.info))
        yield self.app.parent

    def run_check(self, *args):
        self.policy.append(args)
        if self.failure == (Path(args[0]).name, args[-1].suffix):
            raise subprocess.CalledProcessError(1, args)
        if args[0].endswith("lipo"):
            return "arm64" if self.wrong_arch else self.arch
        return ""

    def pair(self, team=TEAM):
        with patch.object(downloads, "mounted", self.volume), patch.object(downloads, "run", self.run_check):
            return downloads.verify_pair(self.base, team)

    def test_expected_images_and_publisher(self):
        version, build, assets = self.pair()
        self.assertEqual((version, build), (self.version, self.build))
        notes = downloads.release_notes(version, build, assets)
        for arch, asset in assets.items():
            self.assertIn("Download for " + downloads.ARCHES[arch], notes)
            self.assertIn(f"/releases/download/v{version}/Mac-Scanner-{version}-{arch}.dmg", notes)
            self.assertEqual(asset["digest"], "sha256:" + downloads.checksum(self.images[arch]))
        signatures = [args for args in self.policy if any(TEAM in str(arg) for arg in args)]
        self.assertEqual(len(signatures), 4)
        for args in signatures:
            self.assertIn(downloads.DEVELOPER_ID, str(args))
            self.assertIn("notarized", str(args))
        self.assertIn(downloads.DEVELOPER_ID, (ROOT / "UpdateRelease.swift").read_text())
        self.assertEqual(sum("stapler" in args for args in self.policy), 4)
        self.assertEqual(sum(args[0].endswith("spctl") for args in self.policy), 4)

    def test_missing_linked_empty_oversize_and_changed(self):
        path = self.images["x86_64"]
        path.unlink()
        with self.assertRaises(ValueError):
            self.pair()
        self.assertEqual(self.policy, [])
        path.symlink_to(self.images["arm64"])
        with self.assertRaises(ValueError):
            self.pair()
        path.unlink()
        path.touch()
        with self.assertRaises(ValueError):
            self.pair()
        path.write_bytes(b"second image")
        with patch.object(downloads, "MAX_SIZE", 5), self.assertRaises(ValueError):
            self.pair()
        original = self.run_check

        def change(*args):
            path.write_bytes(b"changed during check")
            return original(*args)

        self.run_check = change
        with self.assertRaisesRegex(ValueError, "changed during review"):
            self.pair()

    def test_each_trust_failure_stops_review(self):
        for extension in [".dmg", ".app"]:
            for tool in ["codesign", "xcrun", "spctl"]:
                self.failure = (tool, extension)
                with self.subTest(tool=tool, extension=extension), self.assertRaises(subprocess.CalledProcessError):
                    self.pair()
        with self.assertRaises(ValueError):
            self.pair('OTHER"TEAM')

    def test_architecture_bundle_build_and_contents(self):
        self.wrong_arch = True
        with self.assertRaisesRegex(ValueError, "architecture"):
            self.pair()
        self.wrong_arch = False
        for field in ("CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "LSMinimumSystemVersion"):
            with patch.dict(self.info, {field: "other"}), self.subTest(field=field), self.assertRaises(ValueError):
                self.pair()
        self.write("Resources/scanner.py", b"different worker")
        with self.assertRaisesRegex(ValueError, "Different"):
            self.pair()

    def test_always_detach_after_mount(self):
        with patch.object(downloads, "run", return_value="") as run:
            with self.assertRaisesRegex(RuntimeError, "failed inside"):
                with downloads.mounted(self.images["arm64"]) as point:
                    raise RuntimeError("failed inside")
        self.assertIn("-readonly", run.call_args_list[0].args)
        self.assertIn("-noautoopen", run.call_args_list[0].args)
        self.assertEqual(run.call_args.args, ("/usr/bin/hdiutil", "detach", point))
        self.assertFalse(point.exists())

    def test_published_asset_check(self):
        version, _, assets = self.pair()
        release = {"draft": False, "prerelease": False, "tag_name": "v" + version, "assets": list(assets.values())}
        downloads.check_listing(json.dumps(release), version, assets)
        for field, bad in [("tag_name", "v0.0.1"), ("draft", True), ("prerelease", True),
                           ("assets", release["assets"] * 2), ("assets", release["assets"][1:])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                downloads.check_listing(json.dumps({**release, field: bad}), version, assets)
        for field in ("state", "size", "digest", "browser_download_url", "name"):
            altered = json.loads(json.dumps(release))
            altered["assets"][1][field] = "changed"
            with self.subTest(field=field), self.assertRaises(ValueError):
                downloads.check_listing(json.dumps(altered), version, assets)

    def test_failed_preparation_writes_nothing_and_success_preserves_previous_review(self):
        output = self.base / ("review-v" + self.version)
        args = ["prepare_downloads.py", "--team", TEAM, "--images", str(self.base)]
        with patch.object(sys, "argv", args), patch.object(sys, "platform", "darwin"), \
             patch.object(downloads, "mounted", self.volume), patch.object(downloads, "run", self.run_check), \
             patch("builtins.print"):
            self.failure = ("spctl", ".app")
            with self.assertRaises(subprocess.CalledProcessError):
                downloads.main()
            self.assertFalse(output.exists())
            self.failure = None
            downloads.main()
            notes = (output / "RELEASE.md").read_text()
            hashes = (output / "SHA256SUMS").read_text()
            for path in self.images.values():
                self.assertIn(path.name, notes)
                self.assertIn(downloads.checksum(path) + "  " + path.name, hashes)
            with self.assertRaises(FileExistsError):
                downloads.main()
            self.assertEqual(notes, (output / "RELEASE.md").read_text())

    @unittest.skipUnless(sys.platform == "darwin", "Needs the real macOS signing tools")
    def test_real_mac_rejects_inert_unsigned_images(self):
        with self.assertRaises(subprocess.CalledProcessError):
            downloads.verify_pair(self.base, TEAM)


if __name__ == "__main__":
    unittest.main()
