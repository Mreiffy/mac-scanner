"""Verify both local public images and prepare GitHub release text. Never publish."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/Mreiffy/mac-scanner"
ARCHES = {"arm64": "Apple silicon", "x86_64": "Intel"}
BUNDLE = "io.github.mreiffy.mac-file-scanner"
MAX_SIZE = 512 * 1024 * 1024  # Same ceiling as UpdateRelease.swift.
# Match the updater's Developer ID Application trust policy, including the team.
DEVELOPER_ID = ("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "
                "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists")
WORKERS = ("scanner.py", "care.py", "storage_map.py", "skill_preflight.py", "checked_download.py", "ai_indicators.py",
           "ai_policy.py", "ai_changes.py", "ai_activity.py", "security_review.py", "shared_skills.py",
           "system_review.py", "skill_guard.py", "assistant_config.py", "assistant_check.py", "definitions/leaderboardcoup.json",
           "definitions/skill-rules.json", "skills/mac-scanner-preflight/SKILL.md")


def resources():
    for name in WORKERS:
        yield ROOT / name, "Resources/" + name
    for item in (ROOT / "ui").iterdir():
        if item.suffix in {".js", ".css", ".html", ".webp", ".svg"}:
            yield item, "Resources/ui/" + item.name
    yield ROOT / "docs/privacy.md", "Resources/Privacy.md"
    for agent in (ROOT / "packaging").glob("*.plist"):
        yield agent, "Library/LaunchAgents/" + agent.name


def run(*args):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, text=True).stdout.strip()


def metadata():
    plist = plistlib.loads((ROOT / "Info.plist").read_bytes())
    version, build = plist["CFBundleShortVersionString"], plist["CFBundleVersion"]
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}", version):
        raise ValueError("Invalid release version")
    if not re.fullmatch("[1-9][0-9]*", build) or plist["CFBundleIdentifier"] != BUNDLE:
        raise ValueError("Invalid app identity or build")
    return version, build


def checksum(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_SIZE:
        raise ValueError(f"Missing or invalid disk image: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as data:
        for block in iter(lambda: data.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@contextmanager
def mounted(image):
    # Only called after checking the image itself. Never execute the app or
    # recursively clean a mount point if detaching a volume fails.
    point = Path(tempfile.mkdtemp(prefix="MacScanner-release-")).resolve()
    try:
        run("/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
            "-quiet", "-mountpoint", point, image)
        try:
            yield point
        finally:
            run("/usr/bin/hdiutil", "detach", point)
    finally:
        if point.exists() and not point.is_mount():
            point.rmdir()


def verify_signature(path, requirement, *, app):
    extra = ("--deep", "--all-architectures") if app else ()
    run("/usr/bin/codesign", "--verify", "--strict", *extra, "-R=" + requirement, path)
    if app:
        run("/usr/bin/codesign", "--verify", "--strict", "--all-architectures",
            f'-R=identifier "{BUNDLE}"', path)
    run("/usr/bin/xcrun", "stapler", "validate", path)
    policy = ("execute",) if app else ("open", "--context", "context:primary-signature")
    run("/usr/sbin/spctl", "--assess", "--type", *policy, path)


def verify_contents(point, arch, version, build, requirement):
    app = point / "Mac Scanner.app"
    applications = point / "Applications"
    if app.is_symlink() or not app.is_dir() or not applications.is_symlink() or os.readlink(applications) != "/Applications":
        raise ValueError("Expected Mac Scanner.app and a link to /Applications")
    verify_signature(app, requirement, app=True)

    def file(name):
        path = app / "Contents" / name
        if not path.is_file() or path.resolve(strict=True) != path:
            raise ValueError(f"Missing or linked app component: {name}")
        return path

    info = plistlib.loads(file("Info.plist").read_bytes())
    expected = {"CFBundleIdentifier": BUNDLE, "CFBundleVersion": build, "CFBundleShortVersionString": version,
                "CFBundleExecutable": "MacScanner", "LSMinimumSystemVersion": "14.8"}
    if any(info.get(key) != value for key, value in expected.items()):
        raise ValueError(f"Unexpected app, version, build or system requirement in {arch} image")
    # The upstream ClamAV executables can be universal. The packaged Mac
    # launcher and its helpers must support the advertised architecture.
    binaries = ["MacOS/" + name for name in ("MacScanner", "CareHelper", "VerifyIndicators", "SkillCheck", "VerifiedInstaller")]
    binaries.extend(["Resources/runtime/python/bin/python3.13", "Resources/runtime/clamav/bin/clamd",
                     "Resources/runtime/clamav/bin/freshclam"])
    for name in binaries:
        architectures = run("/usr/bin/lipo", "-archs", file(name)).split()
        if arch not in architectures or (name == "MacOS/MacScanner" and architectures != [arch]):
            raise ValueError(f"Wrong architecture for {name} in {arch} image")
    for source, name in resources():
        if file(name).read_bytes() != source.read_bytes():
            raise ValueError(f"Different {name} in {arch} image")


def verify_pair(images, team):
    if not re.fullmatch("[A-Z0-9]{10}", team):
        raise ValueError("Supply the expected 10-character Apple Team ID")
    version, build = metadata()
    requirement = f'{DEVELOPER_ID} and certificate leaf[subject.OU] = "{team}" and notarized'
    files = {arch: images / f"Mac-Scanner-{version}-{arch}.dmg" for arch in ARCHES}
    hashes = {path: checksum(path) for path in files.values()}
    for arch, image in files.items():
        verify_signature(image, requirement, app=False)
        with mounted(image) as point:
            verify_contents(point, arch, version, build, requirement)
    # A release must still contain the exact pair inspected above.
    assets = {}
    for arch, path in files.items():
        if checksum(path) != hashes[path]:
            raise ValueError("A disk image changed during review")
        assets[arch] = {"name": path.name, "digest": "sha256:" + hashes[path],
                        "size": path.stat().st_size, "state": "uploaded",
                        "browser_download_url": f"{REPO}/releases/download/v{version}/{path.name}"}
    return version, build, assets


def check_listing(data, version, assets):
    if len(data) > 1_048_576:
        raise ValueError("Release metadata too large for the app updater")
    value = json.loads(data)
    if (not isinstance(value, dict) or value.get("draft") is not False or value.get("prerelease") is not False
            or value.get("tag_name") != "v" + version or not isinstance(value.get("assets"), list)):
        raise ValueError("Expected the stable release for this version")
    for asset in assets.values():
        matches = [item for item in value["assets"] if isinstance(item, dict) and item.get("name") == asset["name"]]
        if len(matches) != 1 or any(matches[0].get(key) != expected for key, expected in asset.items()):
            raise ValueError(f"Published asset missing, duplicated or changed: {asset['name']}")


def release_notes(version, build, assets):
    return f"""## Get Mac Scanner {version} for macOS 14.8 or later

Open **Apple menu → About This Mac**. Pick the download that matches your Mac.

- **Chip** says Apple M1, M2 or later → [Download for Apple silicon]({assets['arm64']['browser_download_url']})
- **Processor** says Intel → [Download for Intel]({assets['x86_64']['browser_download_url']})

Open the disk image. Drag **Mac Scanner** into **Applications**. Open it from Applications.
If macOS cannot verify the app, stop and leave it closed.

Choose **Set up checks**, review the options, then choose **Turn on checks**.
Come back to Home to confirm that macOS allowed the checks.
Close the window to keep watches running. Quitting stops them.
New downloads can open before a check completes. Wait for the result before opening them.

[Setup and support]({REPO}/blob/v{version}/docs/download.md) · [Privacy]({REPO}/blob/v{version}/docs/privacy.md) · Build {build}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--team", required=True, help="Expected Apple Team ID from your developer account")
    parser.add_argument("--images", type=Path, default=ROOT / "build")
    parser.add_argument("--check-upload", type=Path, help="Compare the stable GitHub release JSON with the local images")
    args = parser.parse_args()
    if sys.platform != "darwin":
        raise ValueError("Apple signature and notarization checks require macOS")
    images = args.images.resolve(strict=True)
    version, build, assets = verify_pair(images, args.team)
    if args.check_upload:
        check_listing(args.check_upload.read_bytes(), version, assets)
        print("Both uploaded assets match the locally verified images.")
        return
    output = images / ("review-v" + version)
    output.mkdir(mode=0o700)  # Do not overwrite an earlier review.
    (output / "SHA256SUMS").write_text("".join(
        f"{asset['digest'][7:]}  {asset['name']}\n" for asset in assets.values()), encoding="utf-8")
    (output / "RELEASE.md").write_text(release_notes(version, build, assets), encoding="utf-8")
    print(f"Verified both images. Review the local files in {output}. Nothing was published.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException, subprocess.CalledProcessError) as error:
        sys.exit(f"Download review stopped. {error}")
