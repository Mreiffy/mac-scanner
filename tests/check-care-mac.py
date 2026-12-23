"""Exercise the bundled care worker and native helpers using disposable fixtures."""
import json
import plistlib
from pathlib import Path
import subprocess
import tempfile
import uuid
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import care

bundle = Path("build/Mac Scanner.app/Contents").resolve()
worker = bundle / "Resources/care.py"
helper = bundle / "MacOS/CareHelper"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    env = dict(care.os.environ, HOME=tmp)
    def query(op, **fields):
        proc = subprocess.run(["/usr/bin/python3","-I",str(worker)],input=json.dumps({"op":op,**fields}),
                              text=True,capture_output=True,env=env,check=True)
        return json.loads(proc.stdout)["value"]
    assert query("overview")["vault"] == []
    assert query("performance")["total"] > 0
    samples = root/"Downloads"
    samples.mkdir()
    fixture = samples / ("mac-scanner-smoke-" + str(uuid.uuid4()) + ".txt")
    fixture.write_text("Harmless, disposable Trash integration fixture.")
    stale = care.identity(fixture.lstat())
    fixture.write_text("New content, different size.")
    assert subprocess.run([str(helper),"trash",str(fixture),*stale],capture_output=True).returncode != 0
    assert fixture.exists()
    subprocess.run([str(helper),"trash",str(fixture),*care.identity(fixture.lstat())],check=True,timeout=30)
    assert not fixture.exists()
    source = bundle/"Resources/ui/folder.webp"
    # Tiny copies of one real image allow two distinct image paths to be compared on macOS.
    import shutil
    for name in ("image-a.webp","image-b.webp"):
        shutil.copyfile(source, samples/name)
    app = root/"Applications"/"Scanner Removal Fixture.app"
    (app/"Contents").mkdir(parents=True)
    bundle_id = "org.example.scanner-fixture-" + str(uuid.uuid4())
    (app/"Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier":bundle_id,
        "CFBundlePackageType":"APPL","CFBundleName":"Scanner Removal Fixture","CFBundleVersion":"1"}))
    cache = root/"Library/Caches"/bundle_id
    cache.mkdir(parents=True)
    (cache/"sample").write_text("Disposable app cache fixture.")
    reviewed=query("inventory")["groups"]
    assert reviewed["similar"] and reviewed["duplicates"]
    selected = next(row for row in reviewed["apps"] if row["bundle"] == bundle_id)
    ref = {"source":"catalog","id":selected["id"]}
    plan=query("plan",ref=ref,action="uninstall")
    query("apply",ref=ref,action="uninstall",target=plan["target"],expected=plan["expected"])
    assert not app.exists() and cache.exists()
    reviewed=query("inventory")["groups"]
    leftover=next(row for row in reviewed["leftovers"] if row["bundle"] == bundle_id)
    ref={"source":"catalog","id":leftover["id"]}
    plan=query("plan",ref=ref,action="trash")
    nested = root/"Applications/Utilities/Relocated Fixture.app/Contents"
    nested.mkdir(parents=True)
    (nested/"Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier":bundle_id,"CFBundlePackageType":"APPL"}))
    try:
        query("apply",ref=ref,action="trash",target=plan["target"],expected=plan["expected"])
        raise AssertionError("The remaining app copy should protect its cache")
    except subprocess.CalledProcessError as exc:
        assert "still uses its data" in exc.stdout and cache.exists(), exc.stdout
    shutil.rmtree(nested.parent)  # Disposable second app fixture, owned by this test.
    query("apply",ref=ref,action="trash",target=plan["target"],expected=plan["expected"])
    assert not cache.exists()
    # Older AI task packages move as one folder. The task's own code must stay.
    task = root/".codex/worktrees/a1b2/project"
    packages = task/"node_modules/example"
    packages.mkdir(parents=True)
    (packages/"index.js").write_bytes(b"x" * 60 * care.MIB)
    (task/"code.py").write_text("print('keep me')")
    (root/"Library/Caches/pip").symlink_to(samples)
    when = care.time.time() - 40 * care.DAY
    for path in (packages/"index.js", packages, packages.parent, task/"code.py", task, task.parent):
        care.os.utime(path, (when, when))
    started = care.time.monotonic()
    found = query("storage")
    print("Storage review:", round(care.time.monotonic() - started, 1), "seconds;", "not measured:", found["unmeasured"])
    # Shared system folders explain the disk but are never offered for removal.
    assert any(item["place"] == "system" for item in found["items"]), found["items"]
    row, = [item for item in found["items"] if item["clear"]]
    assert row["place"] == "packages" and row["level"] == "rebuild" and 60 * care.MIB <= row["bytes"] < 61 * care.MIB, row
    items = query("planBatch", refs=[{"source":"space","id":row["id"]}])["items"]
    result = query("applyBatch", items=items)
    assert result == {"moved":[row["id"]],"failed":[]}, result
    assert not packages.parent.exists() and (task/"code.py").exists() and samples.is_dir()
    assert not [item for item in query("overview")["storage"]["items"] if item["clear"]]
    assert subprocess.run([str(helper),"evict",str(source),*care.identity(source.lstat())],capture_output=True).returncode != 0
    assert source.exists()
    print("Native Trash, app uninstall, separately confirmed app-data removal, photo matching, storage review, and refusal to evict a non-iCloud file passed.")
