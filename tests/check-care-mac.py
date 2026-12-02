"""Exercise the bundled care worker and native helpers using disposable fixtures."""
import json
from pathlib import Path
import subprocess
import tempfile
import uuid
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import care

bundle = Path("build/Mac File Scanner.app/Contents").resolve()
worker = bundle / "Resources/care.py"
helper = bundle / "MacOS/CareHelper"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    env = dict(care.os.environ, HOME=tmp)
    def query(op):
        proc = subprocess.run(["/usr/bin/python3","-I",str(worker)],input=json.dumps({"op":op}),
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
    reviewed=query("inventory")["groups"]
    assert reviewed["similar"] and reviewed["duplicates"]
    print("Native performance, stale-target rejection, Trash, image matching and duplicates passed.")
