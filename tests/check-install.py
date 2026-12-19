"""Verify in-place upgrades on a disposable macOS runner."""
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile

source = Path("build/Mac Scanner.app").resolve()
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    target = root / "Applications/Mac Scanner.app"
    target.parent.mkdir()
    subprocess.run(["/usr/bin/ditto", source, target], check=True)
    alias_identity = target.stat().st_ino
    contents_identity = (target / "Contents").stat().st_ino
    env = dict(os.environ, CFFIXED_USER_HOME=str(root), HOME=str(root))
    state = root / "Library/Application Support/Mac File Scanner"
    state.mkdir(parents=True)
    sentinel = state / "history-fixture"
    sentinel.write_text("keep")
    unsigned = subprocess.run([target / "Contents/MacOS/VerifiedInstaller", "2.0.0", "1", "f"*64],
                              env=env,capture_output=True,text=True,timeout=10)
    assert unsigned.returncode != 0 and "Developer ID required" in unsigned.stderr
    assert (target / "Contents").stat().st_ino == contents_identity
    command = ["/usr/bin/xcrun", "swift", "packaging/install-local.swift"]
    with (state / "scan.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with subprocess.Popen([*command, source, target], stdout=subprocess.PIPE, text=True, env=env) as install:
            try:
                assert "Waiting for the current scan" in install.stdout.readline()
                assert install.poll() is None and (target / "Contents").stat().st_ino == contents_identity
                with (state/"care.lock").open("a") as unrelated:
                    fcntl.flock(unrelated,fcntl.LOCK_SH | fcntl.LOCK_NB)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
            assert install.wait(timeout=40) == 0
    assert target.stat().st_ino == alias_identity and (target / "Contents").stat().st_ino != contents_identity
    assert sentinel.read_text() == "keep"
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", target], check=True)
    bad = root / "damaged/Mac Scanner.app"
    bad.parent.mkdir()
    subprocess.run(["/usr/bin/ditto", source, bad], check=True)
    (bad / "Contents/Resources/ui/app.js").write_text("damaged fixture")
    installed = (target / "Contents").stat().st_ino
    assert subprocess.run([*command, bad, target], env=env).returncode != 0
    assert (target / "Contents").stat().st_ino == installed
    subprocess.run(["/usr/bin/osascript", "-e", 'on run argv', "-e",
                    'tell application (item 1 of argv) to quit', "-e", 'end run', str(target)], timeout=15)
    print("In-place upgrade waited for the scan lock, preserved the bundle identity and data, relaunched, and rejected a damaged build.")
