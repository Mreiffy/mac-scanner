"""Verify in-place upgrades on a disposable macOS runner."""
import fcntl
import os
import plistlib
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
    unsigned = subprocess.run([target/"Contents/MacOS/VerifiedInstaller","2.0.0","1","f"*64,"--after-quit"],
                              env=env,capture_output=True,text=True,timeout=10)
    assert unsigned.returncode != 0 and "Developer ID required" in unsigned.stderr
    assert (target / "Contents").stat().st_ino == contents_identity
    command = ["/usr/bin/xcrun", "swift", "packaging/install-local.swift"]
    # Exercise the local swap primitive in isolation. The production installer
    # above must reject this same ad hoc fixture before it touches the network.
    harness = root/"main.swift"
    harness.write_text(Path("packaging/install-local.swift").read_text().split("#if SCANNER_UPDATER")[0]+"""
    let args = CommandLine.arguments
    let target = URL(fileURLWithPath:args[2])
    do {
        try install(URL(fileURLWithPath:args[1]),at:target,afterQuit:true,verifyInstalled:{ _ in
            if args[3] == "rollback" { throw problem("fixture rollback") }
        })
        if !running(at:target).isEmpty { exit(2) }
    } catch {
        print(error.localizedDescription)
        exit(1)
    }
    """)
    executable = root/"closed-test"
    subprocess.run(["xcrun","swiftc",harness,"-o",executable],check=True)
    def closed(case,expected,message=""):
        result = subprocess.run([executable,source,target,case],env=env,timeout=40,capture_output=True,text=True)
        assert result.returncode == expected and message in result.stdout, (result.stdout,result.stderr)
    with (state/"preflight-scan.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        closed("busy",1,"Update deferred")
    closed("rollback",1,"fixture rollback")
    assert (target/"Contents").stat().st_ino == contents_identity
    closed("closed",0,"Installed Mac Scanner")
    assert target.stat().st_ino == alias_identity and sentinel.read_text() == "keep"
    contents_identity = (target/"Contents").stat().st_ino
    # Only the disposable copy is touched. An older but otherwise valid build
    # must be refused before the current installation is stopped or swapped.
    older = root / "older/Mac Scanner.app"
    older.parent.mkdir()
    subprocess.run(["/usr/bin/ditto", source, older], check=True)
    info = older / "Contents/Info.plist"
    fields = plistlib.loads(info.read_bytes())
    fields["CFBundleVersion"] = str(int(fields["CFBundleVersion"]) - 1)
    info.write_bytes(plistlib.dumps(fields))
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", older], check=True)
    rejected = subprocess.run([*command, older, target], env=env, text=True, capture_output=True, timeout=60)
    assert rejected.returncode != 0 and "newer build" in rejected.stderr, rejected.stderr
    assert (target / "Contents").stat().st_ino == contents_identity
    # Rechecking only the original source is insufficient if the staged copy
    # changes while waiting for an active file operation.
    with (state/"care.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with subprocess.Popen([*command, source, target], stdout=subprocess.PIPE, text=True, env=env) as install:
            try:
                assert "Waiting for the current scan" in install.stdout.readline()
                staged, = target.parent.glob(".mac-scanner-install-*/Mac Scanner.app")
                (staged/"Contents/Resources/ui/app.js").write_text("modified test fixture")
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
            assert install.wait(timeout=40) != 0
    assert (target/"Contents").stat().st_ino == contents_identity and sentinel.read_text() == "keep"
    assert not any(target.parent.glob(".mac-scanner-install-*"))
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
    closed("reopened",1,"Update deferred")
    assert (target/"Contents").stat().st_ino == installed
    assert subprocess.run([*command, bad, target], env=env).returncode != 0
    assert (target / "Contents").stat().st_ino == installed
    subprocess.run(["/usr/bin/osascript", "-e", 'on run argv', "-e",
                    'tell application (item 1 of argv) to quit', "-e", 'end run', str(target)], timeout=15)
    print("In-place upgrade preserved identity and data, waited for scans, relaunched, and rejected downgraded, damaged and edited staging builds.")
