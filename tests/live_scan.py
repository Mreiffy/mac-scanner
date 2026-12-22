"""Opt-in live check. Requires ClamAV and its official update service."""
import base64
import fcntl
import json
import os
import subprocess
from pathlib import Path
import tempfile
import time
import platform
import plistlib
import shutil
import zipfile

import sys
resources = Path(sys.argv[1]).resolve() / "Contents/Resources" if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
sys.path.insert(0, str(resources))
import scanner
import care


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        samples = root / "samples"
        samples.mkdir()
        # Standard harmless EICAR test string. Keep the plaintext out of source checkouts.
        marker = base64.b64decode(
            "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")
        selected_file = root / "av-test.txt"
        selected_file.write_bytes(marker)
        (samples / "ordinary.txt").write_text("An ordinary document.")
        with zipfile.ZipFile(samples / "archive.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("inside.txt", marker)
        fork_file = samples/"forked-document"
        fork_file.write_text("Ordinary primary contents")
        (fork_file/"..namedfork/rsrc").write_bytes(marker)
        subprocess.run(["/usr/bin/zip","-q","-P","fixture-only","encrypted.zip","ordinary.txt"],
                       cwd=samples, check=True)
        with (samples/"oversized.bin").open("wb") as f:
            f.truncate(scanner.FILE_LIMIT + 1)
        (samples/"document-link").symlink_to(samples/"ordinary.txt")
        # Invoke the same isolated Python entry point as the native Mac window.
        state = root/"Library/Application Support/Mac File Scanner"
        run = subprocess.run([sys.executable, "-I", "-B", scanner.__file__, "--json", "custom", "--", str(samples), str(selected_file)],
                             env=dict(os.environ, HOME=str(root)), capture_output=True, text=True, timeout=1000)
        print(run.stdout, flush=True)
        assert run.returncode == 2, (run.returncode, run.stderr, run.stdout)
        events = [json.loads(line) for line in run.stdout.splitlines()]
        assert [e["phase"] for e in events if e["event"] == "phase"] == ["updating","loading","scanning"]
        r = events[-1]["report"]
        assert json.loads((state/"history"/(r["id"]+".json")).read_bytes()) == r
        assert r["state"] == "finished" and r["definitions"] and r["skipped"] == 2 and r["links"] == 1, r
        assert r["checked"] == 4 and r["detections"] == 3, r
        assert r["coverage"] == {"encrypted": 1, "oversized": 1}, r
        health = subprocess.check_output([sys.executable, "-I", "-B", scanner.__file__, "health"],
                                         env=dict(os.environ, HOME=str(root)), text=True)
        status = json.loads(health)
        assert status["missing"] == [] and status["success"] == r["definitions"], status
        assert status["daily"] == {"version":r["definitions"]["versions"]["daily"],
                                   "published":r["definitions"]["published"]}, status
        assert {Path(f["path"]).name for f in r["findings"]} == {"av-test.txt", "archive.zip", "forked-document"}, r
        assert {Path(it["path"]).name for it in r["issues"]} == {"encrypted.zip","oversized.bin"}, r
        assert any("resource fork" in it["reason"] for it in r["findings"]), r

        for index, finding in enumerate(r["findings"]):
            ref = {"source":"finding","id":r["id"],"index":index}
            care.execute(state, ref, "quarantine", finding["path"], [])
            assert not Path(finding["path"]).exists()
        for item in care.vault_list(state):
            ledger = state/"finding-actions"/(r["id"]+".json")
            assert json.loads(ledger.read_bytes())[str(item["finding"]["index"])] == "quarantined"
            ref = {"source":"vault","id":item["id"]}
            action = "restore" if item["path"].endswith(".zip") else "erase"
            care.execute(state, ref, action, item["path"], [])
            assert json.loads(ledger.read_bytes())[str(item["finding"]["index"])] == ("restored" if action == "restore" else "deleted")
        assert (samples/"archive.zip").is_file() and not selected_file.exists()
        assert not care.vault_list(state)
        # Use the packaged CLI, its TLS stack, the published rule feed, and real AV.
        url = "https://raw.githubusercontent.com/Mreiffy/mac-scanner/91e6a3e3f214a3098280f063c39d616ae0194e58/README.md"
        with (state/"scan.lock").open("a") as foreground:
            fcntl.flock(foreground,fcntl.LOCK_EX)
            preflight = subprocess.run([str(resources/"mac-scanner-preflight"), "--keep", "--", url],
                                       env=dict(os.environ,HOME=str(root)),text=True,capture_output=True,timeout=240)
        checked = json.loads(preflight.stdout)
        assert preflight.returncode == 0 and checked["verdict"] == "no_known_matches", checked
        kept = Path(checked["retained_path"])
        try:
            import hashlib
            assert hashlib.sha256(kept.read_bytes()).hexdigest() == checked["sha256"] == "4b271af21181073cf373264c710b164a33cae9065bb16bab6127a9fec2381d60"
            assert checked["rule_version"] >= 1 and checked["definitions"]["daily"]
            assert checked["indicators"]["status"] == "current" and checked["indicators"]["count"] > 0
        finally:
            kept.unlink()
            kept.parent.rmdir()
        import ai_indicators
        signed = (state/ai_indicators.FILE).read_bytes()
        _, signature = ai_indicators.HEADER.unpack_from(signed)
        body = signed[ai_indicators.HEADER.size:]
        ai_indicators.authenticate(body, signature)
        try:
            ai_indicators.authenticate(body + b" ", signature)
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("The native verifier accepted a modified snapshot")
        print("Verified signed AI reports, rejected a modified payload and returned the exact checked Markdown bytes.",flush=True)
        import checked_download
        downloads = root/"download-check/Downloads"
        downloads.mkdir(parents=True)
        def approve(offer):
            assert offer["sha256"] == checked["sha256"] and offer["name"] == "README.md"
            assert not (downloads/offer["name"]).exists()
            return "save"
        saved = checked_download.run(url,state,downloads.parent,lambda _:None,approve)
        assert saved["verdict"] == "saved", saved
        public = downloads/"README.md"
        assert hashlib.sha256(public.read_bytes()).hexdigest() == checked["sha256"]
        assert public.stat().st_mode & 0o177 == 0
        attr = subprocess.check_output(["/usr/bin/xattr","-p","com.apple.quarantine",str(public)])
        assert b"Mac Scanner" in attr
        public.unlink()
        print("Verified the private download, exact approved bytes and macOS quarantine attribute.",flush=True)
        benchmark(root, state, marker)
        check_window_rescan(root, marker)
        print("Quarantine, restore, and isolated permanent deletion verified on harmless test fixtures.",flush=True)
        # A published fixture also works from forks, release tarballs and local worktrees.
        folder_url = "https://github.com/Mreiffy/mac-scanner/tree/e0fecade562480afc8bc841441f6347cff0d9818/tests/fixtures/review-skill"
        flagged = subprocess.run([str(resources/"mac-scanner-preflight"),"--skill","--keep","--",folder_url],
                                 env=dict(os.environ,HOME=str(root)),text=True,capture_output=True,timeout=1000)
        decision = json.loads(flagged.stdout)
        assert flagged.returncode == 1 and decision["verdict"] == "review_required", decision
        assert "members" not in decision and "source" not in decision
        assert "override-instructions" in decision["reasons"] and decision["files"] == 2 and "retained_path" not in decision
        print("A harmless quoted pattern in a GitHub skill's helper document stopped installation.",flush=True)
        if resources.name == "Resources":
            from check_assistant_hook import exercise
            exercise(resources,root,live=folder_url)


def check_window_rescan(root, marker):
    sample = root / "Downloads/repeat-scan.txt"
    sample.write_text("Ordinary local file")
    with subprocess.Popen([sys.executable, "-I", "-B", scanner.__file__, "--window-session"],
                          env=dict(os.environ, HOME=str(root)), text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as worker:
        def scan(scan_id, pause=False):
            phases = []
            acknowledgments = []
            prioritized = False
            request = json.dumps({"id":scan_id, "scope":"custom", "paths":[str(sample)],
                                  "keepReady":True,"automatic":scan_id == "second"}) + "\n"
            if pause:
                request += json.dumps({"id":scan_id, "paused":True}) + "\n"
            worker.stdin.write(request)
            worker.stdin.flush()
            for line in worker.stdout:
                event = json.loads(line)
                if event["event"] == "phase":
                    phases.append(event["phase"])
                if event["event"] == "scanPaused":
                    assert event["id"] == scan_id
                    acknowledgments.append(event["paused"])
                    if event["paused"]:
                        download = root/"Downloads/newly-arrived.txt"
                        download.write_bytes(marker)
                        worker.stdin.write(json.dumps({"id":scan_id, "batch":"new", "priorityDownloads":[str(download)]}) + "\n")
                        worker.stdin.write(json.dumps({"id":scan_id, "paused":False}) + "\n")
                        worker.stdin.flush()
                if event["event"] == "downloadReport":
                    assert not prioritized and acknowledgments == [True] and event["id"] == "new", event
                    priority = event["report"]
                    assert priority["automatic"] and priority["priority"] and priority["engine_reused"],priority
                    assert priority["detections"] == priority["checked"] == 1 and priority["skipped"] == 0
                    assert priority["findings"][0]["path"] == str(download)
                    assert priority["definitions"] and priority["state"] == "finished"
                    prioritized = True
                    print("Detected a new EICAR download on the loaded engine before resuming the foreground check.",flush=True)
                if event["event"] == "result":
                    assert prioritized == pause
                    assert acknowledgments == ([True, False] if pause else [])
                    assert phases == ["updating","loading","scanning"], phases
                    r = event["report"]
                    assert r["state"] == "finished" and r["checked"] == 1 and r["skipped"] == 0, r
                    return r
            raise AssertionError("Window worker exited before the result")
        try:
            first = scan("first", pause=True)
            assert not first["engine_reused"] and not first["detections"]
            sample.write_bytes(marker)
            second = scan("second")
            assert second["automatic"] and second["detections"] == 1 and second["definitions"]
            if first["definitions"]["versions"] == second["definitions"]["versions"]:
                assert second["engine_reused"], second
        finally:
            worker.stdin.close()
            worker.wait(timeout=15)
    assert worker.returncode == 0
    print("Automatic download check refreshed definitions and detected the changed EICAR fixture.")


def benchmark(root, state, marker):
    downloads = root / "Downloads"
    downloads.mkdir()
    for i in range(64):
        (downloads / f"notes-{i}.txt").write_text(f"Meeting notes {i}\n" * 128)
    (downloads / "preferences.plist").write_bytes(plistlib.dumps({"language":"English"}))
    shutil.copyfile(resources / "ui/folder.webp", downloads / "photo.webp")
    with zipfile.ZipFile(downloads / "documents.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(downloads / "notes-0.txt", "document.txt")
    # Use the real Quick Scan root resolver against a disposable startup disk.
    command = """import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import scanner, json
home = Path.home()
roots = scanner.scan_roots("quick", [], home, home / "fixture-startup")
engine = scanner.WindowEngine()
try:
    def run():
        return scanner.run_scan("quick", roots, lambda _:None, window_engine=engine)
    first = run()
    repeat = run()
    assert repeat["state"] == "finished" and repeat["checked"] == 67 and repeat["skipped"] == 0
    if repeat["engine_reused"]:
        assert repeat["timing"]["reused"] > 0, repeat
    # Release the engine exactly as the idle timer does, keeping only the
    # verified, in-memory index. A changed definition set requires a reload.
    engine.close()
    idle = run()
    assert idle["state"] == "finished" and idle["checked"] == 67 and not idle["skipped"], idle
    if idle.get("no_reload"):
        assert idle["timing"]["reused"] == 67 and engine.endpoint is None, idle
    else:
        assert idle["definitions"]["versions"] != repeat["definitions"]["versions"], idle
    engine.close()
    sample = home / "Downloads/notes-0.txt"
    marker = sys.stdin.buffer.read()
    sample.write_bytes(marker)
    changed = run()
    assert changed["state"] == "finished" and changed["detections"] == 1, changed
    assert changed["findings"][0]["path"] == str(sample)
    sys.path.insert(0,sys.argv[2])
    import inspection_benchmark
    comparison = inspection_benchmark.compare(scanner, home, engine.endpoint)
    assert not changed.get("no_reload") and engine.endpoint is not None
    engine.close()
    volume = inspection_benchmark.volume(scanner,home,marker)
    print(json.dumps([first, repeat["timing"], idle["timing"], changed["timing"], comparison, volume]))
finally:
    engine.close()
"""
    started = time.monotonic()
    with tempfile.TemporaryFile(mode="w+") as output:
        worker = subprocess.Popen([sys.executable, "-I", "-B", "-c", command, str(resources), str(Path(__file__).resolve().parent)],
                                  env=dict(os.environ, HOME=str(root)), stdout=output, stdin=subprocess.PIPE)
        worker.stdin.write(marker)
        worker.stdin.close()
        peak_kib = 0
        try:
            while worker.poll() is None:
                if time.monotonic() - started > 1000: raise TimeoutError("Quick Scan exceeded test timeout")
                rows = subprocess.check_output(["/bin/ps","-axo","pid=,ppid=,rss="], text=True)
                processes = [tuple(map(int,line.split())) for line in rows.splitlines() if line.strip()]
                descendants = {worker.pid}
                while True:
                    expanded = descendants | {pid for pid,parent,_ in processes if parent in descendants}
                    if expanded == descendants: break
                    descendants = expanded
                peak_kib = max(peak_kib, sum(rss for pid,_,rss in processes if pid in descendants))
                time.sleep(0.25)
        finally:
            if worker.poll() is None:
                worker.terminate()
                worker.wait()
        output.seek(0)
        report, repeat, idle, changed, comparison, volume = json.load(output)
    assert worker.returncode == 0 and report["state"] == "finished" and report["checked"] == 67, report
    assert report["detections"] == report["skipped"] == 0, report
    model = subprocess.check_output(["/usr/sbin/sysctl","-n","hw.model"],text=True).strip()
    measurement = (f"{model} ({platform.machine()}), macOS {platform.mac_ver()[0]}: "
                   f"67 clean fixtures, 0 flagged, {report['timing']['workers']} workers, "
                   f"first inspection {report['timing']['seconds']} s, repeat {repeat['seconds']} s "
                   f"({repeat['reused']} reverified), changed EICAR fixture detected, "
                   f"sampled peak worker + engine RSS {peak_kib / 1024:.0f} MiB. "
                   f"Daily definitions {report['definitions']['versions']['daily']}.")
    print(measurement, flush=True)
    print("Inspection benchmark (520 files, warm engine, 5 trials per mode)", json.dumps(comparison),flush=True)
    print("4096-file whole checks (seconds)",json.dumps(volume),flush=True)
    print("Quick scan phase timings", json.dumps(report["timing"]),flush=True)
    print("After idle release",json.dumps(idle),flush=True)
    print("After replacement",json.dumps(changed),flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print("### 4,096 nested text files",file=summary)
            print("Elapsed time includes the pre-scan definition check, engine preparation and report. "
                  "The changed run places harmless EICAR in one data file and a separate resource fork.",file=summary)
            print("| Run | Seconds | Reverified | Detected | Engine load (s) |",file=summary)
            print("| --- | ---: | ---: | ---: | ---: |",file=summary)
            for phase,r in volume.items():
                print(f"| {phase} | {r['wall']} | {r['verified']} | {r['matches']} | {r['load']} |",file=summary)
            print("",file=summary)
            print("After idle release",json.dumps(idle),file=summary)
            print("Changed file after idle",json.dumps(changed),file=summary)
            print("### Local scan fixtures\n\n"+measurement+"\n",file=summary)
            print("Quick phases in seconds",json.dumps(report["timing"]),file=summary)
            print("\n520-file connection comparison in milliseconds",json.dumps(comparison),file=summary)
            print("\nClamAV database versions",json.dumps(report["definitions"]["versions"]),file=summary)


if __name__ == "__main__":
    main()
