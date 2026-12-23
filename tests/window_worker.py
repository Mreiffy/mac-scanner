"""Disposable worker for the native window test bundle."""
import fcntl
import json
import os
import plistlib
from pathlib import Path
import signal
import sys
import uuid

state = Path.home() / "Library/Application Support/Mac File Scanner"


def emit(**event):
    print(json.dumps(event), flush=True)


def cancel(*_):
    report = dict(id=str(uuid.uuid4()), scope="full", state="cancelled", message="Scan cancelled.",
                  checked=7, skipped=1, detections=0, links=0, roots=["/"], findings=[], coverage={"changed": 1},
                  issues=[{"path":"/fixture/file", "reason":"File changed", "category":"changed"}],
                  finished="2026-01-01T00:00:00Z")
    (state/"history"/(report["id"]+".json")).write_text(json.dumps(report))
    emit(event="result", report=report)
    sys.exit(2)


if __name__ == "__main__":
    if sys.argv[1:] == ["--prepare"]:
        agent = Path.home()/"Library/LaunchAgents/example.plist"
        agent.parent.mkdir(parents=True,exist_ok=True)
        agent.write_bytes(plistlib.dumps({"ProgramArguments":["/bin/sh","fixture-private-argument"]}))
        (state/"history").mkdir(parents=True)
        (Path.home()/"Downloads").mkdir(exist_ok=True)
        (Path.home()/".mcp.json").write_text(json.dumps({"mcpServers":{"private-server":{
            "url":"https://example.invalid", "headers":{"Authorization":"private-fixture-value"}}}}))
        (state/"definitions").mkdir()
        (state/"definitions/main.cvd").touch()
        (state/"definitions/bytecode.cvd").touch()
        (state/"definitions/daily.cld").write_bytes(b"ClamAV-VDB:date:12345:1:90:x:x:fixture:1700000000".ljust(512))
        (state/"definition-check.json").write_text(json.dumps({"success":{"checked":"2026-01-01T00:00:00Z"}}))
        sample = Path.home() / "safe-finding.txt"
        sample.write_text("A disposable recovery test.")
        log = Path.home() / "Library/Logs/review-test.log"
        log.parent.mkdir(exist_ok=True)
        log.write_text("A disposable cleanup example.")
        os.utime(log,(1,1))
        stat = sample.stat()
        signature = [str(n) for n in (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_mode)]
        parent = sample.parent.stat()
        report = dict(id="11111111-1111-4111-8111-111111111111",scope="custom",state="finished",action_tracking=True,checked=1,
                      skipped=0,detections=1,links=0,roots=[str(sample)],coverage={},issues=[],
                      findings=[dict(path=str(sample),reason="Eicar-Test-Signature",identity=signature,
                                     parent=[str(parent.st_dev),str(parent.st_ino)])],finished="2026-01-01T00:00:00Z")
        (state/"history"/(report["id"]+".json")).write_text(json.dumps(report))
        # The unresolved report predates 100 normal checks and the window
        # process. Quarantine and restore should update it outside the latest 30.
        os.utime(state/"history"/(report["id"]+".json"), (100,100))
        for i in range(100):
            recent = dict(report,id=str(uuid.uuid4()),scope="quick",detections=0,findings=[],
                          finished="2026-01-02T00:00:00Z")
            (state/"history"/(recent["id"]+".json")).write_text(json.dumps(recent))
        sys.exit(0)
    assert sys.argv[1:] == ["--window-session"]
    # The real window session remains open after a result. In particular, the
    # test advances the retry clock before a one-shot worker may have exited.
    for frame in sys.stdin:
        request = json.loads(frame)
        scan_id = request.pop("id")
        uuid.UUID(scan_id)
        if request.get("automatic"):
            sample = Path.home()/"Downloads"/"watch-test.txt"
            assert request == {"scope":"custom","paths":[str(sample)],"automatic":True}
            assert sample.read_text() == "Fixture"
            marker = Path.home()/"watch-attempted"
            report = dict(id=str(uuid.uuid4()),scope="custom",automatic=True,roots=request["paths"],
                          checked=0,detections=0,skipped=0,links=0,findings=[],issues=[],coverage={},
                          state="failed",finished="2026-01-01T00:02:00Z")
            if not marker.exists():
                marker.touch()
                report.update(definition_failure={"message":"Offline","retry_after":None})
            else:
                (Path.home()/"watch-recovered").touch(exist_ok=False)
                report.update(checked=1,state="finished")
            (state/"history"/(report["id"]+".json")).write_text(json.dumps(report))
            emit(event="result", report=report)
            continue
        if request == {"scope":"quick","paths":[]}:
            (Path.home()/"ran-queued-scan").touch()
            report = dict(id=str(uuid.uuid4()),scope="quick",state="finished",checked=1,skipped=0,detections=0,
                 links=0,roots=["/fixture"],findings=[],issues=[],coverage={},finished="2026-01-01T00:01:00Z")
            (state/"history"/(report["id"]+".json")).write_text(json.dumps(report))
            emit(event="result", report=report)
            continue
        break
    else:
        sys.exit(0)
    assert request == {"scope":"full","paths":[]}
    assert (Path.home() / "brew-started").exists()
    lock = (state / "scan.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    signal.signal(signal.SIGTERM, cancel)
    for phase in ("updating", "loading", "scanning"):
        emit(event="phase", phase=phase, scope="full")
    progress = dict(event="progress", engineReady=True, path="/fixture/file", checked=7, skipped=0, detections=0, workers=4,
                    seconds=2, reused=0, bytes=4194304, inFlight=3, inFlightBytes=16777216)
    emit(**progress)
    batches = set()
    inspected = []
    for line in sys.stdin:
        control = json.loads(line)
        assert control["id"] == scan_id
        if "priorityDownloads" in control:
            order = json.loads((Path.home()/"priority-order.json").read_text())
            paths = control["priorityDownloads"]
            assert len(set(order)) == len(order) == 17
            assert paths and paths == order[len(inspected):len(inspected)+8]
            assert control["batch"] not in batches
            batches.add(control["batch"])
            inspected.extend(paths)
            assert all(Path(path).read_text() == "Fixture" for path in paths)
            report = dict(id=str(uuid.uuid4()),scope="custom",automatic=True,priority=True,roots=paths,
                          checked=len(paths),detections=0,skipped=0,links=0,findings=[],issues=[],coverage={},
                          state="finished",finished="2026-01-01T00:02:00Z")
            (state/"history"/(report["id"]+".json")).write_text(json.dumps(report))
            emit(event="downloadReport",report=report,id=control["batch"])
            continue
        emit(event="scanPaused",paused=control["paused"],id=scan_id)
        if not control["paused"]:
            assert len(batches) == 3 and len(inspected) == 17
            emit(**progress)
