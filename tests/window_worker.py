"""Disposable worker for the native window test bundle."""
import json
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
        (state/"history").mkdir(parents=True)
        (state/"definitions").mkdir()
        (state/"definitions/daily.cld").write_bytes(b"ClamAV-VDB:date:12345:1:90:x:x:fixture:1700000000".ljust(512))
        (state/"definition-check.json").write_text(json.dumps({"success":{"checked":"2026-01-01T00:00:00Z"}}))
        sys.exit(0)
    assert sys.argv[1:] == ["--json", "full"]
    signal.signal(signal.SIGTERM, cancel)
    for phase in ("updating", "loading", "scanning"):
        emit(event="phase", phase=phase, scope="full")
    emit(event="progress", path="/fixture/file", checked=7, skipped=0, detections=0)
    signal.pause()
