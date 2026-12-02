"""Disposable worker for the native window test bundle."""
import json
import signal
import sys


def emit(**event):
    print(json.dumps(event), flush=True)


def cancel(*_):
    emit(event="result", report=dict(scope="full", state="cancelled", message="Scan cancelled.",
                                    checked=7, skipped=0, detections=0, links=0, roots=["/"],
                                    findings=[], issues=[], finished="2026-01-01T00:00:00Z"))
    sys.exit(2)


if __name__ == "__main__":
    assert sys.argv[1:] == ["--json", "full"]
    signal.signal(signal.SIGTERM, cancel)
    for phase in ("updating", "loading", "scanning"):
        emit(event="phase", phase=phase, scope="full")
    emit(event="progress", path="/fixture/file", checked=7, skipped=0, detections=0)
    signal.pause()
