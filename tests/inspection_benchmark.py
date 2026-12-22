"""Alternate transport modes on the same live clamd and harmless private files."""
from pathlib import Path
import statistics
import time
from unittest.mock import patch
import zipfile


def compare(scanner, home, endpoint):
    folder = Path(home)/"transport"
    folder.mkdir()
    for i in range(512):
        (folder/f"note-{i}.txt").write_text(f"Local inspection example {i}\n"*80)
    for i in range(8):
        with zipfile.ZipFile(folder/f"example-{i}.zip","w",zipfile.ZIP_DEFLATED) as archive:
            archive.write(folder/f"note-{i}.txt","note.txt")

    # Replacing the factory with the raw socket path selects the original
    # one-connection-per-file path, including the same reply parser.
    modes = {"per_file":lambda path:path, "session":scanner.WorkerConnections}
    times = {mode:[] for mode in modes}
    workers = scanner.worker_budget()
    for iteration in range(6):
        order = list(modes) if iteration%2 == 0 else list(reversed(modes))
        for mode in order:
            report = scanner.new_report("custom",[folder])
            with patch.object(scanner,"connection_pool",modes[mode]), patch.object(scanner,"worker_budget",lambda:workers):
                start = time.perf_counter()
                scanner.scan_paths(endpoint,[folder],report,lambda _:None,set())
                duration = time.perf_counter()-start
            assert report["checked"] == 520 and not report["skipped"] and not report["detections"], report
            if iteration:
                times[mode].append(round(1000*duration,2))
    return {"workers":workers, "ms":times, "median_ms":{k:statistics.median(v) for k,v in times.items()}}


def volume(scanner, home, marker):
    """Compare whole checks, including definition confirmation and engine startup."""
    # Controlled nested text tree, not a claim about a whole Mac. Use a fresh
    # window engine for the first run and no engine in memory before each repeat.
    folder = Path(home)/"volume-test"
    folder.mkdir()
    count = 4096
    for group in range(64):
        parent = folder/str(group)
        parent.mkdir()
        for index in range(64):
            line = f"Agenda for project {group}/{index}. Review the budget and next steps.\n"
            (parent/f"{index}.txt").write_text(line*64)

    engine = scanner.WindowEngine()
    results = {}

    def run(phase, matches):
        engine.close()
        started = time.monotonic()
        report = scanner.run_scan("quick",[folder],lambda _:None,window_engine=engine)
        wall = time.monotonic() - started
        assert report["state"] == "finished" and report["definitions"], report
        assert report["checked"] == count and not report["skipped"], report
        assert report["detections"] == len(matches), report
        assert {Path(f["path"]) for f in report["findings"]} == matches, report
        timing = report["timing"]
        results[phase] = {
            "wall":round(wall,3), "verified":timing["reused"], "matches":report["detections"],
            "files":report["checked"], "bytes":timing["bytes"], "update":timing["update"],
            "load":round(timing["load"]+timing.get("deferredLoad",0),3),
            "inspection":timing["seconds"], "no_reload":report.get("no_reload",False),
        }
        return report

    try:
        first = run("cold",set())
        assert first["timing"]["reused"] == 0
        repeated = run("idle",set())
        if repeated.get("no_reload"):
            assert repeated["timing"]["reused"] == count and engine.endpoint is None
        else:
            assert repeated["definitions"]["versions"] != first["definitions"]["versions"]
        changed = folder/"45/37.txt"
        fork = folder/"58/21.txt"
        changed.write_bytes(marker)
        (fork/"..namedfork/rsrc").write_bytes(marker)
        final = run("changed",{changed,fork})
        assert not final.get("no_reload")
        assert any(f["path"] == str(fork) and "resource fork" in f["reason"] for f in final["findings"])
        return results
    finally:
        engine.close()
