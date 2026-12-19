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

    class PerFile:
        def __init__(self, path):
            self.path = path

        def inspect(self, fd):
            return scanner.inspect_file(self.path,fd)

    modes = {"per_file":PerFile,"session":scanner.WorkerConnections}
    times = {mode:[] for mode in modes}
    workers = scanner.worker_budget()
    for iteration in range(6):
        order = list(modes) if iteration%2 == 0 else list(reversed(modes))
        for mode in order:
            report = scanner.new_report("custom",[folder])
            with patch.object(scanner,"WorkerConnections",modes[mode]), patch.object(scanner,"worker_budget",lambda:workers):
                start = time.perf_counter()
                scanner.scan_paths(endpoint,[folder],report,lambda _:None,set())
                duration = time.perf_counter()-start
            assert report["checked"] == 520 and not report["skipped"] and not report["detections"], report
            if iteration:
                times[mode].append(round(1000*duration,2))
    return {"workers":workers, "ms":times, "median_ms":{k:statistics.median(v) for k,v in times.items()}}
