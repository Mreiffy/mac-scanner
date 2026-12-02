"""Opt-in live check. Requires ClamAV and its official update service."""
import base64
import json
import os
import subprocess
from pathlib import Path
import tempfile
import zipfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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
        run = subprocess.run([sys.executable, "-I", scanner.__file__, "--json", "custom", "--", str(samples), str(selected_file)],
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
        health = subprocess.check_output([sys.executable, "-I", scanner.__file__, "health"],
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
            ref = {"source":"vault","id":item["id"]}
            action = "restore" if item["path"].endswith(".zip") else "erase"
            care.execute(state, ref, action, item["path"], [])
        assert (samples/"archive.zip").is_file() and not selected_file.exists()
        assert not care.vault_list(state)
        print("Quarantine, restore, and isolated permanent deletion verified on harmless test fixtures.")


if __name__ == "__main__":
    main()
