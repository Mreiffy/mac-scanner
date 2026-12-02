"""Opt-in live check. Requires ClamAV and its official update service."""
import base64
import json
from pathlib import Path
import tempfile
import zipfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scanner


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        samples = root / "samples"
        samples.mkdir()
        # Standard harmless EICAR test string. Keep the plaintext out of source checkouts.
        marker = base64.b64decode(
            "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")
        (samples / "av-test.txt").write_bytes(marker)
        (samples / "ordinary.txt").write_text("An ordinary document.")
        with zipfile.ZipFile(samples / "archive.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("inside.txt", marker)
        r = scanner.run_scan("custom", [samples], lambda e: print(json.dumps(e), flush=True), root / "state")
        assert r["state"] == "finished" and r["definitions"] and r["skipped"] == 0, r
        assert r["checked"] == 3 and r["detections"] == 2, r
        assert {Path(f["path"]).name for f in r["findings"]} == {"av-test.txt", "archive.zip"}, r


if __name__ == "__main__":
    main()
