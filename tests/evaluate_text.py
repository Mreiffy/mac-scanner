"""Measure the AI text checks on folders of real skills or documents. Reads only, runs nothing.

    python3 -I -B tests/evaluate_text.py ~/src/skills            totals and counts per reason
    python3 -I -B tests/evaluate_text.py --list ~/src/skills     also list file, reason and line numbers

Use folders you trust as a false-alarm check before changing a rule. Never
report a single percentage as a detection rate: the result depends on the sample.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ai_text
import skill_preflight

TYPES = {".md", ".mdc", ".markdown", ".txt", ".py", ".sh", ".js", ".ts", ".json", ".yaml", ".yml", ".toml"}
# These describe file structure and settings rather than what a text says.
STRUCTURE = {"additional-code-or-binary", "opaque-content", "executable-content", "config-unreadable", "config-parser-unavailable",
             "mcp-command", "mcp-remote", "mcp-credentials", "mcp-insecure", "mcp-wide-files", "automatic-hooks"}


def documents(folders):
    for folder in folders:
        for root, names, files in os.walk(folder):
            names[:] = sorted(n for n in names if n != ".git")
            for name in sorted(files):
                path = Path(root)/name
                if path.suffix.lower() in TYPES and not path.is_symlink() and path.stat().st_size <= 2 * 1024 * 1024:
                    yield path


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("folders", nargs="+")
    args = parser.parse_args()
    rules = skill_preflight.bundled_minimum()
    totals, reasons, slowest = Counter(), Counter(), 0
    for path in documents(args.folders):
        hits, lines, start = set(), {}, time.monotonic()
        skill_preflight.check_text(path.read_bytes(), rules, hits, path.name, lines=lines)
        slowest = max(slowest, time.monotonic() - start)
        hits -= STRUCTURE
        totals.update(files=1, flagged=bool(hits), serious=bool(ai_text.SERIOUS & hits))
        reasons.update(hits)
        if args.list and hits:
            print(path, json.dumps({code: lines.get(code, []) for code in sorted(hits)}))
    print(json.dumps({**totals, "reasons": dict(reasons.most_common()), "slowest_seconds": round(slowest, 2)}, indent=2))


if __name__ == "__main__":
    main()
