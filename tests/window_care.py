"""Keep Homebrew pending until the native UI test finishes navigating during a scan."""
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixture_care_core as care

# The UI test has no network dependency. Live tests exercise both official sources.
import skill_preflight
skill_preflight.current_rules = lambda state: {"version":1}
real_command = care.command


def command(args, timeout=120):
    if args[0] != "fixture-brew":
        return real_command(args, timeout)
    if args[1] == "update":
        (care.HOME / "brew-started").touch()
        for _ in range(450):
            if (care.HOME / "finish-brew").exists():
                return ""
            time.sleep(0.1)
        raise ValueError("Timed out waiting for the concurrent scan.")
    return json.dumps({"casks":[{"name":"fixture-app","installed_versions":["1"],"current_version":"2"}]})


real_quarantine = care.quarantine
def quarantine(item, state):
    (care.HOME / "quarantine-started").touch()
    for _ in range(450):
        if (care.HOME / "finish-quarantine").exists():
            return real_quarantine(item,state)
        time.sleep(0.1)
    raise ValueError("Timed out waiting for parallel navigation.")


care.quarantine = quarantine
care.brew_path = lambda: "fixture-brew"
care.command = command
sys.exit(care.main())
