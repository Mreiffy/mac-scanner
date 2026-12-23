"""Local comparison of launch definitions and extension manifests, never their payloads."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
from xml.parsers.expat import ExpatError

import ai_policy
import ai_text
from scanner import atomic, now
from security_review import Review, label

BROWSERS = {"Chrome":"Google/Chrome", "Edge":"Microsoft Edge",
            "Brave":"BraveSoftware/Brave-Browser", "Chromium":"Chromium"}
ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
SENSITIVE = {"cookies", "history", "debugger", "nativemessaging", "management", "webrequestblocking",
             "clipboardread", "downloads", "privacy"}


# A name in these namespaces should start that vendor's own software.
SYSTEM_PATHS = ("/System/", "/usr/libexec/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/Library/Apple/",
                "/macOS Install Data/", "/Applications/Xcode")
INTERPRETER = re.compile(r"(?:(?:ba|z|da|k|c|tc|fi)?sh|osascript|python[\d.]*|ruby|perl|node|deno|bun|php|tclsh|swift)")
TEMPORARY = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/",
             "/Users/Shared/")
# Hidden folders that well-known developer tools create for programs people install.
KNOWN_HIDDEN = {".local", ".cargo", ".rustup", ".nvm", ".pyenv", ".rbenv", ".asdf", ".volta", ".bun", ".deno", ".docker",
                ".npm", ".npm-global", ".npm-packages", ".orbstack", ".colima", ".nix-profile", ".gem", ".ollama", ".lmstudio", ".claude",
                ".codex", ".cursor", ".vscode", ".gemini", ".copilot", ".dotnet", ".sdkman", ".jenv", ".mise", ".venv"}
REMOTE_CODE = {"remote-shell", "encoded-execution", "encoded-instructions", "reverse-shell", "suspicious-download",
               "password-request"}
PROFILES = (".zshenv", ".zprofile", ".zshrc", ".zlogin", ".bash_profile", ".bash_login", ".bashrc", ".profile")
PROFILE_GROUP = "Shell startup"


def hidden_location(path):
    return any(part.startswith(".") and part not in KNOWN_HIDDEN and part not in (".", "..") for part in Path(path).parts)


def launch_signals(data, info, name=""):
    """Describe what a launch definition starts. Never include its path or arguments."""
    try:
        job = plistlib.loads(data)
        if not isinstance(job, dict):
            return {"config-unreadable"}
        args = job.get("ProgramArguments", [])
        if not isinstance(args, list) or not all(isinstance(s, str) for s in args):
            return {"config-unreadable"}
        path = job.get("Program") or (args[0] if args else None)
        if not isinstance(path, str) or not path:
            return {"config-unreadable"}
        command = [path, *args[1:]]
        # Look through wrappers that only start another program.
        while len(command) > 1 and Path(command[0]).name in ("env", "nohup", "caffeinate", "nice"):
            command = command[1:]
            while len(command) > 1 and (command[0].startswith("-") or re.match(r"\w+=", command[0])):
                command = command[1:]
        program = command[0]
        script = INTERPRETER.fullmatch(Path(program).name) is not None
        target = next((arg for arg in command[1:] if arg.startswith(("/", "~", "$HOME"))), "") if script else ""
        reasons = set()
        if info.st_mode & stat.S_IWOTH:
            reasons.add("startup-writable")
        if (not path.startswith("/") or any(p.startswith(TEMPORARY) or "/Downloads/" in p for p in (path, program, target))):
            reasons.add("startup-location")
        if script:
            reasons.add("startup-script")
        if hidden_location(program) or (target and hidden_location(target)):
            reasons.add("startup-hidden")
        if job.get("KeepAlive"):
            reasons.add("startup-keepalive")
        if REMOTE_CODE.intersection(ai_text.review(" ".join(command))):
            reasons.add("startup-remote-code")
        variables = job.get("EnvironmentVariables")
        if isinstance(variables, dict) and any(isinstance(k, str) and k.startswith("DYLD_") and
                                               k.endswith(("LIBRARIES", "PATH")) for k in variables):
            reasons.add("startup-injection")
        names = [str(job.get("Label", "")).casefold(), name.casefold()]
        if any(n.startswith("com.apple.") for n in names) and (script or not program.startswith(SYSTEM_PATHS)):
            reasons.add("startup-impersonation")
        elif any(n.startswith("com.google.") for n in names) and (script or "google" not in program.casefold()):
            reasons.add("startup-impersonation")
        return reasons
    except (ValueError, TypeError, RecursionError, OverflowError, plistlib.InvalidFileException,
            IndexError, ExpatError, AttributeError, KeyError):
        return {"config-unreadable"}


def profile_signals(data):
    """Return reason codes with lines. Ordinary shell customization has none."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return {"opaque-content": []}
    # The shell never runs a comment. Blank those lines so numbers still match.
    rows = ["" if row.lstrip(" \t").startswith("#") else row for row in text.split("\n")]
    text = "\n".join(rows)
    found = {}
    lines = sorted({n for code, where in ai_text.review(text).items() if code in REMOTE_CODE for n in where})
    if lines:
        found["startup-remote-code"] = lines[:ai_text.MAX_LINES]
    # Apple does not add its own components to a shell profile.
    for number, line in enumerate(rows, 1):
        if re.search(r"library/(?:application(?:\\)? support|caches)/com\.apple\.", line, re.I):
            found.setdefault("startup-impersonation", []).append(number)
    return {code: where[:ai_text.MAX_LINES] for code, where in found.items()}


def extension_signals(data):
    try:
        doc = json.loads(data.decode("utf-8-sig"), object_pairs_hook=ai_policy.unique)
        if not isinstance(doc, dict) or doc.get("manifest_version") not in (2,3) or not isinstance(doc.get("name"), str):
            return {"config-unreadable"}, None
        permissions = set()
        def add(values):
            if not isinstance(values, list) or not all(isinstance(v,str) for v in values):
                raise ValueError
            permissions.update(v.lower() for v in values)
        for key in ("permissions","optional_permissions","host_permissions","optional_host_permissions"):
            add(doc.get(key, []))
        scripts = doc.get("content_scripts", [])
        if not isinstance(scripts, list):
            raise ValueError
        for script in scripts:
            add(script.get("matches", []))
        reasons = set()
        if permissions.intersection(ALL_SITES):
            reasons.add("extension-all-sites")
        if permissions.intersection(SENSITIVE):
            reasons.add("extension-sensitive")
        if any(s.startswith("file://") for s in permissions):
            reasons.add("extension-files")
        return reasons, label(doc["name"])
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return {"config-unreadable"}, None


def baseline(state):
    try:
        with (state/"startup-reference.json").open("rb") as f:
            raw = f.read(1024*1024)
        value = json.loads(raw, object_pairs_hook=ai_policy.unique)
        if (not isinstance(value,dict) or not isinstance(value.get("date"),str) or
                not isinstance(value.get("items"),dict) or
                not all(isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v)
                        for pair in value["items"].items() for v in pair)):
            raise ValueError
        return value
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        raise ValueError("The saved startup comparison could not be read. No items were marked unchanged.") from None


def review_startup(state, home, *, library=Path("/Library"), save_token=None, capture=False):
    review = Review(capture)
    review.watch_settings(state, "startup-reference.json")
    previous = baseline(state)
    records = {}
    names = {}
    inventory = []
    changes = 0

    def inspect(path, data, info):
        nonlocal changes
        key = hashlib.sha256(os.fsencode(path)).hexdigest()
        records[key] = hashlib.sha256(str(stat.S_IMODE(info.st_mode)).encode() + b"\0" + data).hexdigest()
        if path.name == "manifest.json":
            reasons, name = extension_signals(data)
            if name:
                names[str(path)] = name
        else:
            reasons = launch_signals(data, info, path.name)
        if previous is not None and records[key] != previous["items"].get(key):
            reasons.add("startup-changed" if key in previous["items"] else "startup-new")
            changes += 1
        if not reasons:
            inventory.append({"path":str(path), "group":current_group, "name":label(path.name),
                              "reasons":["reference-only"], "partial":False})
        return reasons

    evidence = {}

    def inspect_profile(path, data, info):
        # Profiles change often. Report risky lines without adding every edit
        # to the saved comparison or its removal count.
        found = profile_signals(data)
        if found:
            evidence[str(path)] = {code: lines for code, lines in found.items() if lines}
        else:
            inventory.append({"path":str(path), "group":PROFILE_GROUP, "name":label(path.name),
                              "reasons":["reference-only"], "partial":False})
        return set(found)

    home = home.resolve()
    locations = [("Your login", home/"Library/LaunchAgents"), ("All users",library/"LaunchAgents"),
                 ("System services",library/"LaunchDaemons")]
    for current_group, root in locations:
        review.scan([(current_group,root)], inspect, include=lambda p:p.suffix.lower()==".plist", descend=lambda _:False)
    for current_group, vendor in BROWSERS.items():
        root = home/"Library/Application Support"/vendor
        def descend(path):
            parts = path.relative_to(root).parts
            return (len(parts)<=4 and (parts[0]=="Default" or re.fullmatch(r"Profile \d+",parts[0])) and
                    (len(parts)==1 or parts[1]=="Extensions") and
                    (len(parts)<3 or re.fullmatch(r"[a-p]{32}", parts[2])))
        review.scan([(current_group,root)], inspect, include=lambda p:
                    p.name=="manifest.json" and len(p.relative_to(root).parts)==5, descend=descend)
    review.scan([(PROFILE_GROUP, home/name) for name in PROFILES], inspect_profile)
    supporting = 0
    for row in review.rows:
        if row["group"] == PROFILE_GROUP and row["reasons"] == ["linked"]:
            # Dotfile managers link profiles. The target is outside this review.
            row.update(reasons=["linked-profile"], supporting=True)
            supporting += 1
        if evidence.get(row["path"]):
            row["lines"] = evidence[row["path"]]
    for row in review.rows + inventory:
        if row["path"] in names:
            row["name"] = names[row["path"]]
    result = review.result()
    result["supporting"] = supporting
    result["serious"] = sum(1 for row in review.rows if row.get("serious"))
    result["rows"] = sorted(review.rows, key=lambda row: (
        not row.get("serious"), bool(row.get("supporting")),
        not any(code in row["reasons"] for code in ("startup-new", "startup-changed")),row["group"],row["name"]
    )) + sorted(inventory, key=lambda row:(row["group"],row["name"]))
    token = hashlib.sha256(json.dumps(records,sort_keys=True).encode()).hexdigest()
    complete = not review.limited and review.skipped == supporting
    if save_token is not None:
        if not records or not complete or token != save_token:
            raise ValueError("The list changed or was incomplete. Check it again before saving a comparison.")
        previous = {"date":now(), "items":records}
        atomic(state/"startup-reference.json",previous)
        return review_startup(state,home,library=library,capture=capture)
    return dict(result, changes=changes, reference=previous["date"] if previous else None,
                removed=len(set(previous["items"])-records.keys()) if previous and complete else None,
                baselineToken=token if complete and records else None)
