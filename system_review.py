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
from scanner import atomic, now
from security_review import Review, label

BROWSERS = {"Chrome":"Google/Chrome", "Edge":"Microsoft Edge",
            "Brave":"BraveSoftware/Brave-Browser", "Chromium":"Chromium"}
ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
SENSITIVE = {"cookies", "history", "debugger", "nativemessaging", "management", "webrequestblocking",
             "clipboardread", "downloads", "privacy"}


def launch_signals(data, info):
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
        reasons = set()
        if info.st_mode & stat.S_IWOTH:
            reasons.add("startup-writable")
        if not path.startswith("/") or path.startswith(("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/")) or "/Downloads/" in path:
            reasons.add("startup-location")
        if Path(path).name in {"sh","zsh","bash","osascript","python","python3","ruby","perl"}:
            reasons.add("startup-script")
        if job.get("KeepAlive"):
            reasons.add("startup-keepalive")
        return reasons
    except (ValueError, TypeError, RecursionError, OverflowError, plistlib.InvalidFileException,
            IndexError, ExpatError, AttributeError, KeyError):
        return {"config-unreadable"}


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
            reasons = launch_signals(data, info)
        if previous is not None and records[key] != previous["items"].get(key):
            reasons.add("startup-changed" if key in previous["items"] else "startup-new")
            changes += 1
        if not reasons:
            inventory.append({"path":str(path), "group":current_group, "name":label(path.name),
                              "reasons":["reference-only"], "partial":False})
        return reasons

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
    for row in review.rows + inventory:
        if row["path"] in names:
            row["name"] = names[row["path"]]
    result = review.result()
    result["rows"] = sorted(review.rows, key=lambda row: (
        not any(code in row["reasons"] for code in ("startup-new", "startup-changed")),row["group"],row["name"]
    )) + sorted(inventory, key=lambda row:(row["group"],row["name"]))
    token = hashlib.sha256(json.dumps(records,sort_keys=True).encode()).hexdigest()
    complete = not review.limited and not review.skipped
    if save_token is not None:
        if not records or not complete or token != save_token:
            raise ValueError("The list changed or was incomplete. Check it again before saving a comparison.")
        previous = {"date":now(), "items":records}
        atomic(state/"startup-reference.json",previous)
        return review_startup(state,home,library=library,capture=capture)
    return dict(result, changes=changes, reference=previous["date"] if previous else None,
                removed=len(set(previous["items"])-records.keys()) if previous and complete else None,
                baselineToken=token if complete and records else None)
