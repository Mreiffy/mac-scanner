"""Private, content-based comparisons for installed AI tools. No connection values in reports."""
from contextlib import ExitStack
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import ai_policy
import scanner

MAX_CONNECTIONS = 1024
MAX_REFERENCE = 2 * 1024 * 1024
HEX = re.compile("[0-9a-f]{64}")
SKILL_FOLDERS = (".claude/skills", ".codex/skills", ".agents/skills",
                 "Library/Application Support/com.openai.chat/skills")
MCP_FILES = {".mcp.json", ".cursor/mcp.json", "Library/Application Support/Code/User/mcp.json"}
# Raise when AI_LOCATIONS grows. Files in a newly covered tool were not absent
# from an older comparison, so never report them as newly installed.
COVERAGE = 2
ADDED_GROUPS = {"Windsurf":2, "Gemini CLI":2, "GitHub Copilot":2}
RISK_KEYS = ("agent-approval", "automatic-hooks", "broad-agent-permissions", "mcp-command",
             "mcp-insecure", "mcp-remote", "mcp-credentials", "mcp-wide-files")


def digest(value):
    # TOML may contain dates. Tag non-JSON types to distinguish them from strings.
    raw = json.dumps(value, sort_keys=True, default=repr, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def content(data, metadata):
    return digest([stat.S_IMODE(metadata.st_mode), hashlib.sha256(data).hexdigest()])


def token(data, metadata):
    return digest([metadata.st_dev, metadata.st_ino, metadata.st_ctime_ns, metadata.st_mtime_ns,
                   metadata.st_nlink, content(data, metadata)])


def reference(state):
    """Treat comparison data as untrusted. A broken reference must not suppress current warnings."""
    try:
        fd = os.open(state/"ai-reference.json", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REFERENCE:
                raise ValueError
            ref = json.loads(f.read(MAX_REFERENCE+1), object_pairs_hook=ai_policy.unique)
        datetime.fromisoformat(ref["date"].replace("Z", "+00:00"))
        if ref["schema"] != 1 or not isinstance(ref["files"], dict):
            raise ValueError
        for key, record in ref["files"].items():
            if not HEX.fullmatch(key) or not isinstance(record["links"], dict):
                raise ValueError
            for entry in (record, *record["links"].values()):
                if (not HEX.fullmatch(entry["digest"]) or not isinstance(entry["permissions"], list)
                        or not all(p in RISK_KEYS for p in entry["permissions"])):
                    raise ValueError
            if not all(HEX.fullmatch(k) for k in record["links"]):
                raise ValueError
        return ref, False
    except FileNotFoundError:
        return None, False
    except (KeyError, ValueError, TypeError, OSError, IndexError, RecursionError, AttributeError, OverflowError):
        return None, True


def descriptor(fingerprint, signals):
    return {"digest":fingerprint, "permissions":sorted(set(signals).intersection(RISK_KEYS))}


def compare(record, previous, has_reference):
    if not has_reference:
        return {}
    if previous is None:
        return {"change":"added"}
    if record["digest"] == previous["digest"]:
        return {}
    before, after = set(previous["permissions"]), set(record["permissions"])
    return {"change":"changed", "gained":sorted(after-before), "lost":sorted(before-after)}


def scope(path, home, single=False):
    relative = path.relative_to(home)
    if single and str(relative) in MCP_FILES:
        return "connection"
    if (path.name == "SKILL.md" and str(relative.parent.parent) in SKILL_FOLDERS
            and relative.parent.name not in ("", ".", "..")):
        return "skill"
    return None


class Comparison:
    """The native controller may hold a transient first observation until quit."""
    def __init__(self, state, home, session):
        self.state, self.home = state, home
        saved, self.invalid = reference(state)
        self.old = saved or session
        self.saved = bool(saved)
        self.coverage = self.old.get("coverage", 1) if self.old else COVERAGE
        self.widened = False
        self.files = {}
        self.extras = {}
        self.links = 0
        self.changed_links = 0
        self.removed_links = 0
        self.changes = 0
        self.overflow = False

    def collect(self, path, data, metadata, reasons, servers, group, *, shared=None):
        key = digest(str(path))
        previous = self.old["files"].get(key) if self.old else None
        fingerprint = content(data, metadata)
        if shared is not None:
            fingerprint = digest([str(shared),fingerprint])
        record = descriptor(fingerprint, reasons)
        self.files[key] = record
        record["links"] = {}
        # When the initial pass had gaps, a newly readable file might have
        # existed all along. Flag the observation without claiming an install.
        uncovered = previous is None and ADDED_GROUPS.get(group, 1) > self.coverage
        self.widened |= uncovered
        first_seen = uncovered or (self.old and self.old.get("partial") and previous is None)
        details = {"change":"observed"} if first_seen else compare(record, previous, self.old is not None)
        if details:
            self.changes += 1
            reasons.add("ai-" + details["change"])
        old_links = previous["links"] if previous else {}
        connections = []
        for index, (location, spec, risks, _) in enumerate(servers, 1):
            link_id = digest([key, location])
            link = descriptor(digest(spec), risks)
            record["links"][link_id] = link
            change = {"change":"observed"} if first_seen else compare(link, old_links.get(link_id), self.old is not None)
            connections.append(dict(change, number=index, reasons=sorted(risks)))
            self.changed_links += bool(change)
        if connections:
            details["connections"] = sorted(connections, key=lambda c: "change" not in c)
        if not self.overflow and "config-unreadable" not in reasons:
            removed = len(old_links.keys() - record["links"].keys())
            if removed:
                details["removedConnections"] = removed
                self.removed_links += removed
        if shared is not None:
            # The alias is for display only. Never issue a quarantine or
            # configuration-reveal capability for a shared target.
            details.update(shared=True, group=group)
            if shared.name == "SKILL.md":
                details["skill"] = True
            self.extras[str(path)] = details
            return
        kind = scope(path, self.home, len(servers) == 1 and servers[0][3])
        if kind == "skill":
            details["skill"] = True
        if kind and metadata.st_nlink == 1 and metadata.st_uid == os.getuid():
            details["quarantineKind"] = kind
        details["reviewToken"] = token(data, metadata)
        details["group"] = group
        self.extras[str(path)] = details

    def finish(self, result, save_token):
        complete = not result["limited"] and not result["skipped"] and not self.overflow
        snapshot = {"schema":1, "date":result["finished"], "coverage":COVERAGE, "files":self.files}
        fingerprint = digest(self.files) if complete else None
        if save_token is not None:
            if not fingerprint or fingerprint != save_token:
                raise ValueError("The files changed or the check was incomplete. Check again before saving.")
            scanner.atomic(self.state/"ai-reference.json", snapshot)
            return
        if self.old and complete:
            missing = self.old["files"].keys() - self.files.keys()
            self.removed_links += sum(len(self.old["files"][k]["links"]) for k in missing)
            result["removed"] = len(missing)
        visible = set()
        for row in result["rows"]:
            visible.add(row["path"])
            item = self.extras.get(row["path"])
            if item and not row["partial"]:
                row.update(item)
        for path, item in self.extras.items():
            if path not in visible and (item.get("skill") or item.get("connections") or item.get("shared")):
                result["rows"].append(dict(item, path=path, name=Path(path).name, group=item["group"],
                                           reasons=["reference-only"], partial=False))
        result["rows"].sort(key=lambda r:(not any(reason.startswith("reported-") for reason in r["reasons"]),
                                          not r.get("serious"),
                                          not any(reason in {"install-script","packed-script"} for reason in r["reasons"]),
                                          not any(c.get("change") for c in r.get("connections",[])),
                                          "change" not in r, not r.get("flagged"), bool(r.get("supporting")),
                                          r["reasons"] == ["reference-only"],
                                          r["group"],r["name"],r["path"]))
        result.update(reference=self.old["date"] if self.old else None, savedReference=self.saved,
                      referenceInvalid=self.invalid, baselineToken=fingerprint,
                      changes=self.changes, connectionCount=self.links, connectionChanges=self.changed_links,
                      removedConnections=self.removed_links if complete else None)
        result["partialReference"] = bool(self.old and (self.old.get("partial") or self.widened))
        if self.old is None or (self.old.get("partial") and complete and not self.changes and not result.get("removed")):
            result["sessionReference"] = dict(snapshot, partial=not complete)


def verified_target(path, home, expected, number=None):
    """Re-open an installed file without following links, even in an ancestor."""
    from security_review import AI_LOCATIONS, FLAGS, MAX_FILE
    home = home.resolve()
    if (not path.is_absolute() or ".." in path.parts or path == home
            or not any(home/p == path or home/p in path.parents
                       for group in AI_LOCATIONS.values() for p in group)):
        raise ValueError("Only installed AI files can be reviewed here.")
    with ExitStack() as stack:
        parent = None
        for part in path.parts[:-1]:
            parent = os.open(part, FLAGS | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, parent)
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE or before.st_nlink != 1
                or before.st_uid != os.getuid() or getattr(before, "st_flags", 0) & scanner.SF_DATALESS):
            raise ValueError("Only unchanged, local, unlinked files you own can be used here.")
        with os.fdopen(os.open(path.name, FLAGS, dir_fd=parent), "rb") as stream:
            data = stream.read(MAX_FILE+1)
            after = os.fstat(stream.fileno())
            if (len(data) != after.st_size or not os.path.samestat(before, after)
                    or token(data, after) != expected or not os.path.samestat(after, path.lstat())):
                raise ValueError("The file changed. Check installed tools again.")
        folder = os.fstat(parent)
    names = []
    def capture(location, spec, risks, only):
        if len(names) >= MAX_CONNECTIONS:
            raise ValueError("Too many connections to inspect safely.")
        names.append((location[-1], only))
    reasons = ai_policy.configuration(data, path.name, capture)
    if {"config-unreadable","config-parser-unavailable"}.intersection(reasons):
        raise ValueError("Review this configuration in the original app.")
    if number is not None:
        if type(number) is not int or not 1 <= number <= len(names):
            raise ValueError("Check the connection again.")
        # Only an explicit native name request can reveal a key. Never return
        # endpoints, arguments or values. Escape unusual text before display.
        name = names[number-1][0]
        if len(name) > 160 or any(0xD800 <= ord(c) <= 0xDFFF for c in name):
            raise ValueError("This name cannot be shown safely. Check the original settings file.")
        return {"name":name}
    kind = scope(path, home, len(names) == 1 and names[0][1])
    if not kind:
        raise ValueError("Manage shared settings in the original app.")
    return kind, after, [str(folder.st_dev), str(folder.st_ino)]
