"""Read-only local security checks. Never run or transmit the inspected content."""
import contextlib
import os
from pathlib import Path
import re
import stat
import struct
import unicodedata
import zipfile
import zlib

import ai_activity
import ai_indicators
import ai_changes
import ai_policy
import ai_text
import assistant_config
import scanner
import shared_skills
import skill_guard
import skill_preflight as sp

AI_LOCATIONS = {
    "Skill installs": (".agents/.skill-lock.json", ".local/state/skills/.skill-lock.json"),
    "Claude Code": (".claude/skills", ".claude/commands", ".claude/agents", ".claude/settings.json",
                    ".claude/settings.local.json", ".claude/CLAUDE.md", ".claude.json"),
    "Claude Desktop": ("Library/Application Support/Claude/claude_desktop_config.json",),
    "Codex": (".codex/config.toml", ".codex/AGENTS.md", ".codex/skills", ".codex/hooks.json",
              ".codex/rules", ".agents/skills"),
    "ChatGPT": ("Library/Application Support/com.openai.chat/skills",),
    "Cursor": (".cursor/mcp.json", ".cursor/rules", ".cursor/skills"),
    "VS Code": ("Library/Application Support/Code/User/mcp.json",),
    "MCP": (".mcp.json", ".config/claude/claude_desktop_config.json"),
    "Windsurf": (".codeium/windsurf/mcp_config.json", ".codeium/mcp_config.json",
                 ".codeium/windsurf/memories/global_rules.md"),
    "Gemini CLI": (".gemini/settings.json", ".gemini/GEMINI.md", ".gemini/skills"),
    "GitHub Copilot": (".copilot/mcp-config.json", ".copilot/copilot-instructions.md", ".copilot/instructions",
                       ".copilot/agents", ".copilot/skills")
}
MAX_ENTRIES = 3000
MAX_BYTES = 32 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_DEPTH = 10
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
SUPPORT = {"linked-helper", "image-asset", "empty-marker", "compiled-cache", "site-metadata"}
INCOMPLETE = SUPPORT | {"missing-source", "config-unreadable", "config-parser-unavailable", "opaque-content", "access", "unavailable",
              "size-limit", "linked", "archive-incomplete", "depth-limit", "changed", "unsupported"}


class Limit(Exception):
    pass


def label(text):
    return "".join("�" if unicodedata.category(c).startswith("C") else c for c in text)[:200]


class Review:
    def __init__(self, capture=False, *, files_only=False):
        self.files_only = files_only
        self.rows = []
        self.visited = self.total = self.checked = self.skipped = self.flagged = 0
        self.limited = False
        # Sent only to the native controller, never persisted or used to grant access.
        self.watch = {} if capture else None
        self.link_home = None

    @staticmethod
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size, info.st_mode)

    def reserve(self, size):
        if size > MAX_FILE:
            return False
        self.total += size
        if self.total > MAX_BYTES:
            raise Limit
        return True

    def observe(self, path, info):
        if self.watch is None:
            return
        # Same fields as ReviewSnapshot.swift. Keep 64-bit timestamps out of
        # JSON numbers. Never use access time, which can change on a read.
        key = "missing" if info is None else ":".join(map(str, (
            info.st_dev & 0xffffffff, info.st_ino, info.st_mode, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns, getattr(info, "st_flags", 0))))
        if self.watch.setdefault(str(path), key) != key:
            self.watch = None

    def watch_settings(self, state, *names):
        if self.watch is None:
            return
        for name in names:
            path = state/name
            try:
                self.observe(path, path.lstat())
            except FileNotFoundError:
                self.observe(path, None)
            except OSError:
                self.watch = None
                return

    def add(self, group, path, reasons):
        if "access" in reasons or "changed" in reasons:
            self.watch = None
        partial = bool(INCOMPLETE.intersection(reasons))
        self.skipped += int(partial)
        self.checked += int(not partial)
        flagged = bool(set(reasons) - INCOMPLETE)
        self.flagged += int(flagged)
        if reasons:
            self.rows.append({"group": group, "name": label(path.name), "path": str(path),
                              "reasons": sorted(reasons), "partial": partial, "flagged": flagged})
            if SUPPORT.intersection(reasons):
                self.rows[-1]["supporting"] = True
            if ai_text.SERIOUS.intersection(reasons):
                self.rows[-1]["serious"] = True

    def result(self):
        result = {"rows": self.rows, "checked": self.checked, "flagged": self.flagged, "skipped": self.skipped,
                  "limited": self.limited, "finished": scanner.now()}
        if self.watch and not self.limited:
            result["_watch"] = list(self.watch.items())
        return result

    def scan(self, roots, inspect, *, optional=True, include=lambda p: True, descend=lambda p: True):
        # Resolve one component at a time. Neither a linked ancestor nor a
        # changed leaf may redirect reads into a different directory.
        for group, path in roots:
            try:
                with contextlib.ExitStack() as stack:
                    if not path.is_absolute() or ".." in path.parts or not path.name:
                        self.add(group, path, {"unavailable"})
                        continue
                    parent = None
                    for part in path.parts[:-1]:
                        parent = os.open(part, FLAGS | os.O_DIRECTORY, dir_fd=parent)
                        stack.callback(os.close, parent)
                    self._visit(group, path, parent, 0, inspect, include, descend)
            except FileNotFoundError:
                self.observe(path, None)
                if not optional:
                    self.add(group, path, {"unavailable"})
            except OSError:
                self.add(group, path, {"access"})
            except Limit:
                self.limited = True
                break

    def _visit(self, group, path, parent, depth, inspect, include, descend):
        self.visited += 1
        if self.visited > MAX_ENTRIES:
            raise Limit
        if depth and not (include(path) or descend(path)):
            return
        info = os.stat(path.name, follow_symlinks=False, dir_fd=parent)
        self.observe(path, info)
        if stat.S_ISLNK(info.st_mode):
            reasons = {"linked"}
            if self.link_home is not None:
                try:
                    reasons = shared_skills.read(self,self.link_home,path,parent,info,inspect)
                except FileNotFoundError:
                    reasons = {"missing-source"}
                except OSError:
                    reasons = {"access"}
            self.add(group, path, reasons)
            return
        if getattr(info, "st_flags", 0) & scanner.SF_DATALESS or not (
                stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            self.add(group, path, {"unavailable"})
            return
        folder = stat.S_ISDIR(info.st_mode)
        if self.files_only and folder:
            # A settled file may have been replaced by a directory. An
            # automatic request never authorizes a recursive folder read.
            self.add(group, path, {"changed"})
            return
        if folder and depth and not descend(path):
            return
        if not folder and not include(path):
            return
        if folder and depth >= MAX_DEPTH:
            self.add(group, path, {"depth-limit"})
            return
        if not folder and not self.reserve(info.st_size):
            self.add(group, path, {"size-limit"})
            return
        fd = os.open(path.name, FLAGS | (os.O_DIRECTORY if folder else 0), dir_fd=parent)
        try:
            if self.stamp(info) != self.stamp(os.fstat(fd)):
                self.add(group, path, {"changed"})
                return
            if folder:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        child = path / entry.name
                        try:
                            self._visit(group, child, fd, depth+1, inspect, include, descend)
                        except OSError:
                            self.add(group, child, {"access"})
            else:
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    data = stream.read(info.st_size+1)
            if (self.stamp(info) != self.stamp(os.fstat(fd)) or
                    self.stamp(info) != self.stamp(os.stat(path.name, follow_symlinks=False, dir_fd=parent)) or
                    (not folder and len(data) != info.st_size)):
                self.add(group, path, {"changed"})
                return
            if not folder:
                reasons = inspect(path, data, info)
                if reasons is not None:
                    self.add(group, path, reasons)
        finally:
            os.close(fd)


def local_rules(state):
    floor = sp.validate_rules((sp.ROOT/"definitions/skill-rules.json").read_bytes())
    try:
        with (state/"skill-rules.json").open("rb") as stream:
            raw = stream.read(sp.POLICY_LIMIT+1)
        if len(raw) <= sp.POLICY_LIMIT:
            cache = sp.validate_rules(raw)
            if cache["version"] > floor["version"] or cache == floor:
                return cache, "cached"
    except (OSError, ValueError, RecursionError):
        pass
    return floor, "bundled"


def supporting_file(path, data, info):
    # These remain outside text coverage. An executable, a reported file or a
    # look-alike extension must not become a routine exclusion.
    if info.st_mode & 0o111:
        return None
    if not data and re.fullmatch(r"\.feature-prompted-[a-z0-9-]{1,80}",path.name):
        return "empty-marker"
    if path.suffix.lower() == ".png" and data.startswith(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"):
        return "image-asset"
    if path.suffix == ".pyc" and path.parent.name == "__pycache__" and len(data) >= 16 and data[2:4] == b"\r\n":
        return "compiled-cache"
    if path.name == ".jekyll-metadata" and data.startswith(b"\x04\x08"):
        return "site-metadata"
    return None


def incoming_skills(state, home, paths):
    """Only settled, direct children supplied by the native Downloads monitor."""
    if not isinstance(paths, list) or not 1 <= len(paths) <= 16:
        raise ValueError("Invalid download batch")
    for raw in paths:
        if not isinstance(raw, str) or not raw.startswith("/") or "\0" in raw:
            raise ValueError("Invalid download file")
        path = Path(raw)
        if (path.parent != home/"Downloads" or path.name.startswith(".") or
                (path.suffix.casefold() not in {".md", ".markdown", ".skill", ".zip"} and
                 path.name.casefold() != "skills-lock.json")):
            raise ValueError("Invalid download location or type")
    return review_ai(state, home, paths, incoming=True)


def review_ai(state, home, selection=None, *, session=None, save_token=None, watching=False, capture=False,
              details=False, incoming=False):
    review = Review(capture and selection is None, files_only=incoming)
    review.watch_settings(state, "ai-reference.json", "skill-rules.json", "ai-rule-check.json", ai_indicators.FILE)
    rules, source = local_rules(state)
    intel = ai_indicators.cached(state)
    evidence = {}
    home = home.resolve()
    comparison = ai_changes.Comparison(state, home, session) if selection is None else None
    connections = {home.joinpath(*parts):host
                   for host, parts in assistant_config.HOSTS.items()} if comparison else {}

    def inspect(path, data, info, shared=None):
        original = shared or path
        reports = intel.for_display() if details and intel else intel
        ext = original.suffix.casefold()
        reasons = set()
        servers = []
        lines = {} if details else None

        def server(location, spec, risks, only):
            if comparison.links >= ai_changes.MAX_CONNECTIONS:
                comparison.overflow = True
                reasons.add("size-limit")
                return
            comparison.links += 1
            servers.append((location, spec, risks, only))

        if ext == ".zip" or (incoming and ext == ".skill") or data.startswith(skill_guard.ZIP_HEADER):
            # A catalog digest remains useful even if the ZIP parser rejects
            # the container or an unsupported member prevents a full check.
            skill_guard.check_bytes(data, reasons)
            try:
                scope, _, hits = sp.inspect(data, path.name, "application/zip", rules, incoming,
                                            intel=reports, skill_archives_only=incoming and ext == ".zip")
                if scope == "other" and not reasons:
                    return None
                reasons.update(hits)
            except (ValueError, OSError, RuntimeError, EOFError, struct.error, zipfile.BadZipFile, zlib.error, OverflowError):
                if reports:
                    reports.check_bytes(data, reasons)
                reasons.add("archive-incomplete")
        else:
            if ext not in sp.TEXT_FILES | {".mdc", ".rules", ".instructions"} or info.st_mode & 0o111:
                reasons.add("additional-code-or-binary")
            if not data.strip():
                reasons.add("opaque-content")
            names = [] if details and original.name.casefold() in skill_guard.LOCK_FILES else None
            sp.check_text(data, rules, reasons, original.name, server if comparison else None, reports, names, lines)
            if "automatic-hooks" in reasons and path in connections:
                # Both the structured and text rules see PreToolUse. Keep all
                # other findings, including changes, and recheck the remainder.
                other = assistant_config.without_own_hook(data,connections[path])
                if other is not None:
                    other_reasons = set()
                    sp.check_text(other, rules, other_reasons, original.name)
                    if "automatic-hooks" not in other_reasons:
                        reasons.discard("automatic-hooks")
            if names:
                evidence[str(path)] = {"installNames":names[:4], "moreInstalls":len(names)>4}
            if comparison and "opaque-content" in reasons and reasons <= {"additional-code-or-binary","opaque-content"}:
                category = supporting_file(original,data,info)
                if category:
                    reasons.remove("opaque-content")
                    reasons.add(category)
                    if category in {"image-asset","empty-marker"}:
                        reasons.discard("additional-code-or-binary")
        if details and reports and reasons.intersection({"reported-package", "reported-package-name"}):
            evidence.setdefault(str(path), {}).update(reports.package_details())
        if lines:
            evidence.setdefault(str(path), {})["lines"] = lines
        if comparison and not INCOMPLETE.intersection(reasons):
            comparison.collect(path, data, info, reasons, servers, group, shared=shared)
            extra = comparison.extras[str(path)]
            if extra.get("skill"):
                extra["skill"] = label(path.parent.name if path.name == "SKILL.md" else path.name)
        return reasons

    if selection is None:
        review.link_home = home
        roots = [(group, home/path) for group, paths in AI_LOCATIONS.items() for path in paths]
    else:
        roots = [("Downloads" if incoming else "Selection", Path(path)) for path in selection]
    for group, root in roots:
        review.scan([(group, root)], inspect, optional=selection is None)
        if review.limited:
            break
    result = dict(review.result(), ruleVersion=rules["version"], source=source, policy=ai_policy.VERSION)
    result["rulesChecked"] = ai_activity.rule_date(state,rules)
    result["indicators"] = intel.status() if intel else {"status":"unavailable"}
    if comparison:
        comparison.finish(result, save_token)
        if save_token is not None:
            return review_ai(state, home, watching=watching, capture=capture, details=details)
        for row in result["rows"]:
            # The comparison also adds rows for reviewed, unchanged skills.
            row["name"] = label(row["name"])
        shared = [row for row in result["rows"] if row.get("shared")]
        result["sharedSkills"] = sum(1 for row in shared if row.get("skill"))
        result["sharedDocuments"] = len(shared)
        result["supporting"] = sum(1 for row in result["rows"] if row.get("supporting"))
        ai_activity.attach(state, result, comparison.files, watching)
    elif not incoming:
        result["rows"].sort(key=lambda row: not row.get("serious"))
    result["serious"] = sum(1 for row in result["rows"] if row.get("serious"))
    # Keep display data out of comparison tokens, on-disk history and assistant responses.
    if evidence:
        for row in result["rows"]:
            row.update(evidence.get(row["path"], {}))
    return result
