"""Local, opt-in summaries. Never persist report rows or raw configuration."""
from datetime import datetime, timezone
import json
import os
import stat

from ai_changes import digest, HEX, RISK_KEYS
import scanner

FILE = "ai-activity.json"
SIGNALS = (*RISK_KEYS, "reported-package", "reported-package-name", "reported-artifact", "reported-repository",
           "reported-skill-source", "reported-skill-file", "reported-skill-archive", "reported-skill-trace",
           "reported-skill-related", "reported-skill-pattern", "reported-skill-reference", "reported-skill-record",
           "reported-repository-reference", "install-script", "packed-script")
LIMIT = 30
COUNTS = ("checked", "flagged", "skipped", "changes", "removed", "connectionCount",
          "connectionChanges", "removedConnections", "ruleVersion")
BAD_DATA = (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError)


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > limit or info.st_nlink != 1
                or info.st_uid != os.getuid()):
            raise ValueError
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError
        return json.loads(raw)


def _date(value):
    # Round-trip before display. Never forward arbitrary text from local state.
    date = datetime.fromisoformat(value)
    if date.tzinfo != timezone.utc or date.isoformat(timespec="seconds") != value:
        raise ValueError
    return value


def rule_date(state, rules):
    try:
        receipt = _read(state/"ai-rule-check.json", 1024)
        if receipt["digest"] == digest(rules):
            checked = _date(receipt["checked"])
            if datetime.fromisoformat(checked) <= datetime.now(timezone.utc):
                return checked
    except BAD_DATA:
        pass
    return None


def summary(event):
    """Reconstruct from allowlisted fields, even after local file modification."""
    clean = {}
    for field in COUNTS:
        count = event[field]
        if type(count) is not int or not 0 <= count <= 2**53 - 1:
            raise ValueError
        clean[field] = count
    # Old activity entries predate the split between gaps and supporting files.
    supporting = event.get("supporting",0)
    if type(supporting) is not int or not 0 <= supporting <= clean["skipped"]:
        raise ValueError
    clean["supporting"] = supporting
    clean["finished"] = _date(event["finished"])
    clean["reference"] = None if event["reference"] is None else _date(event["reference"])
    clean["limited"] = event["limited"] is True
    clean["partialReference"] = event["partialReference"] is True
    signals = event["signals"]
    if not isinstance(signals, list) or not all(s in SIGNALS for s in signals):
        raise ValueError
    clean["signals"] = sorted(set(signals))
    return clean


def _load(state):
    try:
        raw = _read(state/FILE, 64 * 1024)
    except FileNotFoundError:
        return None, []
    if (raw["schema"] != 1 or not HEX.fullmatch(raw["latest"]) or
            not isinstance(raw["items"], list) or len(raw["items"]) > LIMIT):
        raise ValueError
    return raw["latest"], [summary(entry) for entry in raw["items"]]


def clear(state):
    # Unlink just this entry. Do not follow a symlink or reset the comparison.
    (state/FILE).unlink(missing_ok=True)


def attach(state, report, files, watching):
    report["activity"] = []
    try:
        latest, items = _load(state)
        report["activity"] = items
        if not watching:
            return
        # Deduplicate identical inventories across polling and relaunches.
        # Even if the same warning is repeated, a different server or setting
        # changes this one-way summary. One token covers the whole inventory.
        # Include new signed matches even when file content has not changed.
        rows = sorted((digest(row["path"]), row["reasons"]) for row in report["rows"]
                      if row["partial"] or any(s.startswith("reported-") for s in row["reasons"]))
        marker = digest([files, rows, report["limited"], report["ruleVersion"], report["policy"],
                         report["reference"] if report["savedReference"] else None])
        if marker == latest:
            report["unchangedReview"] = True
            return
        values = {key:report.get(key) or 0 for key in COUNTS}
        values["supporting"] = report.get("supporting",0)
        for key in ("finished", "reference", "limited", "partialReference"):
            values[key] = report[key]
        values["signals"] = sorted({s for row in report["rows"] for s in row["reasons"] if s in SIGNALS})
        items = [summary(values), *items[:LIMIT-1]]
        scanner.atomic(state/FILE, {"schema":1, "latest":marker, "items":items})
        report["activity"] = items
    except BAD_DATA:
        # Do not suppress live warnings or overwrite an unreadable history.
        report["activityIssue"] = True
