"""User-approved, reversible PreToolUse integration for the direct Mac app."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import stat

from ai_policy import unique

HOSTS = {"claude": (".claude", "settings.json"), "codex": (".codex", "hooks.json")}
HELPER = Path(__file__).resolve().parents[1]/"MacOS"/"SkillCheck"
EVENT = "PreToolUse"
LIMIT = 1024 * 1024
READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
RESULTS = frozenset(("blocked", "reported", "review", "publisher", "unverified",
                     "incomplete", "checked", "test", "busy"))
UNREADABLE = (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError)


def group(host):
    # Only a static, quoted app path and a fixed host name enter a shell.
    # No command, prompt, URL or workspace variable is ever substituted.
    if host not in HOSTS:
        raise ValueError("Unsupported assistant")
    return {"matcher": "^(Bash|WebFetch)$" if host == "claude" else "^Bash$",
            "hooks": [{"type": "command", "command": shlex.quote(str(HELPER)) + " " + host,
                       "timeout": 150}]}


def valid_owner(info, folder=False):
    kind = stat.S_ISDIR if folder else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022 or
            (not folder and (info.st_nlink != 1 or info.st_size > LIMIT or info.st_mode & 0o7111))):
        raise ValueError("Unsafe assistant settings")


@contextmanager
def directory(home, host, create=False):
    folder, name = HOSTS[host]
    parent = os.open(home, READ | os.O_DIRECTORY)
    try:
        valid_owner(os.fstat(parent), True)
        if create:
            try:
                os.mkdir(folder, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        try:
            fd = os.open(folder, READ | os.O_DIRECTORY, dir_fd=parent)
        except FileNotFoundError:
            if create:
                raise
            yield None, name
            return
        try:
            valid_owner(os.fstat(fd), True)
            yield fd, name
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def read_at(fd, name):
    if fd is None:
        return None, b"{}"
    try:
        raw = os.open(name, READ, dir_fd=fd)
    except FileNotFoundError:
        return None, b"{}"
    with os.fdopen(raw, "rb") as stream:
        info = os.fstat(raw)
        valid_owner(info)
        data = stream.read(LIMIT + 1)
        after = os.fstat(raw)
        if len(data) != info.st_size or info.st_ctime_ns != after.st_ctime_ns:
            raise ValueError("Settings changed")
        return info, data


def token(info, raw):
    identity = None if info is None else (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mode)
    return hashlib.sha256(str(identity).encode() + raw).hexdigest()


def invalid_number(_):
    raise ValueError("Invalid number")


DECODER = json.JSONDecoder(object_pairs_hook=unique, parse_constant=invalid_number)


def parse(raw, host):
    text = raw.decode("utf-8")
    doc = DECODER.decode(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("hooks", {}), dict):
        raise ValueError("Unexpected hook settings")
    hooks = doc.get("hooks", {})
    groups = hooks.get(EVENT, [])
    if not isinstance(groups, list):
        raise ValueError("Unexpected hook list")
    matches = []
    for i, entry in enumerate(groups):
        if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
            raise ValueError("Unexpected hook group")
        # Never replace or adopt an edited command, a different copy of this
        # app, or a user group containing additional commands.
        if entry == group(host):
            matches.append(i)
        elif any("MacOS/SkillCheck" in str(item.get("command", ""))
                 for item in entry["hooks"] if isinstance(item, dict)):
            raise ValueError("An existing connection needs review")
    if len(matches) > 1:
        raise ValueError("Multiple connections")
    disabled = host == "claude" and doc.get("disableAllHooks", False) is not False
    state = ("paused" if disabled else "configured") if matches else ("disabled" if disabled else "off")
    return text, doc, state, matches


def skip_space(text, at):
    while at < len(text) and text[at] in " \t\r\n":
        at += 1
    return at


def children(text, start):
    """Offsets of direct children in already validated JSON, for a minimal edit."""
    obj = text[start] == "{"
    pos = skip_space(text, start+1)
    parts = []
    while text[pos] not in "]}":
        begin = pos
        key = len(parts)
        if obj:
            key, end = DECODER.raw_decode(text, pos)
            pos = skip_space(text, skip_space(text, end)+1)
        _, end = DECODER.raw_decode(text, pos)
        parts.append((key, begin, pos, end))
        pos = skip_space(text, end)
        if text[pos] == ",":
            pos = skip_space(text, pos+1)
    return parts


def without_own_hook(raw, host):
    """For a second, read-only check of the rest of an installed profile."""
    if len(raw) > LIMIT:
        return None
    try:
        text, doc, _, _ = parse(raw, host)
        # After opt-out only an empty list may remain. Never exempt modified
        # actions, additional groups or other event types.
        if doc.get("hooks") in ({EVENT:[group(host)]}, {EVENT:[]}):
            for key, _, start, end in children(text, skip_space(text,0)):
                if key == "hooks":
                    return (text[:start] + "{}" + text[end:]).encode()
    except UNREADABLE:
        pass
    return None


def edit(raw, host, enable):
    text, doc, state, matches = parse(raw, host)
    if state not in (("off",) if enable else ("configured", "paused")):
        raise ValueError("Connection changed")
    # Splice only our entry. Re-encoding an entire settings file can alter
    # unrelated numbers, escapes or formatting. Check the parsed result too.
    start = skip_space(text, 0)
    obj = doc
    keys = ["hooks", EVENT]
    while keys and keys[0] in obj:
        key = keys.pop(0)
        start = next(pos for k, _, pos, _ in children(text, start) if k == key)
        obj = obj[key]
    parts = children(text, start)
    if enable:
        entry = group(host)
        value = [entry]
        for key in reversed(keys[1:]):
            value = {key:value}
        fragment = (json.dumps(keys[0])+": "+json.dumps(value)) if keys else json.dumps(entry)
        pos = parts[-1][3] if parts else start+1
        text = text[:pos] + (", " if parts else "") + fragment + text[pos:]
        doc.setdefault("hooks", {}).setdefault(EVENT, []).append(entry)
    else:
        i = matches[0]
        begin = parts[i-1][3] if i else parts[i][1]
        end = parts[i+1][1] if i == 0 and len(parts)>1 else parts[i][3]
        text = text[:begin] + text[end:]
        del obj[i]
    updated = text.encode()
    if len(updated) > LIMIT or DECODER.decode(text) != doc:
        raise ValueError("Could not verify settings")
    return updated


def receipt(state, host):
    if host not in HOSTS:
        raise ValueError("Invalid assistant")
    return state/("assistant-" + host + ".json")


def result_status(state, host):
    try:
        from ai_activity import _read
        entry = _read(receipt(state,host), 512)
        date = datetime.fromisoformat(entry["date"])
        if (entry["result"] in RESULTS and date.tzinfo is not None and
                date <= datetime.now(timezone.utc)):
            return {"result":entry["result"], "date":date.isoformat()}
    except UNREADABLE:
        pass
    return {}


def status(home, host, state=None):
    try:
        with directory(home, host) as (fd, name):
            info, raw = read_at(fd, name)
            setting = parse(raw, host)[2]
            value = {"state":setting}
            if state and setting == "configured":
                value.update(result_status(state, host))
            return value, token(info, raw)
    except UNREADABLE:
        return {"state":"unavailable"}, None


def record(home, state, host, expected, result):
    """A slow check must not write into a disabled or reconnected profile."""
    import scanner
    if not expected or result not in RESULTS:
        return
    try:
        # Serialize just the local write with change(), never the inspection.
        with directory(home, host) as (fd, name):
            if fd is None:
                return
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            if token(*read_at(fd, name)) == expected:
                scanner.atomic(receipt(state,host), {"date":scanner.now(), "result":result})
    except UNREADABLE:
        # Losing a receipt must never weaken a denial or disclose local errors.
        pass


def change(home, state, host, enable, expected):
    """Re-read after native confirmation. Refuse changes to a different file."""
    try:
        if type(enable) is not bool or not expected:
            raise ValueError
        with directory(home, host, create=enable) as (fd, name):
            if fd is None:
                raise ValueError
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info, raw = read_at(fd, name)
            if token(info,raw) != expected:
                raise ValueError
            updated = edit(raw, host, enable)
            tmp = ".mac-scanner-"+secrets.token_hex(12)
            out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            try:
                with os.fdopen(out, "wb") as stream:
                    stream.write(updated)
                    stream.flush()
                    if info:
                        os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
                    os.fsync(stream.fileno())
                if token(*read_at(fd, name)) != expected or read_at(fd, tmp)[1] != updated:
                    raise ValueError
                if info is None:
                    os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                else:
                    os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
            finally:
                try:
                    os.unlink(tmp, dir_fd=fd)
                except FileNotFoundError:
                    pass
            if read_at(fd,name)[1] != updated:
                raise ValueError
            try:
                receipt(state, host).unlink(missing_ok=True)
            except OSError:
                pass
    except UNREADABLE:
        raise ValueError("Couldn't safely change the assistant settings. Refresh and check the original file in the assistant.") from None
    return {"state":"configured" if enable else "off"}
