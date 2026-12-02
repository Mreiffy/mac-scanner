#!/usr/bin/env python3
"""On-demand, read-only scanner. All scan entry points use run_scan()."""
import argparse
import array
import contextlib
import datetime
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

APP_DATA = Path.home() / "Library/Application Support/Mac File Scanner"
FILE_LIMIT = 400 * 1024 * 1024
DATABASES = ("daily", "main", "bytecode")
MAX_DETAIL = 250
# FreshClam uses different suffixes for full and incrementally updated databases.
CONFIRMED = re.compile(r"\b(daily|main|bytecode)\.(?:cvd|cld) (?:updated|database is up-to-date) \(version: (\d+)", re.I)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def executable(name):
    for prefix in ("/opt/homebrew", "/usr/local"):
        path = Path(prefix) / "opt/clamav" / ("sbin" if name == "clamd" else "bin") / name
        if os.access(path, os.X_OK):
            return str(path)
    path = shutil.which(name)
    if not path:
        raise RuntimeError("Install ClamAV with Homebrew: brew install clamav")
    return path


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def update_definitions(database, temp):
    config = temp / "freshclam.conf"
    config.write_text("DatabaseMirror database.clamav.net\nMaxAttempts 2\nConnectTimeout 20\nReceiveTimeout 90\n")
    args = [executable("freshclam"), "--stdout", "--config-file=" + str(config), "--datadir=" + str(database)]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                            env={**os.environ, "LC_ALL": "C"})
    try:
        raw, _ = proc.communicate(timeout=900)
    except subprocess.TimeoutExpired:
        raise RuntimeError("The definition update timed out. Check your connection and try again.") from None
    finally:
        stop(proc)
    output = raw.decode(errors="replace")
    versions = dict(CONFIRMED.findall(output))
    for name in DATABASES:
        if not any((database / (name + ext)).is_file() for ext in (".cvd", ".cld")):
            versions.pop(name, None)
    if proc.returncode or set(versions) != set(DATABASES):
        lines = output.splitlines()
        cooldown = [line for line in lines if "cool-down until" in line.lower()]
        errors = [line for line in lines if "error" in line.lower() and "update failed" not in line.lower()]
        detail = (cooldown or errors or lines or ["No status from FreshClam."])[-1]
        raise RuntimeError("FreshClam could not confirm all three databases. " + detail[:480])
    return {"versions": versions, "checked": now()}


@contextlib.contextmanager
def private_engine(database, temp):
    endpoint = str(temp / "engine.sock")
    config = temp / "clamd.conf"
    if any(c in str(database) for c in '\r\n"'):
        raise RuntimeError("The definitions directory contains unsupported characters.")
    config.write_text(f'LocalSocket {endpoint}\nLocalSocketMode 600\nDatabaseDirectory "{database}"\n'
                      f'TemporaryDirectory {temp}\nForeground yes\nOfficialDatabaseOnly yes\n'
                      'AlertExceedsMax yes\nAlertEncrypted yes\nMaxFileSize 400M\nMaxScanSize 1000M\n'
                      'MaxScanTime 120000\nMaxThreads 2\n')
    with (temp / "engine.log").open("wb") as log:
        proc = subprocess.Popen([executable("clamd"), "--config-file=" + str(config)],
                                stdout=log, stderr=log, start_new_session=True)
        try:
            until = time.monotonic() + 240
            while time.monotonic() < until:
                if proc.poll() is not None:
                    detail = (temp / "engine.log").read_text(errors="replace").strip().splitlines()
                    raise RuntimeError("ClamAV could not load the definitions. " + (detail or [""])[-1][:480])
                try:
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(1)
                        client.connect(endpoint)
                        client.sendall(b"zPING\0")
                        if reply(client) == "PONG":
                            break
                except OSError:
                    pass
                time.sleep(0.15)
            else:
                raise RuntimeError("ClamAV timed out loading its definitions.")
            yield endpoint
        finally:
            stop(proc)


def reply(client):
    data = bytearray()
    while len(data) < 16384:
        chunk = client.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if data.endswith(b"\0"):
            return data[:-1].decode("utf-8", "replace")
    raise RuntimeError("ClamAV returned an incomplete response.")


def inspect_file(endpoint, fd):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(155)
        client.connect(endpoint)
        client.sendall(b"zFILDES\0")
        client.sendmsg([b"\0"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
        result = reply(client)
    match = re.fullmatch(r"fd\[\d+\]: (.+)", result)
    if not match:
        raise RuntimeError("Unexpected reply from ClamAV: " + result[:150])
    verdict = match[1]
    if verdict == "OK":
        return "clear", ""
    if verdict.endswith(" FOUND"):
        name = verdict[:-6]
        if name.startswith(("Heuristics.Encrypted.", "Heuristics.Limits.Exceeded")):
            return "skipped", name
        return "detected", name
    return "skipped", verdict


def inspect_resource_fork(endpoint, target, directory_fd):
    if sys.platform != "darwin":
        return None
    try:
        fd = os.open(Path(target)/"..namedfork/rsrc", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                     dir_fd=directory_fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENOTSUP):
            return None
        return "skipped", exc.strerror
    try:
        size = os.fstat(fd).st_size
        if not size:
            return None
        if size > FILE_LIMIT:
            return "skipped", "Larger than the 400 MiB file limit"
        return inspect_file(endpoint, fd)
    finally:
        os.close(fd)


def new_report(scope, roots):
    return {"id": str(uuid.uuid4()), "started": now(), "scope": scope, "roots": list(map(str, roots)),
            "state": "running", "checked": 0, "detections": 0, "skipped": 0, "links": 0,
            "findings": [], "issues": [], "definitions": None, "message": ""}


def scan_paths(endpoint, roots, report, emit, excluded):
    selected = set(roots)
    visited = set()
    excluded_paths = {p.resolve() for p in excluded}
    excluded_dirs = set()
    for directory in excluded_paths:
        if directory.is_dir():
            metadata = directory.stat()
            excluded_dirs.add((metadata.st_dev, metadata.st_ino))
    last_progress = 0

    def issue(path, reason):
        report["skipped"] += 1
        if len(report["issues"]) < MAX_DETAIL:
            report["issues"].append({"path": str(path), "reason": reason})

    def inspect(path, directory_fd=None):
        nonlocal last_progress
        if path in selected:
            visited.add(path)
        target = path if directory_fd is None else path.name
        try:
            meta = os.stat(target, dir_fd=directory_fd, follow_symlinks=False)
            if not stat.S_ISREG(meta.st_mode):
                if stat.S_ISLNK(meta.st_mode):
                    report["links"] += 1
                else:
                    issue(path, "Special file")
                return
            if meta.st_size > FILE_LIMIT:
                issue(path, "Larger than the 400 MiB file limit")
                return
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        except OSError as exc:
            issue(path, exc.strerror)
            return
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size > FILE_LIMIT or not os.path.samestat(meta, before):
                issue(path, "File changed before inspection")
                return
            # Transport errors abort the run. One dead engine cannot produce a clean report.
            verdict, name = inspect_file(endpoint, fd)
            coverage = [name] if verdict == "skipped" else []
            fork = inspect_resource_fork(endpoint, target, directory_fd)
            if fork and fork[0] == "detected":
                match = fork[1] + " (resource fork)"
                name = name + ", " + match if verdict == "detected" else match
                verdict = "detected"
            elif fork and fork[0] == "skipped":
                coverage.append("Resource fork: " + fork[1])
            after = os.fstat(fd)
        finally:
            os.close(fd)
        timestamps_match = (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        try:
            stable = timestamps_match and os.path.samestat(after, path.lstat())
        except OSError:
            stable = False
        if not stable:
            coverage.append("File changed or moved during inspection. Rescan its current location.")
        if coverage:
            issue(path, " · ".join(coverage))
        if not coverage or verdict == "detected":
            report["checked"] += 1
        if verdict == "detected":
            report["detections"] += 1
            if len(report["findings"]) < MAX_DETAIL:
                finding = {"path": str(path), "reason": name}
                if stable:
                    finding["identity"] = [str(n) for n in (after.st_dev, after.st_ino, after.st_size,
                                                           after.st_mtime_ns, after.st_ctime_ns, after.st_mode)]
                    try:
                        parent = os.fstat(directory_fd) if directory_fd is not None else path.parent.stat()
                        finding["parent"] = [str(parent.st_dev), str(parent.st_ino)]
                    except OSError:
                        pass
                report["findings"].append(finding)
        if time.monotonic() - last_progress >= 0.2:
            emit({"event": "progress", "path": str(path), "checked": report["checked"],
                  "detections": report["detections"], "skipped": report["skipped"]})
            last_progress = time.monotonic()

    for root in sorted(selected, key=lambda path: (len(path.parts), str(path))):
        if root in visited:
            continue
        try:
            mode = root.lstat().st_mode
            if not stat.S_ISLNK(mode):
                resolved = root.resolve()
                if resolved in excluded_paths or excluded_paths.intersection(resolved.parents):
                    issue(root, "Scanner data is excluded")
                    continue
        except OSError as exc:
            issue(root, exc.strerror)
            continue
        if not stat.S_ISDIR(mode):
            inspect(root)
            continue
        def walk_error(exc):
            issue(exc.filename or root, exc.strerror)
        for base, dirs, files, dirfd in os.fwalk(root, follow_symlinks=False, onerror=walk_error):
            base = Path(base)
            if base in selected:
                visited.add(base)
            keep = []
            for name in dirs:
                p = base / name
                if p in excluded:
                    continue
                try:
                    entry = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                    if (entry.st_dev, entry.st_ino) in excluded_dirs:
                        continue
                    if stat.S_ISLNK(entry.st_mode):
                        report["links"] += 1
                    else:
                        keep.append(name)
                except OSError as exc:
                    issue(p, exc.strerror)
            dirs[:] = keep
            for name in files:
                inspect(base / name, dirfd)


def save(report, history):
    history.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=history, delete=False) as fp:
        json.dump(report, fp, ensure_ascii=True)
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(fp.name, history / (report["id"] + ".json"))


def run_scan(scope, roots, emit, state_dir=APP_DATA):
    report = new_report(scope, roots)
    try:
        state_dir.mkdir(mode=0o700, exist_ok=True, parents=True)
        with (state_dir / "scan.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("Another scan is already running.") from None
            database = state_dir / "definitions"
            database.mkdir(mode=0o700, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="macscan-", dir="/tmp") as scratch:
                temp = Path(scratch)
                emit({"event": "phase", "phase": "updating"})
                report["definitions"] = update_definitions(database, temp)
                emit({"event": "phase", "phase": "loading", "definitions": report["definitions"]})
                with private_engine(database, temp) as endpoint:
                    emit({"event": "phase", "phase": "scanning"})
                    scan_paths(endpoint, roots, report, emit, {state_dir, temp, temp.resolve()})
                    report["state"] = "finished"
    except KeyboardInterrupt:
        report.update(state="cancelled", message="Scan cancelled.")
    except (RuntimeError, OSError, RecursionError) as exc:
        report.update(state="failed", message=str(exc))
    report["finished"] = now()
    try:
        save(report, state_dir / "history")
    except OSError as exc:
        report["saved"] = False
        report["notice"] = "Scan history could not be saved. File actions require a new scan. " + str(exc)
    emit({"event": "result", "report": report})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", choices=("quick", "home", "custom"))
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--json", action="store_true", help="emit newline-delimited JSON events")
    args = parser.parse_args()
    if (args.scope == "custom") != bool(args.paths):
        parser.error("Supply one or more paths only for a custom scan.")
    home = Path.home()
    if args.scope == "quick":
        candidates = [home / "Downloads", home / "Library/LaunchAgents", Path("/Library/LaunchAgents"),
                      Path("/Library/LaunchDaemons")]
        # Startup directories can legitimately be absent on a new Mac.
        roots = []
        for location in candidates:
            try:
                location.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                pass  # Keep inaccessible locations so the report records the error.
            roots.append(location)
        if not roots:
            roots = [home / "Downloads"]
    elif args.scope == "home":
        roots = [home]
    else:
        roots = list(dict.fromkeys(Path(os.path.abspath(os.path.expanduser(p))) for p in args.paths))
    def emit(event):
        if args.json or event["event"] == "result":
            print(json.dumps(event, ensure_ascii=True), flush=True)
        elif event["event"] == "phase":
            print(event["phase"].capitalize() + "…", file=sys.stderr, flush=True)
    def cancel(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, cancel)
    os.umask(0o077)
    result = run_scan(args.scope, roots, emit)
    if result["state"] != "finished" or result["skipped"] or result.get("saved") is False:
        return 2
    return 1 if result["detections"] else 0


if __name__ == "__main__":
    sys.exit(main())
