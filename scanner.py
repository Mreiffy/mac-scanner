#!/usr/bin/env python3
"""On-demand, read-only scanner. All scan entry points use run_scan()."""
import argparse
import array
import concurrent.futures as futures
from collections import OrderedDict
import contextlib
from dataclasses import dataclass
import datetime
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import skill_guard

APP_DATA = Path.home() / "Library/Application Support/Mac File Scanner"
MIB = 1024 * 1024
FILE_LIMIT = 1024 * MIB
EXPANSION_MIB = 1536
SCAN_SECONDS = 120     # the engine's limit for one file
ENGINE_WAIT = 240      # how long a worker waits for an answer
# clamd counts from when it receives a file, not from its last answer. Keep the
# connection open for longer than any file and the idle time that follows it.
SESSION_SECONDS = 900
MAX_WORKERS = 8
RECENT_SECONDS = 24 * 60 * 60
MAX_CLEAN = 20000
BUNDLED_ENGINE = Path(__file__).resolve().parent / "runtime" / "clamav"
DATABASES = ("daily", "main", "bytecode")
MAX_COVERAGE_EXAMPLES = 25
DATA_VOLUME = Path("/System/Volumes/Data")
# These directories can mount other disks, network shares, or virtual devices.
# The Data volume is visited separately after the normal Finder-visible paths.
MOUNT_DIRECTORIES = ("dev", "Volumes", "Network", "net", "home", "System/Volumes")
SF_DATALESS = 0x40000000
# FreshClam uses different suffixes for full and incrementally updated databases.
CONFIRMED = re.compile(r"\b(daily|main|bytecode)\.(?:cvd|cld) (?:updated|database is up-to-date) \(version: (\d+)", re.I)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def daily_databases(database):
    """Read only the fixed-size CVD/CLD header. Field 8 is its UTC build epoch."""
    found = []
    for ext in ("cld", "cvd"):
        try:
            fd = os.open(database / ("daily." + ext), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as fp:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    continue
                fields = fp.read(512).rstrip(b" \x00\r\n").split(b":")
            if len(fields) < 3 or fields[0] != b"ClamAV-VDB" or not fields[2].isdigit():
                continue
            item = {"version": fields[2].decode("ascii")}
            if len(fields) == 9 and fields[8].isdigit() and int(fields[8]) > 0:
                try:
                    item["published"] = datetime.datetime.fromtimestamp(int(fields[8]), datetime.timezone.utc).isoformat()
                except (ValueError, OverflowError, OSError):
                    pass
            found.append(item)
        except OSError:
            continue
    return sorted(found, key=lambda db: int(db["version"]), reverse=True)


def last_check(state):
    marker = state / "definition-check.json"
    saved = {}
    recorded = 0
    try:
        with marker.open("rb") as fp:
            value = json.load(fp)
            if isinstance(value, dict):
                saved = {key: value[key] for key in ("success", "failure") if isinstance(value.get(key), dict)}
            if saved:
                recorded = os.fstat(fp.fileno()).st_mtime_ns
    except (OSError, ValueError):
        pass

    # An older app may still finish scans after the upgrade. Also recover a
    # completed check if persisting its separate status file failed.
    candidates = []
    for path in (state / "history").glob("*.json"):
        try:
            modified = path.stat().st_mtime_ns
            if modified >= recorded:
                candidates.append((modified, path))
        except OSError:
            continue
    newer = {}
    for _, path in sorted(candidates, reverse=True):
        try:
            report = json.loads(path.read_bytes())
        except (OSError, ValueError):
            continue
        if not isinstance(report, dict):
            continue
        success = report.get("definitions")
        if isinstance(success, dict) and success.get("checked"):
            newer["success"] = success
            break
        failure = report.get("definition_failure")
        message = report.get("message")
        if not failure and isinstance(message, str) and message.startswith("FreshClam could not confirm"):
            failure = {"message": message, "at": report.get("finished")}
        if "failure" not in newer and isinstance(failure, dict) and failure.get("at"):
            newer["failure"] = failure
    # Use the time of the check, not report completion: a long-running scan
    # can finish saving just after another process has checked its definitions.
    latest = saved.copy()
    success = newer.get("success", {})
    failure = newer.get("failure", {})
    if success.get("checked", "") > saved.get("success", {}).get("checked", ""):
        latest["success"] = success
    if success.get("checked", "") > saved.get("failure", {}).get("at", ""):
        latest.pop("failure", None)
    if failure and failure.get("at", "") >= max(saved.get("failure", {}).get("at", ""),
                                                latest.get("success", {}).get("checked", "")):
        latest["failure"] = failure
    return latest


def definition_health(state):
    database = state / "definitions"
    installed = daily_databases(database)
    missing = [name for name in DATABASES if not any((database / (name + ext)).is_file() for ext in (".cvd", ".cld"))]
    return {**last_check(state), "daily": installed[0] if installed else None, "missing": missing}


class UpdateFailure(RuntimeError):
    def __init__(self, message, retry_after=None):
        super().__init__(message)
        self.retry_after = retry_after


def maintenance_delay(health, current, force=False):
    """Throttle only the background job. Scans always call FreshClam."""
    def remaining(value, interval, cap):
        try:
            delta = datetime.datetime.fromisoformat(value) - current
        except (ValueError, TypeError, OverflowError):
            return 0
        seconds = delta.total_seconds()
        if seconds > 0 and interval:
            return 0  # A receipt from the future is not proof of freshness.
        return max(0, min(cap, int(seconds + interval)))

    if health.get("failure"):
        failure = health["failure"]
        cooldown = remaining(failure.get("retry_after"), 0, 86400)
        retry = remaining(failure.get("at"), 900, 900) if not force else 0
        return max(cooldown, retry)
    success = health.get("success") or {}
    daily = health.get("daily") or {}
    versions = success.get("versions")
    if (force or health["missing"] or not isinstance(versions, dict) or
            not all(versions.get(db) for db in DATABASES) or daily.get("version") != versions["daily"]):
        return 0
    return remaining(success.get("checked"), 6*3600, 6*3600)


def maintain_definitions(state, force=False):
    """Coordinate with all scan lanes. Never load clamd or create a scan report."""
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state/"definitions.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status":"busy", "delay":60}
        health = definition_health(state)
        delay = maintenance_delay(health, datetime.datetime.now(datetime.timezone.utc), force)
        if delay:
            return {"status":"retry" if health.get("failure") else "current", "delay":delay}
        # Avoid a large unsolicited first download before the first use.
        if not force and len(health["missing"]) == len(DATABASES) and not health.get("failure") and not health.get("success"):
            return {"status":"first", "delay":3600}
        database = state/"definitions"
        database.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="macscan-", dir="/tmp") as scratch:
            try:
                result = check_for_scan({}, database, Path(scratch), state)
            except (RuntimeError, OSError):
                delay = maintenance_delay(definition_health(state), datetime.datetime.now(datetime.timezone.utc))
                return {"status":"retry", "delay":delay or 900}
            return {"status":"current", "delay":21600, "checked":result["checked"]}


def engine_environment():
    env = dict(os.environ, LC_ALL="C", TZ="UTC")
    # The database self-test creates a separate libclamav engine and reads this
    # environment setting independently of FreshClam's config file.
    if BUNDLED_ENGINE.parent.is_dir():
        env["CVD_CERTS_DIR"] = str(BUNDLED_ENGINE / "certs")
        plugins = str(BUNDLED_ENGINE / "lib")
        if ":" in plugins:
            raise RuntimeError("Move Mac Scanner to a folder without a colon in its path.")
        env["LD_LIBRARY_PATH"] = plugins
    return env


def bundled_cert_config():
    if not BUNDLED_ENGINE.parent.is_dir():
        return ""
    certs = BUNDLED_ENGINE / "certs"
    if not (certs / "clamav.crt").is_file() or any(c in str(certs) for c in '\r\n"'):
        raise RuntimeError("The bundled ClamAV certificates are unavailable. Reinstall Mac Scanner.")
    return f'CVDCertsDirectory "{certs}"\n'


def executable(name):
    if BUNDLED_ENGINE.parent.is_dir():
        binary = BUNDLED_ENGINE / "bin" / name
        if not os.access(binary, os.X_OK):
            raise RuntimeError("The bundled scanner is incomplete. Reinstall Mac Scanner.")
        return str(binary)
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
    config.write_text(bundled_cert_config() + "DatabaseMirror database.clamav.net\nMaxAttempts 2\nConnectTimeout 20\nReceiveTimeout 90\n")
    args = [executable("freshclam"), "--stdout", "--config-file=" + str(config), "--datadir=" + str(database)]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                            env=engine_environment())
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
        retry_after = None
        match = re.search(r"cool-down until(?: after)?[: ]+([0-9-]{10} [0-9:]{8})", detail, re.I)
        if match:
            try:
                retry_after = datetime.datetime.strptime(match[1], "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=datetime.timezone.utc).isoformat()
            except ValueError:
                pass
        raise UpdateFailure("FreshClam could not confirm all three databases. " + detail[:480], retry_after)
    result = {"versions": versions, "checked": now()}
    for db in daily_databases(database):
        if db["version"] == versions["daily"] and "published" in db:
            result["published"] = db["published"]
            break
    return result


@contextlib.contextmanager
def private_engine(database, temp, check_cancel=None):
    endpoint = str(temp / "engine.sock")
    config = temp / "clamd.conf"
    if any(c in str(database) for c in '\r\n"'):
        raise RuntimeError("The definitions directory contains unsupported characters.")
    config.write_text(bundled_cert_config() + f'LocalSocket {endpoint}\nLocalSocketMode 600\nDatabaseDirectory "{database}"\n'
                      f'TemporaryDirectory {temp}\nForeground yes\nOfficialDatabaseOnly yes\n'
                      f'AlertExceedsMax yes\nAlertEncrypted yes\nMaxFileSize {FILE_LIMIT // MIB}M\nMaxScanSize {EXPANSION_MIB}M\n'
                      f'MaxScanTime {SCAN_SECONDS * 1000}\nReadTimeout {SESSION_SECONDS}\nMaxThreads {MAX_WORKERS}\nSelfCheck 0\n')
    with (temp / "engine.log").open("wb") as log:
        proc = subprocess.Popen([executable("clamd"), "--config-file=" + str(config)],
                                stdout=log, stderr=log, start_new_session=True, env=engine_environment())
        try:
            until = time.monotonic() + 240
            while time.monotonic() < until:
                if check_cancel:
                    check_cancel()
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


def engine_key(database, definitions):
    """Only reuse an engine for the same verified databases and executable."""
    versions = definitions.get("versions", {})
    if set(versions) != set(DATABASES):
        return None
    files = []
    try:
        paths = [Path(executable("clamd")).resolve()]
        paths.extend(sorted(p for p in database.iterdir() if p.name != "freshclam.dat"))
        for path in paths:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode):
                return None
            files.append((str(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    except OSError:
        return None
    return tuple(sorted(versions.items())), tuple(files)


class WindowEngine:
    idle_seconds = 30

    def set_retention(self, requested):
        # macOS also signals the native app if pressure rises during a scan.
        self.idle_seconds = 30
        if requested is not True or sys.platform != "darwin":
            return
        try:
            pressure = subprocess.check_output(
                ["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"],
                timeout=2, stderr=subprocess.DEVNULL, text=True)
            if int(pressure) == 1:
                self.idle_seconds = 300
        except (ValueError, OSError, subprocess.SubprocessError):
            pass

    def __init__(self):
        self.resources = contextlib.ExitStack()
        self.endpoint = None
        self.key = None
        self.deadline = 0
        self.clean = OrderedDict()
        self.clean_key = None

    def close(self):
        self.endpoint = self.key = None
        self.resources.close()

    def acquire(self, database, definitions, check_cancel=None):
        key = engine_key(database, definitions)
        if key is None or self.clean_key != key:
            self.clean.clear()
            self.clean_key = key
        if self.endpoint and key is not None and key == self.key and time.monotonic() < self.deadline:
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(1)
                    client.connect(self.endpoint)
                    client.sendall(b"zPING\0")
                    if reply(client) == "PONG":
                        return self.endpoint, True
            except (OSError, RuntimeError):
                pass
        self.close()
        scratch = self.resources.enter_context(tempfile.TemporaryDirectory(prefix="macscan-", dir="/tmp"))
        loader = (private_engine(database, Path(scratch), check_cancel) if check_cancel else
                  private_engine(database, Path(scratch)))
        self.endpoint = self.resources.enter_context(loader)
        if key is not None and engine_key(database, definitions) == key:
            self.key = key
        return self.endpoint, False


class IncompleteReply(RuntimeError):
    """The connection closed before a complete answer. Nothing was learned about the file."""


def reply(client):
    data = bytearray()
    while len(data) < 16384:
        chunk = client.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if data.endswith(b"\0"):
            return data[:-1].decode("utf-8", "replace")
    raise IncompleteReply("ClamAV returned an incomplete response.")


def send_descriptor(client, fd):
    client.sendall(b"zFILDES\0")
    if client.sendmsg([b"\0"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]) != 1:
        raise RuntimeError("The engine did not accept the file descriptor.")


class ClamSession:
    """One numbered request at a time per worker. No replies cross file boundaries."""
    def __init__(self, endpoint):
        self.socket = socket.socket(socket.AF_UNIX)
        try:
            self.socket.settimeout(ENGINE_WAIT)
            self.socket.connect(endpoint)
            self.socket.sendall(b"zIDSESSION\0")
        except BaseException:
            self.socket.close()
            raise
        self.sequence = 0
        self.last = time.monotonic()

    def check(self, fd):
        send_descriptor(self.socket, fd)
        self.sequence += 1
        raw = reply(self.socket)
        prefix = str(self.sequence) + ": "
        if not raw.startswith(prefix) or "\0" in raw:
            raise RuntimeError("ClamAV returned an unexpected session reply. Repeat the check.")
        self.last = time.monotonic()
        return raw[len(prefix):]

    def __del__(self):
        # Thread-local objects retire when the pool worker exits, including
        # cancellation while the daemon is being stopped.
        if hasattr(self, "socket"):
            self.socket.close()

    def close(self):
        try:
            self.socket.sendall(b"zEND\0")
        except OSError:
            pass
        self.socket.close()


def engine_problem(endpoint):
    """None while the engine still answers. Otherwise, why it stopped, if known."""
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect(endpoint)
            client.sendall(b"zPING\0")
            if reply(client) == "PONG":
                return None
    except (OSError, RuntimeError):
        pass
    try:
        lines = Path(endpoint).with_name("engine.log").read_text(errors="replace").strip().splitlines()
    except OSError:
        lines = []
    return "The scan engine stopped. Start the scan again." + (" Last message: " + lines[-1][:300] if lines else "")


class WorkerConnections(threading.local):
    """The executor tears down each worker's connection when its thread exits."""
    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.session = None

    def inspect(self, fd):
        if self.session and time.monotonic() - self.session.last > 3:
            self.session.close()
            self.session = None
        # A lost connection says nothing about the file. Ask once more on a new
        # one. A wrong or misnumbered answer still fails the scan.
        for _ in range(2):
            try:
                if not self.session:
                    self.session = ClamSession(self.endpoint)
                return self.session.check(fd)
            except socket.timeout:
                self.drop()
                break
            except (ConnectionError, IncompleteReply):
                self.drop()
        problem = engine_problem(self.endpoint)
        if problem:
            raise RuntimeError(problem)
        return "fd[0]: The engine couldn’t finish checking this file."

    def drop(self):
        if self.session:
            self.session.socket.close()
            self.session = None


def connection_pool(endpoint):
    return WorkerConnections(endpoint)


def inspect_file(endpoint, fd):
    if isinstance(endpoint, WorkerConnections):
        result = endpoint.inspect(fd)
    else:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(ENGINE_WAIT)
            client.connect(endpoint)
            send_descriptor(client, fd)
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


def access_category(exc, directory=False):
    if exc.errno in (errno.EACCES, errno.EPERM):
        return "folder_access" if directory else "access"
    if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ESTALE):
        return "missing"
    return "read_error"


def engine_category(reason):
    if reason.startswith("Heuristics.Encrypted."):
        return "encrypted"
    if reason.startswith("Heuristics.Limits.Exceeded"):
        return "engine_limit"
    return "engine_error"


class NeedsEngine(Exception):
    """A digest-only pass found content that requires a fresh inspection."""


def inspect_resource_fork(endpoint, target, directory_fd):
    if sys.platform != "darwin":
        return None
    try:
        fd = os.open(Path(target)/"..namedfork/rsrc", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                     dir_fd=directory_fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENOTSUP):
            return None
        return "skipped", exc.strerror, access_category(exc)
    try:
        size = os.fstat(fd).st_size
        if not size:
            return None
        if size > FILE_LIMIT:
            return "skipped", "Resource fork exceeds the 1 GiB limit", "oversized"
        if endpoint is None:
            raise NeedsEngine
        return inspect_file(endpoint, fd)
    finally:
        os.close(fd)


def new_report(scope, roots):
    return {"id": str(uuid.uuid4()), "started": now(), "scope": scope, "roots": list(map(str, roots)),
            "state": "running", "action_tracking": True, "checked": 0, "detections": 0, "skipped": 0, "links": 0,
            "findings": [], "issues": [], "coverage": {}, "definitions": None, "message": ""}


def worker_budget():
    """Leave room for other apps. A single clamd shares its database across workers."""
    cores = os.cpu_count() or 2
    limit = min(MAX_WORKERS, max(1, cores // 2))
    if sys.platform == "darwin":
        try:
            def read(*args):
                return subprocess.check_output(args, timeout=2, stderr=subprocess.DEVNULL, text=True)
            ram, pressure = map(int, read("/usr/sbin/sysctl", "-n", "hw.memsize",
                                          "kern.memorystatus_vm_pressure_level").split())
            # Keep headroom for the OS and temporary archive expansion.
            disk = shutil.disk_usage("/private/tmp").free // MIB
            limit = min(limit, max(1, ram // (4096 * MIB)), max(1, (disk - 2048) // EXPANSION_MIB))
            if pressure > 1:
                return 1
            power = read("/usr/bin/pmset", "-g", "batt")
            # Recent Macs report 'powermode 1' for Low Power Mode. Older
            # systems use 'lowpowermode 1'. A charged battery alone isn't a
            # reason to serialize a foreground scan on a many-core Mac.
            battery = "Battery Power" in power.splitlines()[0]
            charge = re.search(r"(\d+)%", power)
            if (re.search(r"\b(?:low)?powermode\s+1\b", read("/usr/bin/pmset", "-g")) or
                    (battery and charge and int(charge[1]) <= 20)):
                limit = min(limit, 2)
            elif battery:
                limit = min(limit, 6)
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            limit = min(limit, 2)
    return limit


def file_version(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns,
            metadata.st_ctime_ns, metadata.st_mode)


def fingerprint(fd, metadata, check_cancel=None):
    """Hash the verified descriptor without moving the offset used by ClamAV."""
    digest = hashlib.sha256()
    pos = 0
    while pos < metadata.st_size:
        if check_cancel:
            check_cancel()
        chunk = os.pread(fd, min(MIB, metadata.st_size - pos), pos)
        if not chunk:
            return None
        digest.update(chunk)
        pos += len(chunk)
    return (*file_version(metadata), digest.digest())


@dataclass
class Inspection:
    checked: bool = False
    finding: dict = None
    issue: tuple = None
    clean_key: tuple = None
    reused: bool = False


def inspect_candidate(endpoint, path, meta, directory_fd, clean, check_cancel=None):
    target = path if directory_fd is None else path.name
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    except OSError as exc:
        return Inspection(issue=(exc.strerror, access_category(exc)))
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_size > FILE_LIMIT or
                getattr(before, "st_flags", 0) & SF_DATALESS or not os.path.samestat(meta, before)):
            return Inspection(issue=("File changed before inspection", "changed"))
        # Reuse only a positive record of a complete clean inspection. The resource
        # fork is separate from the data digest and is always inspected afresh.
        key = None
        if clean is not None:
            try:
                key = fingerprint(fd, before, check_cancel)
            except OSError:
                pass  # Hashing is an optimization. Fall back to the full inspection.
        # Window scans already compute this digest. For uncached scans (e.g.
        # scheduled checks), limit extra reads to small package/helper formats.
        # Only exact reports enter file findings, never generic instructions.
        digest = key
        skill_issue = None
        if digest is None and before.st_size <= 4 * MIB:
            try:
                # A ZIP can be renamed. Look at four bytes on the same verified
                # descriptor, without changing ClamAV's read position.
                if (path.suffix.lower() in {".zip", ".js", ".cjs", ".mjs", ".exe", ".bin"} or
                        (before.st_size >= 22 and os.pread(fd,4,0) == skill_guard.ZIP_HEADER)):
                    digest = fingerprint(fd, before, check_cancel)
                    if digest is None:
                        skill_issue = ("changed", "File changed while checking AI skill reports")
            except OSError:
                skill_issue = ("access", "Could not verify this file against AI skill reports")
        match = skill_guard.SCAN_LABELS.get(skill_guard.file_code(digest[-1])) if digest else None
        reused = key is not None and key in clean and not match
        if not reused and endpoint is None:
            raise NeedsEngine
        verdict, name = ("clear", "") if reused else inspect_file(endpoint, fd)
        coverage = [(engine_category(name), name)] if verdict == "skipped" else []
        if skill_issue:
            coverage.append(skill_issue)
        if match and verdict != "detected":
            verdict, name = "detected", match
        fork = inspect_resource_fork(endpoint, target, directory_fd)
        if fork and fork[0] == "detected":
            match = fork[1] + " (resource fork)"
            name = name + ", " + match if verdict == "detected" else match
            verdict = "detected"
        elif fork and fork[0] == "skipped":
            coverage.append((fork[2] if len(fork) > 2 else engine_category(fork[1]), "Resource fork: " + fork[1]))
        after = os.fstat(fd)
    finally:
        os.close(fd)
    unchanged = (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    try:
        stable = unchanged and os.path.samestat(after, path.lstat())
    except OSError:
        stable = False
    if not stable:
        coverage.insert(0, ("changed", "File changed or moved during inspection. Rescan its current location."))
    result = Inspection(checked=not coverage or verdict == "detected")
    if coverage:
        result.issue = (" · ".join(reason for _, reason in coverage), coverage[0][0])
    if verdict == "detected":
        result.finding = {"path": str(path), "reason": name}
        if stable:
            result.finding["identity"] = [str(n) for n in (after.st_dev, after.st_ino, after.st_size,
                                                         after.st_mtime_ns, after.st_ctime_ns, after.st_mode)]
            try:
                parent = os.fstat(directory_fd) if directory_fd is not None else path.parent.stat()
                result.finding["parent"] = [str(parent.st_dev), str(parent.st_ino)]
            except OSError:
                pass
    elif verdict == "clear" and not coverage and not fork:
        result.clean_key = key
        result.reused = reused
    return result


@contextlib.contextmanager
def inspection_cancellation():
    # Raising directly from a signal handler can interrupt futures.wait() while
    # it holds multiple locks and strand threads during interpreter shutdown.
    requested = False

    def request(*_):
        nonlocal requested
        requested = True

    def check():
        if requested:
            raise KeyboardInterrupt

    previous = {}
    try:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGINT):
                previous[sig] = signal.signal(sig, request)
        yield check
        check()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def next_completed(completed, timeout):
    try:
        first = completed.get(timeout=timeout)
    except queue.Empty:
        return []
    ready = [first]
    while True:
        try:
            ready.append(completed.get_nowait())
        except queue.Empty:
            return ready


def directory_names(fd, on_error):
    try:
        with os.scandir(fd) as entries:
            for entry in entries:
                yield entry.name
    except OSError as exc:
        on_error(exc)


def scan_paths(endpoint, roots, report, emit, excluded, clean=None, checkpoint=None, load_engine=None,
               unchecked_downloads=None):
    selected = set(roots)
    visited = set()
    full = report["scope"] == "full"
    recent = report["scope"] == "recent"
    if recent:
        cutoff = time.time() - RECENT_SECONDS
        report["since"] = datetime.datetime.fromtimestamp(cutoff, datetime.timezone.utc).isoformat()
        report["olderDownloads"] = 0
    startup_devices = set()
    seen_directories = set()
    mount_points = set()
    if full:
        for root in roots:
            try:
                startup_devices.add(root.stat().st_dev)
            except OSError:
                pass  # The root walk below records inaccessible volumes.
            mount_points.update(root / name for name in MOUNT_DIRECTORIES)
    excluded_paths = {p.resolve() for p in excluded}
    excluded_dirs = set()
    for directory in excluded_paths:
        if directory.is_dir():
            metadata = directory.stat()
            excluded_dirs.add((metadata.st_dev, metadata.st_ino))
    # Only the coordinator writes the report or emits UI events. At most one
    # descriptor per worker is handed off, even for directories with millions of files.
    workers = worker_budget()
    pool = futures.ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="file-check")
    pending = {}
    connections = connection_pool(endpoint) if endpoint is not None else None
    completed = queue.SimpleQueue()
    previous = frozenset(clean) if clean is not None else None
    # Metadata is a negative filter only. Every positive requires reopening
    # the file, a complete SHA-256 read, a fork check and final identity checks.
    versions = {key[:-1] for key in previous} if previous else set()
    started = time.monotonic()
    next_budget = started + 30
    last_progress = None
    paused_time = 0.0
    timing = report["timing"] = {"workers":workers, "reused":0, "bytes":0, "slowest":[]}

    def issue(path, reason, category):
        report["skipped"] += 1
        totals = report["coverage"]
        totals[category] = totals.get(category, 0) + 1
        if totals[category] <= MAX_COVERAGE_EXAMPLES:
            report["issues"].append({"path": str(path), "reason": reason, "category": category})

    def record(path, size, result, seconds):
        if "firstResult" not in timing:
            timing["firstResult"] = round(time.monotonic() - started - paused_time, 3)
        if result.issue:
            issue(path, *result.issue)
        if result.checked:
            report["checked"] += 1
            timing["bytes"] += size
            # A detection may also have a coverage issue (e.g. a skipped fork).
            # Only a complete inspection resolves a missed download.
            if unchecked_downloads and not result.issue:
                unchecked_downloads.discard(path)
        if result.finding:
            report["detections"] += 1
            # The position is the durable reference used for file actions.
            # Pagination belongs in the report view, not in this ledger.
            report["findings"].append(result.finding)
        if result.clean_key is not None:
            if len(clean) >= MAX_CLEAN and result.clean_key not in clean:
                clean.pop(next(iter(clean)))
            clean[result.clean_key] = True
            timing["reused"] += int(result.reused)
        if seconds >= 1:
            slow = timing["slowest"]
            slow.append({"name":path.name, "seconds":round(seconds, 1), "bytes":size})
            slow.sort(key=lambda r:r["seconds"], reverse=True)
            del slow[3:]

    def collect(timeout):
        if not pending:
            return
        ready = next_completed(completed, timeout)
        # Preserve already completed matches even if another connection failed.
        failure = None
        for task in ready:
            path, size, _ = pending.pop(task)
            try:
                result, seconds = task.result()
            except (RuntimeError, OSError) as exc:
                failure = exc
                continue
            record(path, size, result, seconds)
        if failure:
            raise failure

    def publish(path):
        clock = time.monotonic()
        emit({"event":"progress", "path":str(path), "checked":report["checked"],
              "detections":report["detections"], "skipped":report["skipped"],
              "workers":workers, "inFlight":len(pending), "reused":timing["reused"],
              "engineReady":connections is not None,
              "inFlightBytes":sum(size for _, size, _ in pending.values()),
              "bytes":timing["bytes"], "seconds":round(clock - started - paused_time, 3)})

    def settle():
        while pending:
            check_cancel()
            collect(0.25)
        publish("")

    def progress(path):
        nonlocal last_progress, paused_time, workers, next_budget
        check_cancel()
        clock = time.monotonic()
        if last_progress is None or clock - last_progress >= 0.25:
            if clock >= next_budget:
                workers = worker_budget()
                timing["workers"] = max(timing["workers"], workers)
                next_budget = clock + 30
            # Show the longest outstanding file when a complex item takes time.
            if pending:
                oldest, _, submitted = next(iter(pending.values()))
                if clock - submitted > 2:
                    path = oldest
            publish(path)
            last_progress = clock
            if checkpoint:
                paused_time += checkpoint(settle, check_cancel)

    def work(path, meta, parent):
        try:
            # Each worker already reserves the full expansion allowance in
            # worker_budget. A second semaphore here left threads idle behind
            # large downloads while smaller items waited for a slot.
            start = time.monotonic()
            result = inspect_candidate(connections, path, meta, parent, previous)
            return result, time.monotonic() - start
        finally:
            if parent is not None:
                os.close(parent)

    def inspect(path, meta, directory_fd=None):
        nonlocal connections, paused_time, last_progress
        if path in selected:
            visited.add(path)
        if full and meta.st_dev not in startup_devices:
            return
        if not stat.S_ISREG(meta.st_mode):
            if stat.S_ISLNK(meta.st_mode):
                report["links"] += 1
            else:
                issue(path, "Special file", "special")
            return
        if getattr(meta, "st_flags", 0) & SF_DATALESS:
            issue(path, "Cloud content is not downloaded", "cloud")
            return
        if meta.st_size > FILE_LIMIT:
            issue(path, "Larger than the 1 GiB file limit", "oversized")
            return
        progress(path)
        if versions and file_version(meta) in versions and (connections is None or meta.st_size <= 128 * 1024):
            # On small repeats the coordinator can reverify directly, without
            # a Future, dup or socket round-trip. Never inspect a fork inline.
            if pending:
                collect(0)
            started_check = time.monotonic()
            try:
                cached = inspect_candidate(None, path, meta, directory_fd, previous, check_cancel)
            except NeedsEngine:
                pass
            else:
                record(path, meta.st_size, cached, time.monotonic()-started_check)
                return
        if connections is None:
            started_load = time.monotonic()
            connections = connection_pool(load_engine(check_cancel))
            delayed_load = time.monotonic()-started_load
            paused_time += delayed_load
            timing["deferredLoad"] = round(delayed_load, 3)
            if "firstResult" not in timing:
                timing["beforeFirst"] = timing["deferredLoad"]
            # Only now can the native queue lend this engine to settled downloads.
            # Publish immediately, even after a sub-250 ms engine start.
            last_progress = None
            progress(path)
        while len(pending) >= workers:
            collect(0.25)
            progress(path)
        # Keep the verified parent open after the directory walk moves on.
        parent = None if directory_fd is None else os.dup(directory_fd)
        try:
            task = pool.submit(work, path, meta, parent)
        except (RuntimeError, OSError):
            if parent is not None:
                os.close(parent)
            raise
        pending[task] = (path, meta.st_size, time.monotonic())
        task.add_done_callback(completed.put)

    def walk(path, meta, parent_fd=None, recent_downloads=False):
        name = path if parent_fd is None else path.name
        if getattr(meta, "st_flags", 0) & SF_DATALESS:
            issue(path, "Cloud folder is not downloaded", "cloud")
            return
        try:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        except OSError as exc:
            issue(path, exc.strerror, access_category(exc, directory=True))
            return
        try:
            info = os.fstat(fd)
            if not os.path.samestat(meta, info):
                issue(path, "Folder changed before inspection", "changed")
                return
            identity = (info.st_dev, info.st_ino)
            if identity in excluded_dirs:
                return
            if full:
                if info.st_dev not in startup_devices or identity in seen_directories:
                    return
                seen_directories.add(identity)
            progress(path)
            if path in selected:
                visited.add(path)
            # Enumerate using the verified directory descriptor. Even a directory
            # that opens successfully may deny listing under macOS privacy rules.
            def listing_error(exc):
                issue(path, exc.strerror, access_category(exc, directory=True))
            for name in directory_names(fd, listing_error):
                check_cancel()
                item = path / name
                if item in excluded or item in mount_points:
                    continue
                try:
                    entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except OSError as exc:
                    issue(item, exc.strerror, access_category(exc))
                    continue
                if full and entry.st_dev not in startup_devices:
                    continue
                if stat.S_ISDIR(entry.st_mode):
                    walk(item, entry, fd, recent_downloads)
                elif (recent_downloads and stat.S_ISREG(entry.st_mode)
                      and max(entry.st_mtime, entry.st_ctime, getattr(entry, "st_birthtime", 0)) < cutoff):
                    report["olderDownloads"] += 1
                    progress(path)  # Enumerating this folder, not inspecting the older file.
                else:
                    inspect(item, entry, fd)
        except RecursionError:
            issue(path, "Folder nesting exceeds the traversal limit", "engine_limit")
        finally:
            os.close(fd)

    def downloads():
        # A queued download may have changed into a directory or link. Never
        # expand an automatic request into a recursive scan or follow that link.
        folder = Path.home() / "Downloads"
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for path in selected:
                check_cancel()
                if path.parent != folder:
                    raise ValueError("Invalid download selection")
                try:
                    meta = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
                except OSError as exc:
                    issue(path, exc.strerror, access_category(exc))
                    continue
                if not stat.S_ISREG(meta.st_mode):
                    issue(path, "Download replaced before inspection", "changed")
                    continue
                inspect(path, meta, fd)
        finally:
            os.close(fd)

    def manual():
        # Inspect startup locations before a potentially very large Downloads
        # tree. For custom selections, parents must still precede descendants.
        def order(path):
            downloads = report["scope"] in ("quick", "recent") and path.name == "Downloads"
            return downloads, len(path.parts), str(path)

        for root in sorted(selected, key=order):
            check_cancel()
            if root in visited:
                continue
            try:
                info = root.lstat()
                if report.get("beforeOpening") and not stat.S_ISREG(info.st_mode):
                    issue(root, "Choose a regular file. This selection changed or is a link.", "changed")
                    continue
                if not stat.S_ISLNK(info.st_mode):
                    resolved = root.resolve()
                    if resolved in excluded_paths or excluded_paths.intersection(resolved.parents):
                        issue(root, "Scanner data is excluded", "excluded")
                        continue
            except OSError as exc:
                issue(root, exc.strerror, access_category(exc))
                continue
            if stat.S_ISDIR(info.st_mode):
                walk(root, info, recent_downloads=recent and root.name == "Downloads")
            else:
                inspect(root, info)

    with inspection_cancellation() as check_cancel:
        try:
            if report.get("automatic"):
                downloads()
            else:
                manual()
            while pending:
                progress(next(iter(pending.values()))[0])
                collect(0.25)
        finally:
            # Unwind the clamd context promptly to wake blocked socket reads.
            # Workers own their descriptors and never write to the report.
            pool.shutdown(wait=not pending)
            timing["seconds"] = round(time.monotonic() - started - paused_time, 3)


def atomic(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as fp:
            json.dump(value, fp, ensure_ascii=True)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def save(report, history):
    atomic(history / (report["id"] + ".json"), report)


def check_for_scan(report, database, temp, state):
    # Definition refresh and engine loading share one short-lived lock across scan types.
    try:
        success = update_definitions(database, temp)
    except (RuntimeError, OSError) as exc:
        failure = {"at": now(), "message": str(exc), "retry_after": getattr(exc, "retry_after", None)}
        report["definition_failure"] = failure
        try:
            atomic(state / "definition-check.json", {**last_check(state), "failure": failure})
        except OSError:
            report["health_notice"] = "The definition check status could not be saved."
        raise
    try:
        atomic(state / "definition-check.json", {"success": success})
    except OSError:
        report["health_notice"] = "The definition check status could not be saved."
    return success


class DeferDownloads(Exception):
    """Retry through the normal queue with a freshly loaded engine."""


def run_scan(scope, roots, emit, state_dir=APP_DATA, window_engine=None, *, wait=False, preflight=False,
             checkpoint=None, automatic=False, scheduled=False, before_opening=False, borrowed=None,
             recheck_downloads=()):
    report = new_report(scope, roots)
    # These paths never extend the selection. Return only indices to the
    # native watch for this running session, outside the saved history.
    remaining = set(recheck_downloads) if recheck_downloads else None
    requested = time.monotonic()
    clean = None
    can_reverify = False
    if borrowed is not None and (not automatic or scope != "custom" or window_engine is not None):
        raise ValueError("Only interrupted window scans can lend the engine to Downloads.")
    if automatic:
        report["automatic"] = True
    if scheduled:
        report["scheduled"] = True
    if before_opening:
        if scope != "custom" or len(roots) != 1 or not roots[0].is_absolute() or preflight or automatic:
            raise ValueError("Select exactly one local file.")
        report["beforeOpening"] = True
    try:
        state_dir.mkdir(mode=0o700, exist_ok=True, parents=True)
        # A priority batch runs inside the active window scan with its scan.lock
        # already held. Never wait here on an independent preflight or reload its engine.
        lane = "preflight-scan.lock" if preflight or before_opening or borrowed is not None else "scan.lock"
        with (state_dir / lane).open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if borrowed is not None: raise DeferDownloads from None
                if not wait: raise RuntimeError("Another scan is already running.") from None
                emit({"event":"phase","phase":"waiting","scope":scope})
                fcntl.flock(lock, fcntl.LOCK_EX)
            if scheduled:
                # A long wait can outlive a change to the startup folders.
                roots = scan_roots("quick", [], Path.home())
                report["roots"] = list(map(str, roots))
            database = state_dir / "definitions"
            database.mkdir(mode=0o700, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="macscan-", dir="/tmp") as scratch:
                temp = Path(scratch)
                with contextlib.ExitStack() as scan:
                    updating = time.monotonic()
                    emit({"event": "phase", "phase": "updating", "scope": scope})
                    with (state_dir / "definitions.lock").open("a") as definitions_lock:
                        try:
                            fcntl.flock(definitions_lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if borrowed is not None else 0))
                        except BlockingIOError:
                            raise DeferDownloads from None
                        report["definitions"] = check_for_scan(report, database, temp, state_dir)
                        loading = time.monotonic()
                        quick = scope in ("quick", "recent") and window_engine is not None
                        deferred = bool(quick and not window_engine.endpoint and window_engine.clean
                                        and window_engine.clean_key is not None and
                                        engine_key(database, report["definitions"]) == window_engine.clean_key)
                        if not deferred:
                            emit({"event": "phase", "phase": "loading", "definitions": report["definitions"]})
                        if deferred:
                            endpoint = None
                            report["engine_reused"] = False
                        elif borrowed is not None:
                            if not borrowed.endpoint or not borrowed.key or engine_key(database, report["definitions"]) != borrowed.key:
                                raise DeferDownloads
                            endpoint = borrowed.endpoint
                            report["engine_reused"] = True
                            report["priority"] = True
                        elif window_engine is None:
                            endpoint = scan.enter_context(private_engine(database, temp))
                        else:
                            endpoint, report["engine_reused"] = window_engine.acquire(database, report["definitions"])
                    scanning = time.monotonic()
                    emit({"event": "phase", "phase": "scanning"})
                    excluded = {state_dir, temp, temp.resolve()}
                    if window_engine is not None and endpoint is not None:
                        engine_dir = Path(endpoint).parent
                        excluded.update((engine_dir, engine_dir.resolve()))
                    if quick and (deferred or window_engine.key is not None):
                        clean = window_engine.clean

                    def start_on_miss(check_cancel):
                        # Another preflight may have refreshed the databases while
                        # we reverified files. Never mix definition sets in a scan.
                        emit({"event":"phase", "phase":"loading", "definitions":report["definitions"]})
                        with (state_dir/"definitions.lock").open("a") as lock:
                            while True:
                                check_cancel()
                                try:
                                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                    break
                                except BlockingIOError:
                                    time.sleep(0.1)
                            expected = window_engine.clean_key
                            if engine_key(database, report["definitions"]) != expected:
                                raise RuntimeError("Definitions changed while rechecking files. Start the scan again.")
                            endpoint, _ = window_engine.acquire(database, report["definitions"], check_cancel)
                            if window_engine.key != expected:
                                raise RuntimeError("The scanner changed while loading. Start the scan again.")
                        emit({"event":"phase", "phase":"scanning"})
                        return endpoint

                    scan_paths(endpoint, roots, report, emit, excluded, clean, checkpoint,
                               start_on_miss if deferred else None, remaining)
                    if deferred:
                        if window_engine.endpoint is None:
                            if engine_key(database, report["definitions"]) != window_engine.clean_key:
                                raise RuntimeError("Definitions changed during the scan. Start the scan again.")
                            report["no_reload"] = True
                    report.setdefault("timing", {}).update(wait=round(updating-requested,3), update=round(loading-updating,3),
                                            load=round(scanning-loading,3))
                    report["state"] = "finished"
    except KeyboardInterrupt:
        if borrowed is not None:
            raise  # The parent handles cancellation and requeues the outstanding download.
        report.update(state="cancelled", message="Scan cancelled.")
        # Only the coordinator records complete, stable, clean results. Active
        # workers cannot add a result after the scan stops. Always discard the
        # running engine, but let the next check reverify those completed files.
        can_reverify = bool(clean)
    except (RuntimeError, OSError, RecursionError) as exc:
        report.update(state="failed", message=str(exc))
    finally:
        if window_engine is not None:
            if report["state"] == "finished" and (window_engine.key is not None or report.get("no_reload")):
                if window_engine.endpoint is not None:
                    window_engine.deadline = time.monotonic() + window_engine.idle_seconds
            else:
                window_engine.close()
                if not can_reverify:
                    window_engine.clean.clear()
    report["finished"] = now()
    try:
        if not preflight: save(report, state_dir / "history")
    except OSError as exc:
        report["saved"] = False
        report["notice"] = "Scan history could not be saved. File actions require a new scan. " + str(exc)
    result = {"event": "result", "report": report}
    if remaining is not None and report["state"] == "finished" and report.get("saved") is not False:
        result["recheckedDownloads"] = [i for i, path in enumerate(recheck_downloads) if path not in remaining]
    if can_reverify:
        # This is session state, never a promise in a saved report.
        result["canReverify"] = True
    emit(result)
    return report


def scan_roots(scope, paths, home, startup=Path("/")):
    if scope in ("quick", "recent"):
        candidates = [home / "Downloads", home / "Library/LaunchAgents", startup / "Library/LaunchAgents",
                      startup / "Library/LaunchDaemons"]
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
    elif scope == "full":
        roots = [startup, startup / DATA_VOLUME.relative_to("/")]
    elif scope == "home":
        roots = [home]
    else:
        roots = list(dict.fromkeys(Path(os.path.abspath(os.path.expanduser(p))) for p in paths))
    return roots


class WindowCommands:
    """Keep complete lines visible to polling even if a read delivered several commands."""
    def __init__(self, stream):
        self.stream = stream
        self.pending = bytearray()

    def receive(self, timeout=None):
        start = 0
        while self.pending.find(b"\n", start) == -1:
            if not select.select([self.stream], [], [], timeout)[0]:
                return None
            data = os.read(self.stream.fileno(), 65536)
            if not data:
                raise EOFError
            start = len(self.pending)
            self.pending.extend(data)
        line, _, self.pending = self.pending.partition(b"\n")
        return json.loads(line)

    def checkpoint(self, scan_id, emit, settle=None, check_cancel=lambda:None, priority=None):
        # Pause between inspections, never during an engine request or an update.
        paused = False
        duration = 0.0
        while True:
            check_cancel()
            try:
                command = self.receive(0.25 if paused else 0)
            except EOFError:
                raise KeyboardInterrupt from None
            if command is None:
                if paused:
                    continue
                return duration
            if command.get("id") != scan_id:
                continue
            if "priorityDownloads" in command and priority:
                if not paused and settle:
                    settle()
                check_cancel()
                started = time.monotonic()
                priority(command)
                if not paused:
                    duration += time.monotonic() - started
                continue
            if type(command.get("paused")) is not bool:
                continue
            if command["paused"] and not paused:
                if settle:
                    settle()
                start = time.monotonic()
            elif paused and not command["paused"]:
                duration += time.monotonic() - start
            paused = command["paused"]
            emit({"event": "scanPaused", "paused": paused, "id": scan_id})


def priority_downloads(command, engine, emit):
    paths = command.get("priorityDownloads")
    result = {"event":"downloadReport","id":command.get("batch")}
    if isinstance(paths,list) and 0 < len(paths) <= 8 and all(
            isinstance(path,str) and Path(path).parent == Path.home()/"Downloads" and
            Path(path).name not in ("", ".", "..") for path in paths):
        try:
            result["report"] = run_scan("custom",list(map(Path,paths)),lambda _:None,
                                        borrowed=engine,automatic=True)
        except DeferDownloads:
            pass
    emit(result)


def window_session(stream, emit):
    commands = WindowCommands(stream)
    engine = WindowEngine()
    try:
        while True:
            timeout = max(0, engine.deadline - time.monotonic()) if engine.endpoint is not None else None
            try:
                request = commands.receive(timeout)
            except EOFError:
                return 0
            if request is None:
                engine.close()
                emit({"event": "idle"})
                continue
            if "paused" in request or "priorityDownloads" in request:
                continue  # Late control for a scan that has already finished.
            scope, paths = request["scope"], request["paths"]
            if scope not in ("quick", "recent", "full", "home", "custom") or not isinstance(paths, list):
                raise ValueError("Invalid scan request")
            if (scope == "custom") != bool(paths) or any(not isinstance(p, str) or not os.path.isabs(p) for p in paths):
                raise ValueError("Invalid file selection")
            roots = scan_roots(scope, paths, Path.home())
            automatic = request.get("automatic") is True
            if automatic and (scope != "custom" or any(p.parent != Path.home()/"Downloads" for p in roots)):
                raise ValueError("Invalid automatic download request")
            recheck = request.get("recheckDownloads", [])
            if not isinstance(recheck, list) or (automatic and recheck) or any(
                    not isinstance(p, str) or Path(p).parent != Path.home() / "Downloads" for p in recheck):
                raise ValueError("Invalid download recheck")
            # Only an acknowledged cancellation with completed clean checks
            # can retain this session. A late interrupt still ends the worker.
            def checkpoint(settle, check_cancel):
                priority = None if automatic else lambda msg: priority_downloads(msg,engine,emit)
                return commands.checkpoint(request["id"], emit, settle, check_cancel, priority)

            engine.set_retention(request.get("keepReady"))
            result = run_scan(scope, roots, emit, window_engine=engine, wait=True, automatic=automatic,
                              recheck_downloads=[Path(p) for p in recheck],
                              checkpoint=checkpoint if request.get("id") else None)
            if result["state"] == "cancelled" and not engine.clean:
                return 2
            if engine.endpoint is None:
                emit({"event": "idle"})
    finally:
        engine.close()


def scheduled_quick(emit, state_dir=APP_DATA):
    """Keep a single daily request across simultaneous or delayed wake events."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state_dir / "daily.lock").open("a") as daily:
        try:
            fcntl.flock(daily, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        marker = state_dir / "daily-completed.json"
        try:
            if json.loads(marker.read_bytes()) == datetime.date.today().isoformat():
                return None
        except (ValueError, OSError):
            pass
        report = run_scan("quick", [], emit, state_dir, wait=True, scheduled=True)
        if report["state"] == "finished" and report.get("saved") is not False:
            atomic(marker, datetime.date.today().isoformat())
        return report


def main():
    def cancel(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, cancel)
    os.umask(0o077)
    if sys.argv[1:] == ["--window-session"]:
        return window_session(sys.stdin.buffer, lambda event: print(json.dumps(event, ensure_ascii=True), flush=True))
    if sys.argv[1:] == ["--scheduled-quick"]:
        # A background job writes the usual private report. Avoid printing
        # paths or findings to the launch agent's output.
        def status(event):
            if event.get("phase") == "waiting":
                print("Waiting for the current scan.", flush=True)
        result = scheduled_quick(status)
        return scan_exit_status(result) if result is not None else 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", choices=("quick", "recent", "full", "home", "custom", "health"))
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--json", action="store_true", help="emit newline-delimited JSON events")
    args = parser.parse_args()
    if (args.scope == "custom") != bool(args.paths):
        parser.error("Supply one or more paths only for a custom scan.")
    if args.scope == "health":
        print(json.dumps(definition_health(APP_DATA), ensure_ascii=True))
        return 0
    roots = scan_roots(args.scope, args.paths, Path.home())
    def emit(event):
        if args.json or event["event"] == "result":
            print(json.dumps(event, ensure_ascii=True), flush=True)
        elif event["event"] == "phase":
            print(event["phase"].capitalize() + "…", file=sys.stderr, flush=True)
    return scan_exit_status(run_scan(args.scope, roots, emit))


def scan_exit_status(result):
    if result["state"] != "finished" or result["skipped"] or result.get("saved") is False:
        return 2
    return 1 if result["detections"] else 0


if __name__ == "__main__":
    sys.exit(main())
