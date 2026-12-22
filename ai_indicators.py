"""Locally match a signed threat.cafe snapshot. No remote code, expressions or lookups."""
import base64
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from ai_policy import unique

ORIGIN = "threat.cafe"
FEED = "https://" + ORIGIN + "/feed.json"
KEY = "tc-ed25519-2026-02"
VERIFY = Path(__file__).resolve().parent.parent / "MacOS/VerifyIndicators"
LIMIT = 8 * 1024 * 1024
HEADER = struct.Struct("!Q64s")  # local last-check time, then detached signature
FILE = "ai-indicators.signed"
INTERVAL = 6 * 3600
INVALID = (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError,
           RecursionError, subprocess.SubprocessError, http.client.HTTPException)


def authenticate(raw, signature):
    if not 0 < len(raw) <= LIMIT or len(signature) != 64:
        raise ValueError
    subprocess.run([str(VERIFY)], input=signature + raw, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10, check=True)


def epoch(value):
    return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")


def pypi_name(name):
    return re.sub(r"[-_.]+", "-", name.lower())


# A report with versions=["*"] identifies a name, never a particular release.
# Match literal package references. Do not resolve a tag, range or shell command.
PACKAGE_NAME = r"(?:@[\w.-]{1,128}/)?[\w.-]{1,214}"
DISPLAY_LIMIT = 4
PIN = re.compile(
    rf"(?<![\w@./+-])({PACKAGE_NAME})(@|==)([~^]?[0-9][\w.+-]{{0,95}}|(?:\*|latest)\.?)(?![\w@./+-])", re.ASCII)
NPM_LAUNCH = re.compile(
    rf"(?<![\w./+-])(?:npx|npm[ \t]+(?:exec|i|install))(?:[ \t]+(?:--yes|-y|--)){{0,3}}"
    rf"[ \t]+(?!-)({PACKAGE_NAME})(?![\w@./+-])", re.ASCII)


@dataclass
class Indicators:
    version: int
    generated: int
    expires: int
    checked: int
    hashes: set = field(default_factory=set)
    packages: set = field(default_factory=set)
    repos: set = field(default_factory=set)
    _matches: dict = field(default=None, repr=False, compare=False)

    def for_display(self):
        """Share the verified lookup sets, but isolate each local result's evidence."""
        return replace(self, _matches={})

    def package_details(self):
        if not self._matches:
            return {}
        matches = list(self._matches)
        return {"packageMatches": [{"registry":kind, "name":name, "version":pin}
                                   for kind, name, pin in matches[:DISPLAY_LIMIT]],
                "morePackages": len(matches) > DISPLAY_LIMIT}

    def delay(self, now):
        if self.checked > now or self.checked < self.generated - 300:
            return 0
        return max(0, min(self.expires, self.checked + INTERVAL) - now)

    def status(self):
        now = int(time.time())
        delay = self.delay(now)
        return {"status":"current" if delay else "retry", "delay":delay or 900,
                "version":self.version, "checked":stamp(self.checked) if 0 < self.checked <= now else None,
                "count":len(self.hashes), "expires":stamp(self.expires), "expired":self.expires <= now}

    def check_bytes(self, data, findings):
        if hashlib.sha256(data).hexdigest() in self.hashes:
            findings.add("reported-artifact")

    def check_package(self, kind, name, version, findings):
        key = (kind, pypi_name(name) if kind == "pypi" else name.lower())
        if version and version[0].isdigit() and (*key, version) in self.packages:
            findings.add("reported-package")
        elif (*key, "*") in self.packages:
            findings.add("reported-package-name")
            version = None
        else:
            return
        # Only canonical, literal feed matches reach the direct app. Never copy a
        # command, range, unreported version or surrounding text from the input.
        if (self._matches is not None and len(self._matches) <= DISPLAY_LIMIT
                and kind in ("npm", "pypi") and re.fullmatch(PACKAGE_NAME, key[1], re.ASCII)
                and (version is None or re.fullmatch(r"[0-9][\w.+-]{0,95}", version, re.ASCII))):
            self._matches[(*key, version)] = None

    def check_text(self, text, findings):
        if "@" in text or "==" in text:
            for pin in PIN.finditer(text):
                name, separator, version = pin.groups()
                # A sentence can end at the pin. Accept surrounding Markdown
                # emphasis, but never turn a wildcard such as 1.2.* into 1.2.
                if text.startswith("*", pin.end()) and (
                        version.endswith(".") or not pin.start() or text[pin.start()-1] != "*"):
                    continue
                self.check_package("npm" if separator == "@" else "pypi", name, version.removesuffix("."), findings)
        if "npx" in text or "npm" in text:
            for match in NPM_LAUNCH.finditer(text):
                self.check_package("npm", match[1].removesuffix("."), None, findings)

    def check_launcher(self, command, args, findings):
        # Only the first package argument of a recognized launcher. Later
        # arguments can be arbitrary values passed to the launched application.
        tool = Path(command).name if isinstance(command, str) else ""
        if tool == "npm" and args and args[0] in ("exec", "install", "i"):
            args = args[1:]
        elif tool != "npx":
            return
        for arg in args:
            if arg in ("--yes", "-y", "--"):
                continue
            if isinstance(arg, str) and not arg.startswith("-") and re.fullmatch(PACKAGE_NAME, arg, re.ASCII):
                self.check_package("npm", arg, None, findings)
            return

    def check_origin(self, url, findings):
        parts = urlsplit(url)
        if parts.hostname in ("github.com", "raw.githubusercontent.com", "codeload.github.com"):
            repo = "/".join(parts.path.strip("/").split("/")[:2]).lower()
            if repo in self.repos:
                findings.add("reported-repository")


def decode(raw, signature, checked):
    # Verify on every read, before parsing even the first record.
    authenticate(raw, signature)
    doc = json.loads(raw, object_pairs_hook=unique)
    version, records = doc["version"], doc["vulnerabilities"]
    generated, expires = epoch(doc["generated_at"]), epoch(doc["expires"])
    if (doc["key_id"] != KEY or doc["license"] != "CC-BY-4.0" or not doc["feed_version"].startswith("3.")
            or type(version) is not int or not 107 <= version < 2**53 or not isinstance(records, list)
            or len(records) != doc["record_count"] or not 0 < len(records) <= 10000
            or not 0 < expires - generated <= 7*86400 or generated > time.time() + 300):
        raise ValueError
    intel = Indicators(version, generated, expires, checked)
    count = 0
    for record in records:
        details = record["database_specific"]
        if details["verdict"] != "known_bad":
            continue
        digest = details["artifact_sha256"]
        if not re.fullmatch("[0-9a-fA-F]{64}", digest):
            raise ValueError
        intel.hashes.add(digest.lower())
        count += 1
        for item in record["affected"]:
            package = item["package"]
            name, kind = package["name"].lower(), package["ecosystem"]
            if kind == "gh":
                intel.repos.add(name)
            if kind in ("npm", "pypi"):
                if not isinstance(item["versions"], list):
                    raise ValueError
                for pin in item["versions"]:
                    if not isinstance(pin, str):
                        raise ValueError
                    intel.packages.add((kind, pypi_name(name) if kind == "pypi" else name, pin))
    if not count or count != doc["known_bad_count"]:
        raise ValueError
    return intel


def _read(state):
    try:
        fd = os.open(state/FILE, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or not HEADER.size < info.st_size <= LIMIT + HEADER.size):
                raise ValueError
            data = stream.read(LIMIT + HEADER.size + 1)
        if len(data) != info.st_size:
            raise ValueError
        checked, signature = HEADER.unpack_from(data)
        raw = data[HEADER.size:]
        return decode(raw, signature, checked), signature, raw
    except INVALID:
        return None, None, None


def cached(state):
    # Aging indicators can still add a warning in offline reviews. They never
    # establish freshness or authorize keeping an online candidate.
    return _read(state)[0]


def _store(state, raw, signature, checked):
    fd, tmp = tempfile.mkstemp(dir=state)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(HEADER.pack(checked, signature))
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, state/FILE)
    finally:
        Path(tmp).unlink(missing_ok=True)


def refresh(state, fetch, force=False):
    """A failed refresh cannot replace the previous signed snapshot or advance its receipt."""
    try:
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(state/"ai-indicators.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            previous, prior_signature, prior = _read(state)
            if previous and not force and previous.delay(int(time.time())):
                return previous
            # Usually only the small detached signature needs to be fetched.
            meta = json.loads(fetch(FEED+".sig", 4096, origin=ORIGIN)[0], object_pairs_hook=unique)
            if meta["algorithm"] != "Ed25519" or meta["key_id"] != KEY:
                return None
            signature = base64.b64decode(meta["signature_b64"], validate=True)
            raw = prior if signature == prior_signature else fetch(FEED, LIMIT, origin=ORIGIN)[0]
            if hashlib.sha256(raw).hexdigest() != meta["sha256"]:
                return None
            checked = int(time.time())
            current = decode(raw, signature, checked)
            if current.expires <= checked or (previous and (
                    current.version < previous.version or current.generated < previous.generated
                    or (current.version == previous.version and raw != prior))):
                return None
            _store(state, raw, signature, checked)
            return current
    except INVALID:
        return None
