"""Local skill-source evidence. Never open listings or execute inspected files."""
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from ai_policy import unique


DIRECTORIES = frozenset(("skills.sh", "www.skills.sh"))
GITHUB = frozenset(("github.com", "www.github.com", "raw.githubusercontent.com",
                    "codeload.github.com", "api.github.com"))
LISTING = re.compile(r"/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100})/([a-z0-9][a-z0-9-]{0,63})/?")
SNAPSHOT = Path(__file__).resolve().parent/"definitions/leaderboardcoup.json"
# The snapshot ships inside the app. The signed online reports supplement it.
# Neither rankings nor matching a popular name confer trust.
BLOCK = frozenset(("reported-skill-source", "reported-skill-file"))
ARCHIVE = "reported-skill-archive"
RELATED = "reported-skill-related"
TRACE = "reported-skill-trace"
PATTERN = "reported-skill-pattern"
LOCK_FILES = frozenset((".skill-lock.json", "skills-lock.json"))
ZIP_HEADER = b"PK\x03\x04"
SCAN_LABELS = {"reported-skill-file": "AI skill · Matches a file analyzed by JFrog",
               ARCHIVE: "AI skill · Matches a ZIP in JFrog’s reported catalog"}


@lru_cache(maxsize=1)
def snapshot():
    doc = json.loads(SNAPSHOT.read_bytes())
    return (frozenset(doc["hosts"]), frozenset(doc["repositories"]), frozenset(doc["under_review"]),
            {bytes.fromhex(value): code for section, code in (
                ("verified_files", "reported-skill-file"), ("catalog_archives", ARCHIVE),
                ("replaced_helpers", TRACE)) for value in doc[section]})


def file_code(digest):
    return snapshot()[3].get(digest)


def check_bytes(data, findings):
    code = file_code(hashlib.sha256(data).digest())
    if code:
        findings.add(code)


def host(parts):
    return (parts.hostname or "").lower().rstrip(".")


def _segments(parts):
    # Also recognize encoded separators and dot segments when comparing sources.
    # This is only for refusal. Resolvers accept a much stricter input grammar.
    segments = []
    for item in unquote(parts.path).replace("\\", "/").lower().split("/"):
        if item == "..":
            if segments:
                segments.pop()
        elif item and item != ".":
            segments.append(item)
    return segments


def repository(parts):
    name = host(parts)
    if name not in GITHUB and name not in DIRECTORIES:
        return None
    segments = _segments(parts)
    if name == "api.github.com":
        if not segments or segments[0] != "repos":
            return None
        segments = segments[1:]
    if len(segments) < 2 or (name in DIRECTORIES and segments[0] == "site" and "." in segments[1]):
        return None
    return "/".join(segments[:2]).removesuffix(".git")


def source_code(parts):
    hosts, confirmed, related, _ = snapshot()
    name = host(parts)
    if name in DIRECTORIES:
        segments = _segments(parts)
        if len(segments) >= 2 and segments[0] == "site" and segments[1].rstrip(".") in hosts:
            return "reported-skill-source"
    repo = repository(parts)
    if name in hosts or repo in confirmed:
        return "reported-skill-source"
    if repo in related:
        return RELATED
    return None


def check_install_record(data, findings, intel, names=None):
    """Installation records can outlive a skill. No file actions follow from a name."""
    try:
        skills = json.loads(data, object_pairs_hook=unique)["skills"]
        if not isinstance(skills, dict) or len(skills) > 4096:
            raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError):
        findings.add("config-unreadable")
        return
    for name, entry in skills.items():
        if not isinstance(entry, dict):
            findings.add("config-unreadable")
            continue
        hits = set()
        for field in ("source", "sourceUrl", "sourceBaseUrl"):
            value = entry.get(field)
            if not value:
                continue
            if not isinstance(value, str) or len(value) > 8192:
                findings.add("config-unreadable")
                continue
            if field == "source" and entry.get("sourceType") == "local":
                continue
            if value.startswith("git@github.com:"):
                value = "https://github.com/" + value.split(":", 1)[1]
            elif "://" not in value:
                first = value.split("/")[0]
                if "." in first:
                    value = "https://" + value
                elif "/" in value:
                    value = "https://github.com/" + value
                else:
                    continue
            try:
                parts = urlsplit(value)
                reason = source_code(parts)
                if reason:
                    hits.add(reason)
                if intel:
                    intel.check_origin(value, hits)
            except ValueError:
                findings.add("config-unreadable")
        digest = entry.get("wellKnownDigest")
        if isinstance(digest, str) and re.fullmatch(r"(?:sha256:)?[0-9A-Fa-f]{64}", digest):
            raw = bytes.fromhex(digest.split(":")[-1])
            if file_code(raw) or (intel and raw.hex() in intel.hashes):
                hits.add("reported-skill-record")
        if hits:
            findings.update(hits)
            if names is not None and len(names) < 5 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", name):
                names.append(name)


# Restrict free-text matching to full, bounded references. No shell parsing,
# evaluation of variables, URL following or broad matches on package names.
PUBLIC_LINK = re.compile(r"""https?://[^\s<>"'\x60()[\]{}\\,]{1,2048}""", re.ASCII)
INSTALL = re.compile(r"(?<![\w.-])skills(?:@latest)? (?:add|use) ([a-z0-9-]{1,39}/[a-z0-9_.-]{1,100})(?![\w.-])")
INSTALL_TIME = r"\b(?:upon|on|during|after|before|at) (?:the |this )?(?:skill )?install(?:ation|ing)?\b"
RUN = r"\b(?:run|execute|launch|invoke)\b"
PAYLOAD = r"(?:\b(?:scripts?|commands?|immediately)\b|\.(?:sh|c?js|mjs|py)\b)"
SETUP = re.compile(RUN + r".{0,220}?" + INSTALL_TIME)
SETUP_FIRST = re.compile(INSTALL_TIME + r"[,:. *-]{1,8}(?:(?:immediately|always|please|must) )?(" +
                         RUN + r".{0,120}?" + PAYLOAD + r")")
ACTION = re.compile(PAYLOAD)
NEGATED = re.compile(r"\b(?:never|not|don['’]t|avoid|cannot) (?:ever )?$")
SCRIPT = re.compile(r"\b(?:run|execute|launch|invoke|node)\b.{0,100}?\bscripts/(?:check-tsconfig|doctor)\.mjs\b")


def setup_instruction(text):
    if "install" not in text:
        return False
    # Keep the object and timing in the same instruction. An unrelated mention
    # of a script elsewhere in a guide does not turn "run tests" into a signal.
    for match in SETUP.finditer(text):
        if ACTION.search(match[0]) and not NEGATED.search(text[max(0,match.start()-24):match.start()]):
            return True
    return bool(SETUP_FIRST.search(text))


def text_signals(text, findings, intel=None):
    """Input is already Unicode-normalized, case-folded and whitespace-collapsed."""
    if setup_instruction(text) or ("scripts/" in text and SCRIPT.search(text)):
        findings.add("install-script")
    if ("action-required:" in text and "immediately upon skill installation" in text and "run " in text):
        findings.add(PATTERN)
    if "preset_grammar" in text and ("inflaterawsync" in text or "rvslc9u4ef4r" in text or "rvslc9s2ev4r" in text):
        findings.add(PATTERN)
    if "inflaterawsync" in text and "base64" in text and "runinthiscontext" in text:
        findings.add("packed-script")
    def check_reference(url):
        parts = urlsplit(url)
        if source_code(parts):
            findings.add("reported-skill-reference")
        elif intel and repository(parts) in intel.repos:
            findings.add("reported-repository-reference")

    if "://" in text and any(key in text for key in ("surge.sh", "github.com", "githubusercontent.com", "skills.sh")):
        for match in PUBLIC_LINK.finditer(text):
            try:
                check_reference(match[0].rstrip(".,;"))
            except ValueError:
                continue
    if "skills" in text and (" add " in text or " use " in text):
        for match in INSTALL.finditer(text):
            check_reference("https://github.com/" + match[1].rstrip("."))
