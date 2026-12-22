"""Classify a supported PreToolUse action. Never evaluate a proposed command."""
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import signal
import sys
from urllib.parse import unquote, urlsplit

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import ai_indicators
import assistant_config as config
import scanner
import skill_guard
import skill_preflight as sp

# Only these literal forms are eligible for an automatic public request. General
# shell syntax, private sources and bulk updates must be resolved by the user.
URL = re.compile(r"https?://[^\s'\"<>\x60|;&()]+", re.I)
REPO = re.compile(r"([A-Za-z0-9-]{1,39})/([A-Za-z0-9_-][A-Za-z0-9_.-]{0,99})")
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,128}")
INSTALL = re.compile(r"(?<![\w.-])skills(?:@[\w.-]+)?\s+(add|install|i|use|update|upgrade|sync)\b", re.I)
TRANSFER = re.compile(r"(?<![\w.-])(?:curl|wget|gh\s+(?:repo|api)|git\s+clone)\b", re.I)
GITHUB_CLONE = re.compile(
    rf"""(?:\bgh\s+repo\s+clone\s+['"]?|(?:\bssh://)?git@github\.com[:/])({REPO.pattern})(?=['"\s]|$)""",
    re.I)
MARKDOWN = (".md", ".markdown")
PROBE = "echo mac-scanner-check"


def candidate_kind(url):
    """Return document or package only for bounded, unambiguous public forms."""
    try:
        parts = sp.endpoint(url)
    except sp.Incomplete:
        return None
    if (parts.query or parts.fragment or parts.netloc != parts.hostname or "?" in url or "#" in url
            or len(url) > 1024 or not parts.path.startswith("/")):
        return None
    if parts.hostname in skill_guard.DIRECTORIES:
        try:
            return "package" if sp.check_source(url, listing=True) else None
        except sp.Incomplete:
            return None
    path = parts.path[1:].removesuffix("/").split("/")
    if (parts.hostname not in ("github.com","raw.githubusercontent.com") or
            not 2 <= len(path) <= 24 or not REPO.fullmatch("/".join(path[:2])) or
            any(p in (".","..") or not SEGMENT.fullmatch(p) for p in path)):
        return None
    if parts.hostname == "github.com":
        if len(path) == 2 or (len(path) >= 4 and path[2] == "tree"):
            return "package"
        if len(path) < 5 or path[2] != "blob":
            return None
    elif len(path) < 4:
        return None
    if path[-1].casefold() == "skill.md":
        return "package" if path[-1] == "SKILL.md" else None
    if path[-1].lower().endswith(MARKDOWN):
        return "document"
    return "package" if path[-1].lower().endswith((".zip", ".skill")) else None


def installer_url(args):
    """A single skills add request. Do not send options to a resolver."""
    if args and args[0] in ("npx","bunx","pnpx"):
        args = args[1:]
        if args and args[0] in ("-y","--yes"):
            args = args[1:]
    if (len(args) < 3 or not re.fullmatch(r"skills(?:@[\w.-]+)?", args[0])
            or args[1] not in ("add","install","i","use")):
        return None
    source, rest = args[2], args[3:]
    rest = [arg for arg in rest if arg not in ("-y","--yes","--global","-g")]
    if len(rest) >= 2 and rest[-2] in ("--agent","-a") and rest[-1] in ("claude-code","codex"):
        rest = rest[:-2]
    repo = source.removeprefix("https://github.com/").removesuffix(".git")
    if REPO.fullmatch(repo):
        source = repo
    if not rest and source.count("@")==1:
        target, name = source.split("@")
        if REPO.fullmatch(target) and SLUG.fullmatch(name):
            return "https://skills.sh/" + target + "/" + name
    if REPO.fullmatch(source):
        if not rest:
            return "https://github.com/" + source
        if len(rest)==2 and rest[0] in ("--skill","-s") and SLUG.fullmatch(rest[1]):
            return "https://skills.sh/" + source + "/" + rest[1]
    elif not rest and source.startswith("https://"):
        return source
    return None


def read_action(tool, text):
    """Return (installation, references, exact candidate), or ignore unrelated calls."""
    if tool == "WebFetch":
        return False, [text], text
    if tool != "Bash":
        return None
    # Quick rejection of ordinary local work. Never expand variables or run
    # shell/code to discover the target. Only simple literal commands can fetch.
    if re.match(r"^\s*(?:echo|printf|grep|rg|git (?:log|status|diff|commit))\s", text) and not any(
            c in text for c in "\n\r|&;<>$\x60"):
        return None
    install = INSTALL.search(text)
    transfer = TRANSFER.search(text)
    if not install and not transfer:
        return None
    refs = URL.findall(text)
    # SSH and GitHub CLI targets may be private. Match literal repository
    # names against local reports only. Never turn these into a public fetch.
    refs.extend("https://github.com/" + m[1] for m in GITHUB_CLONE.finditer(text))
    if install:
        token = text[install.end():].strip().split(None, 1)
        if token and REPO.fullmatch(token[0].strip("'\"")):
            refs.append("https://github.com/" + token[0].strip("'\""))
    exact = None
    if not any(c in text for c in "\n\r|&;<>()\\\x60$*?!{}[]\0"):
        try:
            args = shlex.split(text)
        except ValueError:
            args = []
        if install:
            exact = installer_url(args)
        elif args and len(refs)==1 and args[-1] == refs[0]:
            if args[0] in ("curl","wget") and all(re.fullmatch(r"-[fsSLOq]+",a) for a in args[1:-1]):
                exact = refs[0]
            if len(args)==3 and args[:2] == ["git","clone"]:
                exact = refs[0]
    skill_folder = re.search(r"/\.(?:claude|agents|codex)/skills(?:/|\s|$)",text)
    return bool(install or skill_folder), refs, exact


def source_status(refs, state):
    """Use local evidence before any refresh, DNS lookup or candidate request."""
    parts = []
    for url in refs:
        try:
            parts.append(urlsplit(url))
        except ValueError:
            continue
    hits = {skill_guard.source_code(p) for p in parts}
    if hits & skill_guard.BLOCK:
        return "blocked"
    if skill_guard.RELATED in hits:
        return "reported"
    repos = {skill_guard.repository(p) for p in parts}
    if repos - {None}:
        intel = ai_indicators.cached(state)
        if intel and not repos.isdisjoint(intel.repos):
            return "reported"
    return None


def inspect(tool, text, state):
    if tool == "Bash" and text.strip() == PROBE:
        return "test"
    if len(text) > 65536:
        return "incomplete"
    action = read_action(tool, text)
    if action is None:
        return "pass"
    install, references, url = action
    if url and url not in references:
        references.append(url)
    known = source_status(references, state)
    if known:
        return known
    def relevant(ref):
        try:
            parts = urlsplit(ref)
            path = unquote(parts.path).casefold()
            return (skill_guard.host(parts) in skill_guard.DIRECTORIES or path.endswith((*MARKDOWN,".skill"))
                    or ("skill" in path and (path.endswith(".zip") or skill_guard.host(parts) in skill_guard.GITHUB)))
        except ValueError:
            return True
    if not install and not any(relevant(ref) for ref in references):
        return "pass"
    kind = candidate_kind(url) if url else None
    if not kind or (install and kind != "package"):
        return "unverified"
    # The host is holding a pending action. Never auto-approve it, even when
    # the independent checked copy was clean. Do not leave a retained file.
    value = sp.preflight(url, state=state, require_package=kind=="package", fixed_source=True)
    verdict = value.get("verdict")
    if verdict == "blocked":
        return "blocked"
    if verdict == "review_required":
        if "indicators_unavailable" in value.get("reasons",[]):
            return "incomplete"
        if value.get("reasons") == ["confirm-skill-publisher"]:
            return "publisher"
        return "review"
    if verdict == "no_known_matches" and not value.get("reasons"):
        return "checked"
    return "incomplete"


def handle(host, tool, text, home, state):
    # A running session may have cached a hook after the user switched it off.
    # Require the original, unmodified user hook before any network operation.
    setting = config.status(home,host)[0]["state"]
    if setting in ("off","disabled","paused"):
        return "pass"
    if setting != "configured":
        return "incomplete"
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = os.open(state/"care.lock", os.O_RDONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return "busy"
        result = inspect(tool, text, state)
        if result in config.RESULTS:
            scanner.atomic(config.receipt(state, host), {"date":scanner.now(), "result":result})
        return result
    finally:
        os.close(lock)


def main():
    def stop(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGALRM, stop)
    signal.signal(signal.SIGTERM, stop)
    signal.alarm(100)
    result = "incomplete"
    try:
        event = json.loads(sys.stdin.buffer.read(1024 * 1024 + 1))
        result = handle(sys.argv[1], event["tool"], event["text"], Path.home(), scanner.APP_DATA)
    except (Exception, KeyboardInterrupt):
        # No tracebacks, source text, remote error messages or paths reach a model.
        pass
    finally:
        signal.alarm(0)
    print(result if result in config.RESULTS or result=="pass" else "incomplete")


if __name__ == "__main__":
    main()
