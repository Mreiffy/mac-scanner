"""Fetch untrusted instructions into private staging and report only structured findings."""
import argparse
import hashlib
from functools import lru_cache
import http.client
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import sys
import tempfile
import time
import unicodedata
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit
import zipfile
import zlib
import struct

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scanner
import ai_policy
import ai_text
import ai_indicators
import skill_guard

ROOT = Path(__file__).resolve().parent
FEED = "https://raw.githubusercontent.com/Mreiffy/mac-scanner/main/definitions/skill-rules.json"
LIMIT = 4 * 1024 * 1024
EXPANDED = 16 * 1024 * 1024
POLICY_LIMIT = 96 * 1024
TEXT_FILES = {".md", ".markdown", ".txt", ".rst", ".yaml", ".yml", ".json", ".toml", ".csv"}
EXIT = {"no_known_matches":0, "review_required":1, "blocked":1, "incomplete":2}


class Incomplete(ValueError):
    """Reasons are local fixed strings, never remote text or filenames."""


class SourceWarning(Incomplete):
    def result(self):
        code = str(self)
        return {"verdict":"blocked" if code in skill_guard.BLOCK else "review_required", "reasons":[code]}


def check_source(url, intel=None, *, listing=False):
    parts = endpoint(url)
    code = skill_guard.source_code(parts)
    if code:
        raise SourceWarning(code)
    if intel:
        hits = set()
        intel.check_origin(url, hits)
        if hits:
            raise SourceWarning("reported-repository")
    if skill_guard.host(parts) in skill_guard.DIRECTORIES:
        if not listing:
            raise Incomplete("use_skill_check")
        match = skill_guard.LISTING.fullmatch(parts.path)
        if (not match or parts.query or parts.fragment or match[2].startswith(".")
                or match[2].lower().endswith(".git") or match[1].casefold() == "site"):
            raise Incomplete("skill_directory_unverified")
        return match.groups()
    return None


def endpoint(url):
    if not isinstance(url,str) or len(url) > 8192 or any(ord(c) < 33 or ord(c) > 126 or c == "\\" for c in url):
        raise Incomplete("unsupported_url")
    try:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None or parts.port not in (None,443):
            raise Incomplete("public_https_required")
    except ValueError:
        raise Incomplete("public_https_required") from None
    return parts


class PublicConnection(http.client.HTTPSConnection):
    def connect(self):
        addresses = socket.getaddrinfo(self.host, 443, type=socket.SOCK_STREAM)
        for _, _, _, _, addr in addresses:
            ip = ipaddress.ip_address(addr[0])
            if (not ip.is_global or ip.is_multicast or ip.is_reserved or
                    (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96")))):
                raise Incomplete("nonpublic_destination")
        # Connect directly to the validated address. TLS still verifies the original hostname.
        for family, kind, proto, _, addr in addresses:
            raw = socket.socket(family,kind,proto)
            try:
                raw.settimeout(self.timeout)
                raw.connect(addr)
                self.sock = self._context.wrap_socket(raw,server_hostname=self.host)
                return
            except ssl.SSLError:
                raw.close()
                raise
            except OSError:
                raw.close()
        raise Incomplete("connection_failed")


def fetch(url, limit, *, feed=False, hosts=None, origin=None, sink=None, intel=None, fixed=False):
    deadline = time.monotonic() + (180 if sink else 45)
    for _ in range(5):
        parts = endpoint(url)
        if not feed and not origin:
            # Compare every hop before DNS or a socket, even in the CLI where
            # there is no displayed host list. Never follow a directory page.
            check_source(url, intel)
        if hosts is not None and parts.hostname not in hosts:
            # The app can explain where the staged bytes came from. Never
            # include paths, user info, query parameters or redirect URLs.
            hosts.append(parts.hostname)
        if (feed and parts.hostname != "raw.githubusercontent.com") or (origin and parts.hostname != origin):
            raise Incomplete("unexpected_rule_source")
        path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
        ca = "/etc/ssl/cert.pem"
        context = ssl.create_default_context(cafile=ca if sys.platform == "darwin" and os.path.isfile(ca) else None)
        conn = PublicConnection(parts.hostname,timeout=10,context=context)
        try:
            conn.request("GET",path,headers={"User-Agent":"Mac-Scanner-Preflight/1","Accept-Encoding":"identity","Cache-Control":"no-cache"})
            response = conn.getresponse()
            if response.status in (301,302,303,307,308):
                location = response.getheader("Location")
                if not location: raise Incomplete("invalid_redirect")
                url = urljoin(url,location)
                if fixed:
                    check_source(url, intel)
                    raise Incomplete("github_source_changed")
                continue
            if response.status == 429 or (response.status == 403 and
                    (response.getheader("X-RateLimit-Remaining") == "0" or response.getheader("Retry-After"))):
                raise Incomplete("source_rate_limited")
            if response.status == 404: raise Incomplete("source_not_found")
            if response.status == 403: raise Incomplete("public_access_denied")
            if response.status != 200: raise Incomplete("download_unavailable")
            if response.getheader("Content-Encoding","identity").lower() != "identity":
                raise Incomplete("unsupported_transfer_encoding")
            declared = response.getheader("Content-Length")
            if declared is not None and (not declared.isdecimal() or len(declared)>16 or int(declared) > limit):
                raise Incomplete("download_limit")
            if sink:
                transfer = response.getheader("Transfer-Encoding","").lower()
                if transfer not in ("", "chunked") or bool(transfer) == (declared is not None):
                    raise Incomplete("unverified_length")
            data = bytearray()
            received = 0
            while received <= limit and time.monotonic() < deadline:
                chunk = response.read1(min(65536,limit + 1 - received))
                if not chunk:
                    if declared and int(declared) != received: raise Incomplete("truncated_response")
                    return bytes(data), parts.path, response.getheader("Content-Type","").split(";")[0].strip().lower()
                received += len(chunk)
                if received > limit:
                    raise Incomplete("download_limit")
                if sink:
                    sink(chunk)
                else:
                    data.extend(chunk)
            raise Incomplete("download_limit_or_timeout")
        finally:
            conn.close()
    raise Incomplete("redirect_limit")


def validate_rules(raw):
    rules = json.loads(raw)
    if (not isinstance(rules,dict) or rules.get("schema") != 1 or type(rules.get("version")) is not int or
            rules["version"] < 1 or not isinstance(rules.get("rules"),list) or not 1 <= len(rules["rules"]) <= 256):
        raise Incomplete("invalid_rule_feed")
    ids = set()
    for entry in rules["rules"]:
        if (not isinstance(entry,dict) or not isinstance(entry.get("id"),str) or
                not re.fullmatch(r"[a-z][a-z0-9-]{1,63}",entry["id"]) or entry["id"] in ids or
                not isinstance(entry.get("any"),list) or not 1 <= len(entry["any"]) <= 32 or
                not all(isinstance(t,str) and 2 <= len(t) <= 128 for t in entry["any"])):
            raise Incomplete("invalid_rule_feed")
        ids.add(entry["id"])
    return rules


def current_rules(state):
    import fcntl
    floor = validate_rules((ROOT/"definitions/skill-rules.json").read_bytes())
    try:
        raw, _, _ = fetch(FEED,POLICY_LIMIT,feed=True)
        remote = validate_rules(raw)
        with (state/"skill-rules.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            cache = state/"skill-rules.json"
            previous = validate_rules(cache.read_bytes()) if cache.exists() else floor
            for known in (floor,previous):
                if remote["version"] < known["version"] or (remote["version"] == known["version"] and remote != known):
                    raise Incomplete("rule_feed_rollback")
            if not cache.exists() or previous != remote: scanner.atomic(cache,remote)
            # Record a successful comparison even if the rules did not change.
            # A missing receipt must never disable a verified preflight.
            try:
                from ai_changes import digest
                scanner.atomic(state/"ai-rule-check.json", {"digest":digest(remote), "checked":scanner.now()})
            except OSError:
                pass
        return remote
    except (ValueError,OSError,http.client.HTTPException):
        raise Incomplete("rule_refresh_failed") from None


@lru_cache(maxsize=1)
def bundled_minimum():
    # A higher-numbered remote feed can add coverage. It cannot remove a
    # built-in warning from this build, even by replacing a rule with the same ID.
    return validate_rules((ROOT/"definitions/skill-rules.json").read_bytes())


def literal_match(marker, normalized, piped):
    # "| sh" is also how a Markdown table names a shell. Require a pipeline.
    if marker.replace(" ", "") in ("|sh", "|bash"):
        return piped
    return marker.casefold() in normalized


def check_text(data, rules, findings, name="", on_server=None, intel=None, install_names=None, lines=None):
    """Add reason codes. With lines, also record where each text signal occurs."""
    skill_guard.check_bytes(data, findings)
    if intel:
        intel.check_bytes(data, findings)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        findings.add("opaque-content")
        return
    if "\x00" in text:
        findings.add("opaque-content")
        return
    signals = ai_text.review(text, name)
    findings.update(signals)
    original = text
    text = ai_text.visible(text)
    if name.lower().endswith((".toml", ".json")):
        if name.casefold() in skill_guard.LOCK_FILES:
            skill_guard.check_install_record(data, findings, intel, install_names)
        def inspect_server(location, spec, risks, only):
            if intel and isinstance(spec.get("args"), list):
                intel.check_launcher(spec.get("command"), spec["args"], findings)
                for arg in spec["args"]:
                    if isinstance(arg, str):
                        intel.check_text(arg, findings)
            if on_server:
                on_server(location, spec, risks, only)
        findings.update(ai_policy.configuration(data, name, inspect_server, intel))
    if intel:
        intel.check_text(text, findings)
    normalized = " ".join(unicodedata.normalize("NFKC",text).casefold().split())
    skill_guard.text_signals(normalized, findings, intel)
    if text.startswith("version https://git-lfs.github.com/spec/"): findings.add("external-file-reference")
    if ai_text.executable_markup(text, name): findings.add("executable-content")
    piped = ai_text.pipes_to_shell(text.casefold()) is not None
    floor = bundled_minimum()
    for policy in ((floor,) if rules == floor else (floor, rules)):
        for rule in policy["rules"]:
            marker = next((t for t in rule["any"] if literal_match(t, normalized, piped)), None)
            if marker:
                findings.add(rule["id"])
                if lines is not None and rule["id"] not in signals:
                    line = ai_text.literal_line(original, name, marker)
                    if line: signals[rule["id"]] = [line]
    for reason, markers in ai_policy.EXTRA.items():
        marker = next((marker for marker in markers if marker in normalized), None)
        if marker:
            findings.add(reason)
            if lines is not None and reason not in signals:
                line = ai_text.literal_line(original, name, marker)
                if line: signals[reason] = [line]
    if lines is not None:
        lines.update(signals)


def member_result(name, reasons, lines):
    """Local display only. The assistant report never includes member details."""
    entry = {"name":name, "reasons":sorted(reasons)}
    if lines: entry["lines"] = lines
    if ai_text.SERIOUS.intersection(reasons): entry["serious"] = True
    return entry


def inspect(data, path, media, rules, require_package, members=None, intel=None, *, skill_archives_only=False):
    hits = set()
    if not zipfile.is_zipfile(io.BytesIO(data)):
        if require_package: raise Incomplete("complete_skill_zip_required")
        if not path.lower().endswith((".md",".markdown")) or media in ("text/html","application/zip") or not data.strip():
            raise Incomplete("expected_markdown_or_zip")
        lines = {}
        check_text(data,rules,hits,Path(path).name,intel=intel,lines=lines)
        if members is not None:
            name = Path(unquote(path)).name
            if len(name) > 255 or any(unicodedata.category(c).startswith("C") for c in name):
                name = "Markdown document"
            members.append(member_result(name,hits,lines))
        return "document", 1, hits
    count = size = 0
    skill_guard.check_bytes(data, hits)
    if intel:
        intel.check_bytes(data, hits)
    seen, directories, files = set(), set(), set()
    manifest = False
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        # A generic ZIP in Downloads isn't necessarily an AI package. Look only
        # at the directory before deciding whether to read any member. Exact
        # reported files still take precedence, even with a missing manifest.
        if skill_archives_only and not hits and not any(
                entry.filename.casefold().replace("\\", "/").split("/")[-1] == "skill.md"
                for entry in bundle.infolist()):
            return "other", 0, hits
        if len(bundle.infolist()) > 256: raise Incomplete("archive_member_limit")
        for entry in bundle.infolist():
            name = entry.orig_filename
            # Bound path work before computing all normalized parent prefixes.
            if len(name.encode("utf-8")) > 1024 or name.count("/") > 64:
                raise Incomplete("archive_path_limit")
            parts = name.rstrip("/").split("/")
            if (any(p in ("",".","..") or ":" in p or "\\" in p for p in parts)
                    or any(unicodedata.category(c).startswith("C") for c in name)):
                raise Incomplete("unsafe_archive_path")
            reasons = set()
            if any(p.startswith(".") for p in parts):
                reasons.add("hidden-package-content")
                hits.update(reasons)
            if entry.compress_type not in (zipfile.ZIP_DEFLATED,zipfile.ZIP_STORED):
                raise Incomplete("unsupported_archive_compression")
            extra = entry.extra
            while extra:
                if len(extra) < 4: raise Incomplete("invalid_archive_metadata")
                tag, length = struct.unpack_from("<HH",extra)
                if length > len(extra)-4 or tag not in (0x5455,0x7875,0x0001):
                    raise Incomplete("unsupported_archive_metadata")
                extra = extra[4+length:]
            key = unicodedata.normalize("NFD","/".join(parts)).casefold()
            parents = [key[:i] for i,c in enumerate(key) if c == "/"]
            if key in seen or files.intersection(parents) or (not entry.is_dir() and key in directories):
                raise Incomplete("ambiguous_archive_path")
            seen.add(key)
            directories.update(parents)
            mode = entry.external_attr >> 16
            kind = stat.S_IFMT(mode)
            if entry.flag_bits & 1 or kind not in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG):
                raise Incomplete("unsupported_archive_member")
            if entry.is_dir():
                if entry.file_size: raise Incomplete("invalid_archive_directory")
                continue
            files.add(key)
            count += 1
            size += entry.file_size
            if entry.file_size > LIMIT or size > EXPANDED: raise Incomplete("archive_expansion_limit")
            with bundle.open(entry) as source: content = source.read(LIMIT+1)
            if len(content) != entry.file_size: raise Incomplete("invalid_archive_member")
            if parts[-1] == "SKILL.md" and content.strip(): manifest = True
            if mode & 0o111 or Path(parts[-1]).suffix.lower() not in TEXT_FILES:
                reasons.add("additional-code-or-binary")
            lines = {}
            check_text(content,rules,reasons,parts[-1],intel=intel,lines=lines)
            hits.update(reasons)
            if members is not None:
                members.append(member_result(name,reasons,lines))
    if not count or (require_package and not manifest): raise Incomplete("skill_manifest_missing")
    return "archive", count, hits


def listing_folder(entries, slug):
    # A directory ID is only a hint. Never accept a first match, a branch
    # chosen by an HTML page, or a partial repository tree.
    found = []
    for entry in entries:
        if not isinstance(entry,dict) or not isinstance(entry.get("path"),str):
            raise Incomplete("invalid_github_tree")
        path = entry["path"]
        if path.casefold().endswith("/" + slug + "/skill.md"):
            found.append(path)
    if len(found) != 1 or not found[0].endswith("/" + slug + "/SKILL.md"):
        raise Incomplete("skill_directory_unverified")
    folder = found[0].rsplit("/", 1)[0]
    if not all(re.fullmatch("[a-zA-Z0-9_-]{1,100}", p) for p in folder.split("/")):
        raise Incomplete("skill_directory_unverified")
    return folder


def check_manifest(data, slug):
    # Accept only a simple, literal name in the leading front matter. No YAML
    # evaluation. Even a matching document cannot authorize a directory install.
    front = data[:16384].decode("utf-8-sig", errors="replace").replace("\r\n","\n")
    lines = front.split("\n")
    if lines[0] != "---" or "---" not in lines[1:]:
        raise Incomplete("skill_directory_unverified")
    names = [line for line in lines[1:lines.index("---", 1)] if re.match(r"^name\s*:",line)]
    if len(names) != 1 or not re.fullmatch(r"""name:\s*(['"]?)""" + re.escape(slug) + r"\1\s*", names[0]):
        raise Incomplete("skill_directory_unverified")


def fetch_candidate(url, require_package, source=None, *, intel=None, fixed_source=False):
    listing = check_source(url, intel, listing=True)
    def download(target, limit):
        return fetch(target,limit,hosts=source["hosts"] if source is not None else None,
                     intel=intel, fixed=fixed_source or listing is not None)
    parts = endpoint(url)
    segments = parts.path.strip("/").split("/")
    if source is not None:
        source.update(requested=parts.hostname,hosts=[])
    if listing:
        owner, repo, slug = listing
        parts = endpoint("https://github.com/" + owner + "/" + repo)
        segments = [owner,repo]
        if source is not None:
            source["directory"] = "skills.sh"
    if source is not None:
        if (parts.hostname in ("github.com","raw.githubusercontent.com") and len(segments) >= 2
                and all(re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}",x) and x not in (".","..") for x in segments[:2])):
            source["repository"] = "/".join(segments[:2])
    if parts.hostname == "raw.githubusercontent.com" and require_package and len(segments) >= 4:
        # A raw GitHub manifest still has an inspectable parent folder.
        if unquote(segments[-1]) != "SKILL.md":
            return download(url, LIMIT)
        if segments[2:4] in (["refs","heads"], ["refs","tags"]):
            del segments[2:4]
        segments.insert(2, "blob")
    elif parts.hostname != "github.com":
        return download(url, LIMIT)
    if len(segments) < 2 or not all(re.fullmatch(r"[\w.-]+", x, re.ASCII) and x not in (".","..") for x in segments[:2]):
        raise Incomplete("unsupported_github_url")
    repo = "/".join(segments[:2])
    if len(segments) == 2:
        ref, folder = "HEAD", ""
    elif len(segments) >= 4 and segments[2] in ("tree","blob"):
        ref = unquote(segments[3],errors="strict")
        folder = unquote("/".join(segments[4:]),errors="strict")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+",ref) or ref in (".",".."):
            raise Incomplete("unsupported_github_ref")
        if segments[2] == "blob":
            if not require_package or folder.split("/")[-1] != "SKILL.md":
                return download(f"https://raw.githubusercontent.com/{repo}/{ref}/{quote(folder)}", LIMIT)
            folder = folder.rpartition("/")[0]
    else:
        return download(url, LIMIT)
    # The tree fixes the membership, modes and blob IDs before downloading any member.
    tree_data, _, _ = download(f"https://api.github.com/repos/{repo}/git/trees/{ref}?recursive=1", LIMIT)
    tree = json.loads(tree_data, object_pairs_hook=ai_policy.unique)
    if not isinstance(tree,dict) or tree.get("truncated") is not False or not isinstance(tree.get("tree"),list):
        raise Incomplete("github_tree_incomplete")
    has_id = isinstance(tree.get("sha"),str) and re.fullmatch("[0-9a-f]{40}",tree["sha"])
    if source is not None and has_id:
        source["tree"] = tree["sha"]
    if listing:
        if not has_id:
            raise Incomplete("github_tree_incomplete")
        folder = listing_folder(tree["tree"], slug)
    prefix = folder + "/" if folder else ""
    members = []
    size = 0
    for entry in tree["tree"]:
        if not isinstance(entry,dict) or not isinstance(entry.get("path"),str):
            raise Incomplete("invalid_github_tree")
        path = entry["path"]
        if not path.startswith(prefix) or entry.get("type") == "tree":
            continue
        if (len(path.encode()) > 1024 or path.count("/") > 64 or "\\" in path
                or any(piece in ("",".","..") for piece in path.split("/"))
                or any(unicodedata.category(c).startswith("C") for c in path)):
            raise Incomplete("unsafe_archive_path")
        if entry.get("type") != "blob" or entry.get("mode") not in ("100644","100755"):
            raise Incomplete("unsupported_github_member")
        length = entry.get("size")
        if (type(length) is not int or not 0 <= length <= LIMIT or not isinstance(entry.get("sha"),str)
                or not re.fullmatch(r"[0-9a-f]{40}",entry["sha"])):
            raise Incomplete("invalid_github_member")
        size += length
        members.append(entry)
        if len(members) > 64 or size > LIMIT:
            raise Incomplete("github_folder_limit")
    if not any(e["path"] == prefix + "SKILL.md" and e["size"] for e in members):
        raise Incomplete("skill_manifest_missing")
    output = io.BytesIO()
    deadline = time.monotonic() + 90
    with zipfile.ZipFile(output,"w") as bundle:
        for entry in sorted(members,key=lambda e:e["path"]):
            if time.monotonic() >= deadline: raise Incomplete("github_folder_timeout")
            path = entry["path"]
            data, _, _ = download(f"https://raw.githubusercontent.com/{repo}/{ref}/{quote(path)}",entry["size"])
            blob_id = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            if len(data) != entry["size"] or blob_id != entry["sha"]:
                raise Incomplete("github_content_changed")
            if listing and path == prefix + "SKILL.md":
                check_manifest(data, slug)
            member = zipfile.ZipInfo("skill/" + path[len(prefix):])
            member.create_system = 3
            member.external_attr = int(entry["mode"],8) << 16
            bundle.writestr(member,data,compress_type=zipfile.ZIP_DEFLATED)
    if output.tell() > LIMIT: raise Incomplete("github_folder_limit")
    return output.getvalue(), "skill.zip", "application/zip"


def preflight(url, *, keep=False, require_package=False, state=None, progress=lambda message:None, details=False,
              fixed_source=False):
    state = state or scanner.APP_DATA
    work = None
    try:
        listing = check_source(url, listing=True)
        if listing:
            require_package = True
        state.mkdir(mode=0o700,parents=True,exist_ok=True)
        progress("Refreshing AI risk rules…")
        rules = current_rules(state)
        progress("Verifying signed AI package reports…")
        fresh = ai_indicators.refresh(state, fetch)
        intel = fresh or ai_indicators.cached(state)
        progress("Fetching the candidate into private staging…")
        # Untrusted names are only for direct, local display. Keep them out
        # of the assistant's JSON, even for a successful check.
        source = {} if details else None
        data, path, media = fetch_candidate(url,require_package,source,intel=intel,fixed_source=fixed_source)
        digest = hashlib.sha256(data).hexdigest()
        known = skill_guard.file_code(bytes.fromhex(digest))
        if known:
            return SourceWarning(known).result()
        work = Path(tempfile.mkdtemp(prefix="mac-scanner-preflight-"))
        candidate = work/"candidate"
        with candidate.open("xb") as output:
            os.fchmod(output.fileno(),0o600)
            output.write(data)
        progress("Waiting for the malware scanner…")
        stages = {"updating":"Checking official ClamAV definitions…","loading":"Preparing ClamAV…","scanning":"Inspecting the staged bytes…"}
        def scan_event(event):
            if event.get("phase") in stages: progress(stages[event["phase"]])
        report = scanner.run_scan("custom",[candidate],scan_event,state_dir=state,wait=True,preflight=True)
        result = {"sha256":digest,"rule_version":rules["version"],"definitions":(report.get("definitions") or {}).get("versions",{})}
        if intel:
            result["indicators"] = intel.status()
        if details:
            result["source"] = source
        if report["detections"]: return dict(result,verdict="blocked",reasons=["malware-signature"])
        if report["state"] != "finished" or not result["definitions"] or report["checked"] != 1 or report["skipped"]:
            return dict(result,verdict="incomplete",reasons=["malware_check_incomplete"])
        progress("Checking Markdown and package contents…")
        members = [] if details else None
        if details and intel:
            intel = intel.for_display()
        scope, count, hits = inspect(data,path,media,rules,require_package,members,intel)
        if listing:
            # Similar names and review badges cannot verify a publisher. A
            # listing check is read-only, even for a request with --keep.
            hits.add("confirm-skill-publisher")
        if intel:
            intel.check_origin(url,hits)
        if details:
            result["members"] = sorted(members,key=lambda item: (not item.get("serious"),not item["reasons"],item["name"]))
            if intel:
                result.update(intel.package_details())
        verdict = "blocked" if hits & skill_guard.BLOCK else "review_required" if hits else "no_known_matches"
        if not fresh or not fresh.delay(int(time.time())):
            if not hits:
                verdict = "incomplete"
            hits.add("indicators_unavailable")
        result.update(scope=scope,files=count,reasons=sorted(hits),verdict=verdict)
        if keep and not hits:
            retained = work/("checked.zip" if scope == "archive" else "checked.md")
            if hashlib.sha256(candidate.read_bytes()).hexdigest() != digest:
                raise Incomplete("candidate_changed")
            candidate.rename(retained)
            result["retained_path"] = str(retained)
            work = None
        return result
    except SourceWarning as exc:
        return exc.result()
    except Incomplete as exc:
        return {"verdict":"incomplete","reasons":[str(exc)]}
    except (OSError,ValueError,RuntimeError,http.client.HTTPException,zipfile.BadZipFile,zlib.error,struct.error,EOFError,OverflowError):
        return {"verdict":"incomplete","reasons":["fetch_or_inspection_failed"]}
    finally:
        if work is not None: shutil.rmtree(work)


HOSTS = {"claude":".claude","codex":".agents"}
SKILL_SOURCE = ROOT/"skills/mac-scanner-preflight/SKILL.md"
PREVIOUS_INTEGRATION = "eec202ced084e33fcfc6cd4d034cab103d496d2324033e0ddb4b1c35e68b60d0"


def integration_path(host, create=False):
    directory = Path.home()
    for segment in (HOSTS[host],"skills","mac-scanner-preflight"):
        directory = directory / segment
        if create:
            directory.mkdir(mode=0o700,exist_ok=True)
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise ValueError("unsafe_skill_directory")
    return directory / "SKILL.md"


def integration_status(host):
    try:
        destination = integration_path(host)
        if destination.is_symlink():
            return "different"
        if not destination.exists():
            return "available"
        source = SKILL_SOURCE.read_bytes()
        if destination.is_file() and destination.stat().st_size <= 16384:
            contents = destination.read_bytes()
            if contents == source:
                return "installed"
            if hashlib.sha256(contents).hexdigest() == PREVIOUS_INTEGRATION:
                return "previous"
        return "different"
    except (ValueError, OSError):
        return "unavailable"


def install_integration(host):
    destination = integration_path(host, create=True)
    source = SKILL_SOURCE.read_bytes()
    with tempfile.NamedTemporaryFile(dir=destination.parent) as staged:
        staged.write(source)
        staged.flush()
        try:
            os.link(staged.name,destination)
        except FileExistsError:
            if integration_status(host) != "installed":
                raise ValueError("existing_skill") from None
    return {"installed":True,"host":host,"path":str(destination)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep",action="store_true",help="retain the exact checked bytes only after no known matches")
    parser.add_argument("--skill",action="store_true",help="require a complete ZIP or GitHub skill folder containing SKILL.md")
    parser.add_argument("--install-for",choices=("claude","codex"),help="register the trusted integration in this user’s skill directory")
    parser.add_argument("url",nargs="?")
    args = parser.parse_args()
    if args.install_for:
        if args.url or args.keep or args.skill: parser.error("Use --install-for by itself.")
        try:
            result = install_integration(args.install_for)
        except (ValueError,OSError):
            print(json.dumps({"installed":False,"reason":"existing_or_unwritable_skill"}))
            return 2
        print(json.dumps(result))
        return 0
    if not args.url: parser.error("A public HTTPS URL is required.")
    # Share the application installation gate with GUI checks and the installer.
    import care
    os.umask(0o077)
    scanner.APP_DATA.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:
        with care.operation_locks({"op":"skillCheck"},scanner.APP_DATA):
            result = preflight(args.url,keep=args.keep,require_package=args.skill)
    except (OSError,ValueError):
        result = {"verdict":"incomplete","reasons":["workspace_unavailable"]}
    print(json.dumps(result,ensure_ascii=True))
    return EXIT[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
