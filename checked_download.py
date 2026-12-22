"""An explicit two-step download. No public file exists while scanning or awaiting consent."""
from contextlib import ExitStack
import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import stat
import struct
import sys
import tempfile
import time
from urllib.parse import unquote
import uuid
import zipfile
import zlib

import ai_indicators
import scanner
import skill_guard
import skill_preflight as sp

LIMIT = 128 * 1024 * 1024
OFFER_SECONDS = 300
TYPES = sp.TEXT_FILES | {".zip", ".pdf", ".docx", ".xlsx", ".pptx", ".rtf", ".epub",
                        ".dmg", ".pkg", ".png", ".jpg", ".jpeg", ".heic", ".webp",
                        ".gif", ".mp3", ".mp4", ".mov", ".wav", ".m4a"}
ZIP_DOCUMENTS = {".docx", ".xlsx", ".pptx", ".epub"}
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
COPY_SIZE = 256 * 1024


def filename(path, media):
    name = unquote(path.rsplit("/",1)[-1], errors="strict")
    if (not re.fullmatch(r"[\w][\w ()+.,-]{0,156}\.[a-zA-Z0-9]{1,8}", name)
            or len(name.encode()) > 200 or Path(name).suffix.lower() not in TYPES
            or media in ("text/html", "application/xhtml+xml") or ".." in name):
        raise sp.Incomplete("unsupported_download")
    return name


def mark_quarantined(fd):
    # Darwin's fsetxattr takes position and options. Work only with the open
    # descriptor, and refuse publication unless the stored mark reads back.
    if sys.platform != "darwin":
        raise sp.Incomplete("quarantine_failed")
    name = b"com.apple.quarantine"
    value = f"0083;{int(time.time()):x};Mac Scanner;{str(uuid.uuid4()).upper()}".encode()
    api = ctypes.CDLL(None, use_errno=True)
    args = [ctypes.c_int,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint32,ctypes.c_int]
    api.fsetxattr.argtypes = api.fgetxattr.argtypes = args
    api.fgetxattr.restype = ctypes.c_ssize_t
    buf = ctypes.create_string_buffer(len(value)+1)
    if (api.fsetxattr(fd,name,value,len(value),0,0) != 0 or
            api.fgetxattr(fd,name,buf,len(buf),0,0) != len(value) or buf.value != value):
        raise sp.Incomplete("quarantine_failed")


def fingerprint(stream, output=None):
    stream.seek(0)
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(COPY_SIZE)
        if not chunk:
            break
        size += len(chunk)
        if size > LIMIT:
            raise sp.Incomplete("candidate_changed")
        digest.update(chunk)
        if output is not None:
            output.write(chunk)
    return digest.hexdigest()


def publish(source, digest, home, name):
    """Copy into a private directory, then add one exclusive link on the same volume."""
    if not name or filename(name,"") != name:
        raise sp.Incomplete("unsupported_download")
    with ExitStack() as cleanup:
        target = os.open(home/"Downloads", DIRECTORY)
        cleanup.callback(os.close,target)
        if os.fstat(target).st_uid != os.getuid():
            raise sp.Incomplete("save_unavailable")
        folder = ".MacScanner-" + uuid.uuid4().hex + ".download"
        os.mkdir(folder, 0o700, dir_fd=target)
        cleanup.callback(os.rmdir,folder,dir_fd=target)
        private = os.open(folder, DIRECTORY, dir_fd=target)
        cleanup.callback(os.close,private)
        fd = os.open("checked", os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=private)
        cleanup.callback(os.unlink,"checked",dir_fd=private)
        output = cleanup.enter_context(os.fdopen(fd, "w+b"))
        if fingerprint(source,output) != digest:
            raise sp.Incomplete("candidate_changed")
        output.flush()
        os.fsync(fd)
        if fingerprint(output) != digest:
            raise sp.Incomplete("candidate_changed")
        mark_quarantined(fd)
        info = os.fstat(fd)
        if (not os.path.samestat(info,os.stat("checked",dir_fd=private,follow_symlinks=False))
                or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o177
                or not os.path.samestat(os.fstat(target),os.stat(home/"Downloads",follow_symlinks=False))):
            raise sp.Incomplete("candidate_changed")
        try:
            os.link("checked",name,src_dir_fd=private,dst_dir_fd=target,follow_symlinks=False)
        except FileExistsError:
            raise sp.Incomplete("download_exists") from None


def await_decision(offer):
    # Only the native controller owns this private pipe. Web content may not
    # provide a path, substitute the digest or reuse a previous decision.
    end = time.monotonic()+OFFER_SECONDS
    print(json.dumps({"offer":offer}),flush=True)
    if not select.select([sys.stdin],[],[],OFFER_SECONDS)[0]:
        return "expired"
    answer = sys.stdin.buffer.readline(10)
    if time.monotonic() >= end:
        return "expired"
    return "save" if answer == b"save\n" else "discarded"


def inspect(file, path, state, url, hosts, progress):
    progress("Verifying signed AI package reports…")
    fresh = ai_indicators.refresh(state,sp.fetch)
    intel = fresh or ai_indicators.cached(state)
    sp.check_source(url, intel)
    received = hashlib.sha256()
    def write(chunk):
        received.update(chunk)
        file.write(chunk)
    progress("Downloading privately…")
    _, remote, media = sp.fetch(url,LIMIT,hosts=hosts,sink=write,intel=intel)
    known = skill_guard.file_code(received.digest())
    if known:
        return sp.SourceWarning(known).result()
    name = filename(remote,media)
    size = file.tell()
    if not 0 < size <= LIMIT:
        raise sp.Incomplete("unsupported_download")
    file.flush()
    digest = received.hexdigest()
    original = os.fstat(file.fileno())
    ext = Path(name).suffix.lower()
    signals = set()
    if intel:
        intel = intel.for_display()
        intel.check_origin(url,signals)
        if digest in intel.hashes:
            signals.add("reported-artifact")
    phases = {"updating":"Checking ClamAV definitions…", "loading":"Preparing ClamAV…",
              "scanning":"Scanning your download…"}
    def event(value):
        if value.get("phase") in phases:
            progress(phases[value["phase"]])
    progress("Waiting for the malware scanner…")
    report = scanner.run_scan("custom",[path],event,state_dir=state,preflight=True,wait=True)
    if report["detections"]:
        return {"verdict":"blocked", "reasons":["malware-signature"]}
    if (report["state"] != "finished" or report["checked"] != 1 or report["skipped"] or
            not (report.get("definitions") or {}).get("versions")):
        raise sp.Incomplete("malware_check_incomplete")
    if (not os.path.samestat(original, path.lstat()) or
            os.fstat(file.fileno()).st_ctime_ns != original.st_ctime_ns or fingerprint(file) != digest):
        raise sp.Incomplete("candidate_changed")
    archive = ext == ".zip" or media=="application/zip"
    if ext != ".zip" and os.pread(file.fileno(),4,0) == skill_guard.ZIP_HEADER:
        # Office documents and EPUBs use ZIP containers by design. Only
        # review those as skills if a manifest name is present in the bytes.
        if ext not in ZIP_DOCUMENTS:
            archive = True
            signals.add("archive-type-mismatch")
        elif size <= sp.LIMIT and b"skill.md" in os.pread(file.fileno(),size,0).lower():
            archive = True
            signals.add("archive-type-mismatch")
    if ext in sp.TEXT_FILES or archive:
        if size > sp.LIMIT:
            raise sp.Incomplete("large_ai_download")
        progress("Checking instructions and package contents…")
        rules = sp.current_rules(state)
        file.seek(0)
        data = file.read(sp.LIMIT+1)
        if archive or ext in (".md",".markdown"):
            _,_,hits = sp.inspect(data,name,media,rules,False,intel=intel)
            signals.update(hits)
        else:
            sp.check_text(data,rules,signals,name,intel=intel)
    if signals:
        return {"verdict":"blocked" if signals & skill_guard.BLOCK else "review_required",
                "reasons":sorted(signals), **(intel.package_details() if intel else {})}
    if not fresh or not fresh.delay(int(time.time())):
        raise sp.Incomplete("indicators_unavailable")
    return {"verdict":"ready", "name":name, "source":hosts[-1], "size":size, "sha256":digest,
            "validUntil":min(intel.expires, intel.checked+ai_indicators.INTERVAL)}


def run(url, state, home, progress, decide=await_decision):
    stage = "fetch_or_inspection_failed"
    try:
        sp.check_source(url)
        with tempfile.TemporaryDirectory(prefix="mac-scanner-check-") as temp:
            path = Path(temp).resolve()/"candidate"
            with path.open("x+b") as file:
                os.fchmod(file.fileno(),0o600)
                result = inspect(file,path,state,url,[],progress)
                if result["verdict"] != "ready":
                    return result
                # The only reference during the decision is the live descriptor.
                # Closing or killing the worker discards it, including on timeout.
                path.unlink()
                deadline = result.pop("validUntil")
                choice = decide(result)
                if choice != "save":
                    return {"verdict":"expired" if choice=="expired" else "discarded"}
                if int(time.time()) >= deadline:
                    raise sp.Incomplete("indicators_unavailable")
                stage = "save_unavailable"
                publish(file,result["sha256"],home,result["name"])
                return dict(result,verdict="saved")
    except sp.SourceWarning as exc:
        return exc.result()
    except sp.Incomplete as exc:
        return {"verdict":"incomplete", "reasons":[str(exc)]}
    except (OSError,ValueError,RuntimeError,http.client.HTTPException,EOFError,struct.error,
            OverflowError,zipfile.BadZipFile,zlib.error):
        return {"verdict":"incomplete", "reasons":[stage]}
