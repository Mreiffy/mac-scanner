"""Local inventory and guarded file actions used by the Mac care window."""
from contextlib import ExitStack, contextmanager, suppress
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import plistlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scanner import APP_DATA, atomic, now

HOME = Path.home()
LIMIT = 120
MIB = 1024 ** 2
DAY = 86400
PACKAGES = (".app", ".bundle", ".framework", ".photoslibrary", ".photolibrary", ".musiclibrary", ".library",
            ".pages", ".numbers", ".key", ".rtfd", ".pkg", ".sparsebundle")
TOOLS = Path(__file__).resolve().parent.parent / "MacOS" / "CareHelper"
GROUPS = ("cleanup", "large", "old", "duplicates", "apps", "cloud", "leftovers", "similar")
BATCH = ("junk", "duplicate", "space")


def read(path):
    return json.loads(path.read_bytes())


def identity(s):
    return [str(n) for n in (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)]


def folder_id(path):
    s = path.stat()
    return [str(s.st_dev), str(s.st_ino)]


def record(path, s, kind, reason, **extra):
    return {"id": str(uuid.uuid4()), "kind": kind, "path": str(path), "name": path.name,
            "identity": identity(s), "parent": folder_id(path.parent), "bytes": s.st_size,
            "reason": reason, **extra}


def current(item):
    if not item.get("identity") or not item.get("parent"):
        raise ValueError("Rescan this file to enable safe actions.")
    path = Path(item["path"])
    if identity(path.lstat()) != item.get("identity") or folder_id(path.parent) != item.get("parent"):
        raise ValueError("This item changed since the review. Run a new scan or review.")
    return path


def protected(path):
    real = path.resolve()
    return (real == APP_DATA.resolve() or APP_DATA.resolve() in real.parents or
            any(str(real) == part or str(real).startswith(part + "/")
                for part in ("/System", "/bin", "/sbin", "/usr", "/private/etc", "/Library/Apple")))


def digest(item):
    p = current(item)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if identity(os.fstat(fd)) != item["identity"] or not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("The file changed during review.")
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(MIB), b""):
            h.update(chunk)
        if identity(os.fstat(fd)) != item["identity"]:
            raise ValueError("The file changed during review.")
        return h.hexdigest()


def resource_fork(path):
    """Return the size of the macOS resource fork, or zero on a forkless file."""
    if sys.platform != "darwin":
        return 0
    try:
        return (path / "..namedfork/rsrc").stat().st_size
    except FileNotFoundError:
        return 0
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.ENOTDIR):
            return 0
        raise


def duplicate_digest(item):
    p = current(item)
    if resource_fork(p):
        raise ValueError("This file has a resource fork and needs individual review.")
    return digest(item)


def resource_checksum(path):
    if not resource_fork(path):
        return None
    h = hashlib.sha256()
    with (path / "..namedfork/rsrc").open("rb") as fork:
        for chunk in iter(lambda: fork.read(MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def eligible_app(path):
    return (path.parent in (Path("/Applications"), HOME / "Applications") and path.suffix.lower() == ".app"
            and not path.is_symlink() and path.is_dir() and not protected(path))


def protected_bundle(identifier):
    return (not isinstance(identifier, str) or identifier.lower().startswith("com.apple.")
            or identifier.lower() == "io.github.mreiffy.mac-file-scanner")


def app_info(path):
    source = path / "Contents/Info.plist"
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 8 * MIB:
            raise ValueError("Unreadable application metadata.")
        info = plistlib.load(f)
    bid = info.get("CFBundleIdentifier") if isinstance(info, dict) else None
    if not isinstance(bid, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", bid):
        raise ValueError("Invalid application identifier.")
    return info


def walk_files(base, warnings):
    if not base.is_dir() or base.is_symlink():
        return
    def error(exc):
        warnings["inaccessible"] += 1
    for parent, dirs, names in os.walk(base, followlinks=False, onerror=error):
        here = Path(parent)
        keep_dirs = []
        for name in dirs:
            if name.startswith(".") or name.lower().endswith(PACKAGES):
                continue
            try:
                entry = (here / name).lstat()
                if stat.S_ISDIR(entry.st_mode) and not getattr(entry, "st_flags", 0) & 0x40000000:
                    keep_dirs.append(name)
            except OSError:
                warnings["inaccessible"] += 1
        dirs[:] = keep_dirs
        for name in names:
            if name.startswith("."):
                continue
            p = here / name
            try:
                s = p.lstat()
                if stat.S_ISREG(s.st_mode):
                    yield p, s
            except OSError:
                warnings["inaccessible"] += 1


def keep(items, item):
    items.append(item)
    if len(items) > LIMIT * 2:
        items.sort(key=lambda r: -r["bytes"])
        del items[LIMIT:]


def inventory(state, progress=lambda message: None):
    groups = {g: [] for g in GROUPS}
    warnings = {"inaccessible": 0, "comparison_limit": False}
    photo_candidates = []
    usage = {}
    sizes = {}
    seen_hardlinks = set()
    files_seen = 0
    timestamp = time.time()
    # Bound hashing work. Range and truncation are shown in the review.
    hash_files = hash_bytes = 0
    for name in ("Downloads", "Desktop", "Documents", "Movies", "Music", "Pictures"):
        progress("Reviewing " + name + " for storage use")
        for p, s in walk_files(HOME / name, warnings):
            if getattr(s, "st_flags", 0) & 0x40000000:  # SF_DATALESS: skip cloud placeholders
                continue
            if s.st_nlink > 1:
                token = (s.st_dev, s.st_ino)
                if token in seen_hardlinks:
                    continue
                seen_hardlinks.add(token)
            files_seen += 1
            usage[name] = usage.get(name,0) + s.st_size
            try:
                item = record(p, s, "file", "")
            except OSError:
                warnings["inaccessible"] += 1
                continue
            if p.suffix.lower() in (".jpg",".jpeg",".heic",".png",".tiff",".webp") and s.st_size <= 25 * MIB:
                if len(photo_candidates) < 800:
                    photo_candidates.append(item)
                else:
                    warnings["photo_limit"] = True
            if s.st_size >= 100 * MIB:
                keep(groups["large"], dict(item, reason="100 MiB or larger"))
            if s.st_size >= MIB and timestamp - s.st_mtime > 180 * DAY:
                keep(groups["old"], dict(item, reason="Last modified over 180 days ago"))
            if s.st_nlink == 1 and 4096 <= s.st_size <= 512 * MIB:
                if files_seen <= 80000:
                    sizes.setdefault(s.st_size, []).append(item)
                else:
                    warnings["comparison_limit"] = True
    progress("Comparing files for exact duplicates")
    for size, items in sorted(sizes.items(), reverse=True):
        if len(items) < 2:
            continue
        hashes = {}
        for item in sorted(items, key=lambda r: r["path"]):
            if hash_files >= 5000 or hash_bytes + size > 8 * 1024 * MIB:
                warnings["comparison_limit"] = True
                break
            hash_files += 1
            hash_bytes += size
            try:
                h = duplicate_digest(item)
            except (OSError, ValueError):
                warnings["inaccessible"] += 1
                continue
            if h in hashes:
                keep(groups["duplicates"], dict(item, id=str(uuid.uuid4()), kind="duplicate",
                     reason="Matches " + hashes[h]["path"], keeper=hashes[h], sha256=h))
            else:
                hashes[h] = item

    for name in ("Caches", "Logs"):
        progress("Checking older " + name.lower())
        for p, s in walk_files(HOME / "Library" / name, warnings):
            if timestamp - s.st_mtime > 30 * DAY and s.st_size and s.st_nlink == 1:
                keep(groups["cleanup"], record(p, s, "junk", "User " + name.lower() + " · older than 30 days"))

    if photo_candidates and TOOLS.is_file():
        progress("Comparing similar photos")
        groups["similar"] = similar_photos(photo_candidates)
    progress("Reviewing installed applications and associated files")
    known_path = state / "removed-apps.json"
    known = read(known_path) if known_path.exists() else {}
    for parent in (Path("/Applications"), HOME / "Applications"):
        for p in sorted(parent.glob("*.app")):
            try:
                if not eligible_app(p):
                    continue
                info = app_info(p)
                bid = info.get("CFBundleIdentifier", "")
                if protected_bundle(bid):
                    continue
                app = record(p, p.lstat(), "app", str(info.get("CFBundleShortVersionString", "Installed")), bundle=bid)
                groups["apps"].append(app)
                known.pop(bid, None)
            except (OSError, ValueError, plistlib.InvalidFileException):
                warnings["inaccessible"] += 1
    for bid, app_path in known.items():
        if protected_bundle(bid) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", bid):
            continue
        for group, suffix in (("Caches",""),("Logs",""),("Preferences",".plist"),("Saved Application State",".savedState"),("Application Support","")):
            associated = HOME / "Library" / group / (bid + suffix)
            try:
                if associated.exists() and not associated.is_symlink():
                    groups["leftovers"].append(record(associated, associated.lstat(), "app-data",
                        "Associated with " + Path(app_path).name + " · " + group, bundle=bid, app=app_path))
            except OSError:
                warnings["inaccessible"] += 1

    progress("Reviewing local cloud storage entries")
    for cloud, kind in ((HOME / "Library/CloudStorage","cloud"),
                        (HOME / "Library/Mobile Documents/com~apple~CloudDocs","icloud")):
        for p, s in walk_files(cloud, warnings):
            if s.st_size >= 100 * MIB:
                keep(groups["cloud"], record(p, s, kind, "Cloud storage · review local copy"))
    for name, rows in groups.items():
        rows.sort(key=(lambda r: r["name"].lower()) if name in ("apps", "leftovers") else (lambda r: -r["bytes"]))
        del rows[LIMIT:]
    result = {"time": now(), "groups": groups, "warnings": warnings, "usage":usage}
    atomic(state / "care-review.json", result)
    return result


def storage_review(state, progress=lambda message: None):
    """Save the largest known folders. Only rows marked clear can move to Trash."""
    import storage_map
    found, items = storage_map.review(HOME, progress), []
    for row in found.pop("rows"):
        path, name, size = row.pop("path"), row.pop("name"), row.pop("bytes")
        clear = row["level"] != "manage" and storage_map.removable(path, row["place"], HOME)
        try:
            item = record(path, path.lstat(), "space", "", clear=clear, **row)
        except OSError:
            continue
        if not clear:
            # Without an identity, no file action can accept this row.
            del item["identity"], item["parent"]
        items.append(dict(item, name=name, bytes=size))
    result = dict(found, time=now(), items=items)
    atomic(state / "storage-review.json", result)
    return result


def similar_photos(candidates):
    paths = [r["path"] for r in candidates]
    proc = subprocess.run([str(TOOLS),"photos"], input=json.dumps(paths), text=True,
                          capture_output=True, timeout=120, check=True)
    fingerprints = json.loads(proc.stdout)
    seen, rows = [], []
    for item in candidates:
        value = fingerprints.get(item["path"])
        if value is None:
            continue
        h, brightness = int(value[0],16), int(value[1])
        for prev, previous_hash, previous_brightness in seen:
            if abs(brightness - previous_brightness) <= 15 and bin(h ^ previous_hash).count("1") <= 4:
                rows.append(dict(item, id=str(uuid.uuid4()), kind="similar", keeper=prev,
                                 reason="Visually similar to " + prev["path"]))
                break
        else:
            seen.append((item,h,brightness))
        if len(rows) >= LIMIT: break
    return rows


def brew_path():
    return next((str(p) for p in map(Path, ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")) if os.access(p, os.X_OK)), None)


def command(args, timeout=120):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            errors="replace", timeout=timeout, check=False)
    if result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise ValueError((lines or ["The operation did not complete."])[-1][:500])
    return result.stdout


def updates(state):
    brew = brew_path()
    if not brew:
        raise ValueError("Homebrew is unavailable. Use the App Store or Software Update.")
    command([brew, "update"], 300)
    raw = json.loads(command([brew, "outdated", "--cask", "--json=v2"]))
    rows = []
    for entry in raw.get("casks", []):
        name = entry["name"]
        if re.fullmatch(r"[a-z0-9][a-z0-9@+._-]*", name):
            rows.append({"id":str(uuid.uuid4()), "kind":"update", "name":name,
                         "reason":", ".join(entry.get("installed_versions", [])) + " → " + str(entry.get("current_version", ""))})
    data = {"time": now(), "items": rows}
    atomic(state / "updates.json", data)
    return data


def performance():
    free = shutil.disk_usage(HOME)
    rows = []
    for line in command(["/bin/ps", "-axo", "pid=,pcpu=,rss=,comm="]).splitlines():
        fields = line.strip().split(None, 3)
        if len(fields) == 4:
            try:
                rows.append({"name":Path(fields[3]).name, "cpu":float(fields[1]), "rss":int(fields[2])*1024})
            except ValueError:
                pass
    return {"total":free.total, "free":free.free, "cpu": sorted(rows, key=lambda r: -r["cpu"])[:6],
            "memory":sorted(rows, key=lambda r: -r["rss"])[:6], "load":os.getloadavg()[0]}


def vault_list(state, reseal=False):
    rows = []
    for p in sorted((state / "quarantine").glob("*/receipt.json")):
        try:
            r = read(p)
            if not isinstance(r, dict) or r.get("id") != p.parent.name or not all(
                    isinstance(r.get(k), str) for k in ("time","path","reason")):
                continue
            payload = p.parent / "payload.disabled"
            try:
                entry = payload.lstat()
            except FileNotFoundError:
                if r.get("phase") == "restoring":
                    rows.append(dict(r, interrupted=True, notice="Restore was interrupted. Verify the original file and finish restoring its permissions."))
                continue
            if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or identity(entry)[:2] != r["object"]:
                rows.append(dict(r, blocked=True, notice="The vault entry changed. Automatic file actions are unavailable."))
                continue
            if reseal and stat.S_IMODE(entry.st_mode):
                # Only the exclusive overview worker recovers an interrupted permission change.
                try:
                    with payload.open("rb") as f:
                        if not os.path.samestat(entry, os.fstat(f.fileno())):
                            raise ValueError("Vault entry changed")
                        os.fchmod(f.fileno(), 0)
                except (OSError, ValueError):
                    rows.append(dict(r, notice="The file is in the private vault, but its permissions could not be disabled."))
                    continue
            rows.append(r)
        except (KeyError, ValueError, OSError):
            continue
    return sorted(rows, key=lambda r:r["time"], reverse=True)


def valid_id(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value.lower():
        raise ValueError("Invalid item reference.")
    return value


def find_item(state, ref):
    source, key = ref["source"], valid_id(ref["id"])
    if source == "finding":
        r = read(state / "history" / (key + ".json"))
        index = ref["index"]
        if not isinstance(index, int) or not 0 <= index < len(r["findings"]):
            raise ValueError("Unknown detection.")
        return dict(r["findings"][index], kind="finding", finding={"source":"finding", "id":key, "index":index})
    if source == "vault":
        r = read(state / "quarantine" / key / "receipt.json")
        if r["id"] != key: raise ValueError("Invalid quarantine receipt.")
        return dict(r, kind="vault")
    if source == "catalog":
        for items in read(state / "care-review.json")["groups"].values():
            for item in items:
                if item["id"] == key: return item
    if source in ("updates", "space"):
        for item in read(state / ("updates.json" if source == "updates" else "storage-review.json"))["items"]:
            if item["id"] == key: return item
    raise ValueError("This review is out of date. Run it again.")


@contextmanager
def checked_parent(path, expected):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        s = os.fstat(fd)
        if [str(s.st_dev), str(s.st_ino)] != expected:
            raise ValueError("The original folder changed. Review the item again.")
        yield fd
    finally:
        os.close(fd)


def no_replace(src_dir, src, dst_dir, dst):
    # Keep directory descriptors pinned across the no-overwrite rename.
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        result = libc.renameatx_np(src_dir, os.fsencode(src), dst_dir, os.fsencode(dst), 4)
    else:
        result = libc.renameat2(src_dir, os.fsencode(src), dst_dir, os.fsencode(dst), 1)
    if result:
        err = ctypes.get_errno()
        if err == errno.EXDEV:
            raise ValueError("Quarantine requires the same volume. Use Move to Trash for this item.")
        raise OSError(err, os.strerror(err))


def quarantine(item, state):
    p = current(item)
    if protected(p):
        raise ValueError("This location is protected.")
    with checked_parent(p, item["parent"]) as source:
        fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source)
        with os.fdopen(fd, "rb") as original:
            s = os.fstat(fd)
            if identity(s) != item["identity"]:
                raise ValueError("The file changed since the scan.")
            if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
                raise ValueError("Only individual, unlinked regular files can be quarantined.")
            checksum = hashlib.sha256()
            for chunk in iter(lambda: original.read(MIB), b""):
                checksum.update(chunk)
            fork_sum = resource_checksum(p)
            uid = str(uuid.uuid4())
            container = state / "quarantine" / uid
            receipt = {"id":uid, "path":str(p), "reason":item["reason"], "time":now(),
                       "mode":stat.S_IMODE(s.st_mode) & 0o777, "parent":item["parent"],
                       "object":item["identity"][:2], "bytes":s.st_size, "sha256":checksum.hexdigest(),
                       "resource_sha256":fork_sum}
            if "finding" in item:
                receipt["finding"] = item["finding"]
            container.mkdir(parents=True, mode=0o700)
            atomic(container / "receipt.json", receipt)
            vault = os.open(container, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                current(item)
                no_replace(source, p.name, vault, "payload.disabled")
                at_vault = os.stat("payload.disabled", dir_fd=vault, follow_symlinks=False)
                if identity(at_vault)[:4] != item["identity"][:4] or at_vault.st_nlink != 1:
                    raise ValueError("The file changed during the move.")
                os.fchmod(fd, 0)
            except BaseException:
                if os.path.lexists(container / "payload.disabled"):
                    try:
                        no_replace(vault, "payload.disabled", source, p.name)
                    except (OSError, ValueError):
                        raise ValueError("Quarantine was interrupted. The saved copy remains in the private vault. Review it in Quarantine.") from None
                    if stat.S_IMODE(os.fstat(fd).st_mode) != stat.S_IMODE(s.st_mode):
                        try:
                            os.fchmod(fd, receipt["mode"])
                        except OSError:
                            raise ValueError("The file returned to its original location, but its permissions could not be restored.") from None
                (container / "receipt.json").unlink()
                container.rmdir()
                raise
            finally:
                os.close(vault)


def verify_vault_content(item, path, f):
    before = os.fstat(f.fileno())
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or identity(before)[:2] != item["object"]:
        raise ValueError("The vault item changed.")
    checksum = hashlib.sha256()
    for chunk in iter(lambda: f.read(MIB), b""):
        checksum.update(chunk)
    if item.get("sha256") and checksum.hexdigest() != item["sha256"]:
        raise ValueError("The isolated file contents changed. The operation was blocked.")
    if "resource_sha256" in item and resource_checksum(path) != item["resource_sha256"]:
        raise ValueError("The isolated resource fork changed. The operation was blocked.")
    if identity(before) != identity(path.lstat()):
        raise ValueError("The file changed during verification.")


def vault_action(item, state, action):
    container = state / "quarantine" / valid_id(item["id"])
    payload = container / "payload.disabled"
    original = Path(item["path"])
    vault = os.open(container, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            st = os.stat(payload.name, dir_fd=vault, follow_symlinks=False)
        except FileNotFoundError:
            if action != "restore" or item.get("phase") != "restoring":
                raise ValueError("The isolated copy is no longer in the vault.") from None
            # A previous approved rename completed. Only finish the permission change on
            # the very same file, after verifying its contents at the original location.
            with checked_parent(original, item["parent"]) as dest:
                fd = os.open(original.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dest)
                with os.fdopen(fd, "rb") as f:
                    verify_vault_content(item, original, f)
                    mode = stat.S_IMODE(os.fstat(fd).st_mode)
                    if mode not in (0o400, item["mode"] & 0o777):
                        raise ValueError("Permissions changed after restore. Check the file in Finder.")
                    os.fchmod(fd, item["mode"] & 0o777)
            (container / "receipt.json").unlink()
            container.rmdir()
            return
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or identity(st)[:2] != item["object"]:
            raise ValueError("The vault item changed. No action was taken.")
        if action not in ("restore", "erase"):
            raise ValueError("Unsupported vault action.")
        if action == "erase" and not item.get("sha256"):
            raise ValueError("This older entry has no saved checksum. Restore and rescan it before permanent deletion.")
        os.chmod(payload, 0o400, follow_symlinks=False)
        moved = False
        try:
            with payload.open("rb") as f:
                verify_vault_content(item, payload, f)
                if action == "erase":
                    os.unlink(payload.name, dir_fd=vault)
                else:
                    with checked_parent(original, item["parent"]) as dest:
                        try:
                            atomic(container / "receipt.json", dict(item, phase="restoring"))
                            no_replace(vault, payload.name, dest, original.name)
                        except FileExistsError:
                            raise ValueError("The original destination is occupied. Restore requires an empty location.") from None
                        moved = True
                        try:
                            os.fchmod(f.fileno(), item["mode"] & 0o777)
                        except OSError:
                            # The restored file remains readable, with execute permissions disabled.
                            raise ValueError("The file is back at its original path with read-only permissions. Open Quarantine and choose Finish restore.") from None
        finally:
            if not moved and os.path.lexists(payload) and os.path.samestat(st, payload.lstat()):
                os.chmod(payload, 0, follow_symlinks=False)
    finally:
        os.close(vault)
    (container / "receipt.json").unlink()
    container.rmdir()


def detected_app(item):
    current(item)
    for p in Path(item["path"]).parents:
        if eligible_app(p):
            bid = app_info(p).get("CFBundleIdentifier", "")
            if bid and not protected_bundle(bid):
                return p
    return None


def action_plan(state, ref, action):
    item = find_item(state, ref)
    kind = item["kind"]
    allowed = {"finding":("quarantine","trash","uninstall"), "file":("trash",), "junk":("trash",),
               "duplicate":("trash",), "app":("uninstall",), "app-cache":("trash",), "app-data":("trash",), "space":("trash",), "icloud":("evict",), "vault":("restore","erase"),
               "update":("upgrade",)}
    if action not in allowed.get(kind, ()):
        raise ValueError("This action is unavailable for the selected item.")
    if kind == "update":
        return item, item["name"], "Homebrew will upgrade this installed cask."
    if kind == "vault":
        if not item.get("sha256"):
            if action == "erase":
                raise ValueError("This older entry has no saved checksum. Restore and rescan it before permanent deletion.")
            return item, item["path"], "This older entry has no saved content checksum. Restore the recorded file to its original location?"
        return item, item["path"], ("Restore the isolated file to its original location, with its original permissions."
            if action == "restore" else "Permanently delete the isolated copy. This cannot be undone.")
    if kind == "space":
        import storage_map
        if item.get("clear") is not True or not storage_map.removable(item["path"], item.get("place"), HOME):
            raise ValueError("Manage this folder in the app that created it.")
    p = current(item)
    if protected(p): raise ValueError("This location is protected.")
    if action == "evict":
        return item, str(p), "Remove only the local download. macOS must confirm the file is fully uploaded to iCloud."
    if action == "uninstall":
        target = detected_app(item) if kind == "finding" else p
        if not target or not eligible_app(target):
            raise ValueError("Use Applications in Mac care to review removable apps.")
        return item, str(target), "Move the entire app bundle to Trash. User documents and settings stay in place."
    if kind == "finding" and any(q.suffix.lower() == ".app" for q in p.parents):
        raise ValueError("This file is inside an app bundle. Use Review app removal to preserve the bundle as a unit.")
    note = "Move this item to the macOS Trash. You can recover it from Trash until it is emptied."
    if action == "quarantine": note = "Move this file to the private quarantine folder and disable its permissions."
    if kind in ("app-data","app-cache"):
        receipts = state / "removed-apps.json"
        if protected_bundle(item.get("bundle")):
            raise ValueError("This application’s data is protected.")
        if not receipts.exists() or read(receipts).get(item["bundle"]) != item["app"]:
            raise ValueError("The scanner has no matching uninstall record for this app data.")
        note += " This app-specific item can contain preferences or user data. Review its contents in Finder first."
    if kind == "space":
        note = "Quit the app or tool that uses this first. It moves to the Trash, and the space is freed when you empty the Trash."
    if kind == "duplicate": note += " The matching copy will be checked again and kept at " + item["keeper"]["path"]
    return item, str(p), note


def merge_record(path, key, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            entries = read(path)
        except FileNotFoundError:
            entries = {}
        entries[key] = value
        atomic(path, entries)


def record_disposition(state, ref, status):
    path = state / "finding-actions" / (valid_id(ref["id"]) + ".json")
    merge_record(path, str(ref["index"]), status)


@contextmanager
def action_lock(path, exclusive):
    # A previous holder may have retired this inode after we opened it.
    # Only proceed after acquiring the lock AND confirming the name still
    # maps to this descriptor. The last holder can then remove the empty file.
    mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    while True:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        try:
            fcntl.flock(fd, mode)
            info = os.fstat(fd)
            if info.st_nlink == 0:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size or info.st_uid != os.getuid():
                raise ValueError("Unexpected action lock. No files were changed.")
            try:
                if not os.path.samestat(info,path.lstat()):
                    continue
            except FileNotFoundError:
                continue
            try:
                yield
            finally:
                # A nonblocking conversion can drop the shared lock. Recheck
                # identity after it and leave cleanup to any remaining holder.
                with suppress(OSError):
                    if not exclusive:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    if os.path.samestat(info,path.lstat()):
                        path.unlink()
            return
        finally:
            os.close(fd)


@contextmanager
def target_locks(state, target, item):
    # Shared ancestor locks also protect a file when another action removes
    # its containing directory. Inode keys cover alternate hard-link names.
    modes = {}
    def include(key, exclusive):
        bucket = hashlib.sha256(os.fsencode(key)).hexdigest()
        modes[bucket] = modes.get(bucket, False) or exclusive

    def include_path(name, exclusive):
        path = Path(name).resolve()
        for part in (path, *path.parents):
            write = exclusive and part == path
            include("path:" + unicodedata.normalize("NFD", str(part)).casefold(), write)
            try:
                st = part.stat()
            except FileNotFoundError:
                continue
            include(f"inode:{st.st_dev}:{st.st_ino}", write)

    include_path(target, True)
    if item.get("keeper"):
        include_path(item["keeper"]["path"], False)
    directory = state / "item-locks"
    directory.mkdir(mode=0o700, exist_ok=True)
    with ExitStack() as opened:
        for bucket, exclusive in sorted(modes.items()):
            opened.enter_context(action_lock(directory / bucket, exclusive))
        yield


def execute(state, ref, action, target, expected):
    item = find_item(state, ref)
    with ExitStack() as locks:
        if action != "upgrade":
            locks.enter_context(target_locks(state, target, item))
        # Re-read the saved reference and check identity after any wait.
        execute_checked(state, ref, action, target, expected)


def execute_checked(state, ref, action, target, expected):
    item, actual, _ = action_plan(state, ref, action)
    if actual != target:
        raise ValueError("The action target changed. Review it again.")
    # An interrupted change must never leave an old "Quarantined" claim on screen.
    finding = item.get("finding")
    if finding:
        record_disposition(state, finding, "review")
    if action == "upgrade":
        command([brew_path(), "upgrade", "--cask", item["name"]], 900)
    elif action in ("restore", "erase"):
        vault_action(item, state, action)
    elif action == "quarantine":
        quarantine(item, state)
    else:
        if item["kind"] == "duplicate":
            if duplicate_digest(item) != item["sha256"] or duplicate_digest(item["keeper"]) != item["sha256"]:
                raise ValueError("The files no longer match. Both were kept.")
        p = Path(actual)
        if identity(p.lstat()) != expected:
            raise ValueError("The selected item changed while the confirmation was open.")
        if item["kind"] in ("app-cache","app-data"):
            for directory in (Path("/Applications"), HOME / "Applications"):
                if not directory.exists():
                    continue
                def cannot_check(exc):
                    raise ValueError("An Applications folder could not be checked for remaining copies.") from exc
                for root, dirs, _ in os.walk(directory, onerror=cannot_check):
                    for name in dirs[:]:
                        app = Path(root) / name
                        if name.lower().endswith(".app"):
                            dirs.remove(name)
                            try:
                                installed_id = app_info(app)["CFBundleIdentifier"]
                            except (OSError, ValueError, plistlib.InvalidFileException):
                                continue  # Launch Services also checks registered and running copies.
                            if installed_id.casefold() == item["bundle"].casefold():
                                raise ValueError("An installed copy of this app still uses its data. Uninstall it first.")
                        elif name.startswith(".") or name.lower().endswith(PACKAGES):
                            dirs.remove(name)
        if action == "uninstall":
            bid = app_info(p).get("CFBundleIdentifier")
        args = [str(TOOLS), "evict" if action == "evict" else "trash", str(p), *expected]
        if item["kind"] in ("app-cache", "app-data"):
            args.extend(["--app-data", item["bundle"]])
        command(args, 60)
        if action == "uninstall" and bid:
            merge_record(state / "removed-apps.json", bid, str(p))
    if finding:
        status = {"quarantine":"quarantined", "restore":"restored", "erase":"deleted",
                  "trash":"trashed", "uninstall":"uninstalled"}[action]
        record_disposition(state, finding, status)


def dispatch(req, state, progress=lambda message: None, reseal=True):
    op = req["op"]
    if op == "secureDownload":
        from checked_download import run
        return run(req["url"],state,HOME,progress)
    if op == "beforeOpening":
        from scanner import run_scan
        phases = {"updating":"Updating definitions…", "scanning":"Inspecting the selected file…",
                  "loading":"Preparing ClamAV…", "waiting":"Waiting for the current preflight check…"}
        def notify(event):
            if event.get("phase") in phases:
                progress(phases[event["phase"]])
        report = run_scan("custom", [Path(path) for path in req["paths"]], notify, state,
                          wait=True, before_opening=True)
        return {key:report[key] for key in ("id","state","checked","skipped","detections","saved") if key in report}
    if op == "startupAudit":
        from system_review import review_startup
        progress("Reading startup items and browser permissions…")
        return review_startup(state, HOME, save_token=req.get("baseline"), capture=req.get("capture") is True)
    if op == "clearAIHistory":
        from ai_activity import clear
        clear(state)
        return {"done":True}
    if op == "aiDownloads":
        from security_review import incoming_skills
        return incoming_skills(state, HOME, req.get("paths"))
    if op in ("aiAudit", "aiSelection"):
        from security_review import review_ai
        progress("Reviewing local instructions and tool permissions…")
        return review_ai(state, HOME, req["paths"] if op == "aiSelection" else None,
                         session=req.get("session"), save_token=req.get("baseline"), watching=req.get("watching") is True,
                         capture=req.get("capture") is True, details=True)
    if op in ("aiName", "aiQuarantine"):
        from ai_changes import verified_target
        path = Path(req["path"])
        if op == "aiName":
            return verified_target(path, HOME, req["token"], req["number"])
        with target_locks(state, path, {}):
            kind, info, parent = verified_target(path, HOME, req["token"])
            if kind != req["kind"]:
                raise ValueError("The reviewed item changed. Check again.")
            reason = "AI skill instructions" if kind == "skill" else "Dedicated MCP settings"
            quarantine(dict(path=str(path), identity=identity(info), parent=parent, reason=reason), state)
        return {"done":True}
    if op == "definitionRefresh":
        from scanner import maintain_definitions
        return maintain_definitions(state, force=req.get("force") is True)
    if op == "indicatorRefresh":
        import ai_indicators
        from skill_preflight import fetch
        current = ai_indicators.refresh(state, fetch, force=req.get("force") is True)
        if current:
            return current.status()
        previous = ai_indicators.cached(state)
        return dict(previous.status() if previous else {}, status="retry", delay=900)
    if op == "ruleRefresh":
        from skill_preflight import current_rules
        rules = current_rules(state)
        return {"version":rules["version"], "checked":now()}
    if op == "integrations":
        from skill_preflight import HOSTS, integration_status
        import assistant_config
        values = {host:integration_status(host) for host in HOSTS}
        values["connections"] = {host:assistant_config.status(HOME,host,state)[0] for host in HOSTS}
        return values
    if op in ("planConnection", "changeConnection"):
        import assistant_config
        host, enabled = req["host"], req["enabled"]
        if host not in assistant_config.HOSTS or type(enabled) is not bool:
            raise ValueError("Choose an assistant.")
        if op == "planConnection":
            status, token = assistant_config.status(HOME,host)
            if status["state"] not in (("off",) if enabled else ("configured","paused")):
                raise ValueError("Connection changed or unavailable. Refresh and check the original assistant settings.")
            return {"token":token}
        return assistant_config.change(HOME,state,host,enabled,req["token"])
    if op == "skillCheck":
        from skill_preflight import preflight
        return preflight(req["url"], require_package=req.get("package") is True, state=state, progress=progress, details=True)
    if op == "installIntegration":
        from skill_preflight import install_integration
        return install_integration(req["host"])
    if op == "inventory": return inventory(state, progress)
    if op == "storage": return storage_review(state, progress)
    if op == "combined":
        review = inventory(state, progress)
        progress("Measuring CPU, memory, and disk activity")
        activity = performance()
        if req.get("separateUpdates"):
            return {"review":review, "performance":activity}
        try:
            progress("Checking Homebrew for application updates")
            apps = updates(state)
            update_issue = ""
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            apps, update_issue = None, str(exc)
        return {"review":review, "performance":activity, "updates":apps, "update_issue":update_issue}
    if op == "overview":
        value = {"vault":vault_list(state, reseal=reseal), "review":None, "updates":None, "storage":None, "notices":[]}
        for key, filename in (("review", "care-review.json"), ("updates", "updates.json"), ("storage", "storage-review.json")):
            try:
                cached = read(state / filename)
                if not isinstance(cached, dict) or not isinstance(cached.get("time"), str):
                    raise ValueError("Invalid cache")
                if key == "review":
                    if not isinstance(cached.get("groups"), dict) or not isinstance(cached.get("warnings"), dict):
                        raise ValueError("Invalid review")
                    if not all(isinstance(cached["groups"].get(k, []), list) for k in GROUPS):
                        raise ValueError("Invalid review groups")
                    for group in GROUPS:
                        cached["groups"].setdefault(group, [])
                elif not isinstance(cached.get("items"), list):
                    raise ValueError("Invalid saved list")
                if key == "storage":
                    # Leave out folders that were cleared since, and show current free space.
                    cached["items"] = [item for item in cached["items"] if os.path.lexists(item["path"])]
                    cached["free"] = shutil.disk_usage(HOME).free
                value[key] = cached
            except FileNotFoundError:
                pass
            except (OSError, ValueError, KeyError, TypeError):
                value["notices"].append("Could not read the saved " + key + ". Run a fresh check.")
        return value
    if op == "updates": return updates(state)
    if op == "performance": return performance()
    if op == "locate":
        item = find_item(state, req["ref"])
        paths = [str(current(item)) if item.get("identity") else item["path"]]
        if item.get("kind") in ("similar","duplicate"):
            paths.append(str(current(item["keeper"])))
        return {"paths":paths}
    if op == "planBatch":
        refs = req["refs"]
        if not isinstance(refs,list) or not 1 <= len(refs) <= LIMIT:
            raise ValueError("Select up to 120 items from one review group.")
        plans = []
        seen = set()
        for ref in refs:
            item, target, _ = action_plan(state,ref,"trash")
            if ref["source"] not in ("catalog","space") or item["kind"] not in BATCH or target in seen:
                raise ValueError("Select items from one cleanup, duplicate or storage review.")
            seen.add(target)
            plans.append({"ref":ref,"target":target,"expected":item["identity"],"bytes":item["bytes"]})
        return {"items":plans}
    if op == "applyBatch":
        plans = req["items"]
        if not isinstance(plans,list) or not 1 <= len(plans) <= LIMIT:
            raise ValueError("Invalid selection.")
        moved, failed = [], []
        for plan in plans:
            try:
                item = find_item(state,plan["ref"])
                if item["kind"] not in BATCH: raise ValueError("Invalid cleanup item.")
                execute(state,plan["ref"],"trash",plan["target"],plan["expected"])
                moved.append(plan["ref"]["id"])
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
                failed.append({"path":plan["target"],"reason":str(exc)})
        return {"moved":moved,"failed":failed}
    if op == "plan":
        _, target, note = action_plan(state, req["ref"], req["action"])
        snapshot = identity(Path(target).lstat()) if req["action"] in ("trash","uninstall","evict") else []
        return {"target":target, "note":note, "expected":snapshot}
    if op == "apply":
        execute(state, req["ref"], req["action"], req["target"], req["expected"])
        return {"vault":vault_list(state), "done":True}
    raise ValueError("Unknown operation.")


@contextmanager
def operation_locks(req, state, progress=lambda message: None):
    op, action = req["op"], req.get("action")
    with ExitStack() as files:
        gate = files.enter_context((state / "care.lock").open("a"))
        try:
            fcntl.flock(gate, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Mac Scanner is being replaced. Reopen it and try again.") from None

        def acquire(name, mode):
            lock = files.enter_context((state / (name + ".lock")).open("a"))
            try:
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
            except BlockingIOError:
                progress("Waiting for the operation using the same resource…")
                fcntl.flock(lock, mode)

        if op in ("aiAudit", "clearAIHistory"):
            acquire("ai-reference", fcntl.LOCK_EX)
        if op == "startupAudit":
            acquire("startup-reference", fcntl.LOCK_EX)
        if op in ("inventory", "combined"):
            acquire("catalog", fcntl.LOCK_EX)
        if op == "storage":
            acquire("storage", fcntl.LOCK_EX)
        if op == "updates" or (op == "combined" and not req.get("separateUpdates")) or (op == "apply" and action == "upgrade"):
            acquire("homebrew", fcntl.LOCK_EX)
        if op == "apply" and action in ("upgrade", "uninstall", "trash", "restore", "quarantine", "evict"):
            target = Path(req["target"])
            app_related = action == "uninstall" or any(p.suffix.lower() == ".app" for p in (target, *target.parents))
            if not app_related and action == "trash" and req["ref"]["source"] == "catalog":
                app_related = find_item(state, req["ref"])["kind"] in ("app-cache", "app-data")
            if action == "upgrade" or app_related:
                acquire("packages", fcntl.LOCK_EX if action == "upgrade" else fcntl.LOCK_SH)
        reseal = False
        if op == "aiQuarantine" or (op == "apply" and action in ("restore", "erase", "quarantine")):
            acquire("vault", fcntl.LOCK_SH)
        elif op == "overview":
            # Read a snapshot immediately. Repair interrupted permissions only
            # when no live vault operation could be using that payload.
            vault = files.enter_context((state / "vault.lock").open("a"))
            try:
                fcntl.flock(vault, fcntl.LOCK_EX | fcntl.LOCK_NB)
                reseal = True
            except BlockingIOError:
                pass
        yield reseal


def main():
    def cancel(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, cancel)
    os.umask(0o077)
    try:
        if sys.argv[1:] == ["--download"]:
            # Leave the pipe open for one possible native save decision.
            req = json.loads(sys.stdin.buffer.readline(65536))
            if req.get("op") != "secureDownload":
                raise ValueError("Invalid download request.")
        else:
            req = json.load(sys.stdin)
            if req.get("op") == "secureDownload":
                raise ValueError("Use the download check in Mac Scanner.")
        APP_DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
        def progress(message):
            if req.get("streamProgress"):
                print(json.dumps({"progress": message}), flush=True)
        with operation_locks(req, APP_DATA, progress) as reseal:
            result = dispatch(req, APP_DATA, progress, reseal=reseal)
        print(json.dumps({"ok":True, "value":result}, ensure_ascii=True))
    except KeyboardInterrupt:
        print(json.dumps({"ok":False, "message":"Review cancelled."}))
        return 1
    except (OSError, ValueError, RuntimeError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok":False, "message":str(exc)}, ensure_ascii=True))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
