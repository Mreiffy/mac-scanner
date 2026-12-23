"""Find what uses the most disk space, including developer and AI tool folders.

Reads names and sizes only. Every row has a level that decides what the app may
offer: "rebuild" can move to Trash because tools recreate it, "choose" needs a
decision, and "manage" is information with no removal in this app.
"""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

GIB = 1024 ** 3
MIB = 1024 ** 2
DAY = 86400
SMALLEST = 200 * MIB     # hide rows too small to matter
PACKAGES = 50 * MIB      # packages in one AI task
WORKERS = 4
PLACE_SECONDS = 180      # one folder
TOTAL_SECONDS = 600      # the whole review
ROWS = 120
RECENT = 14 * DAY
TASK_ENTRIES = 50000     # files to check for recent work in one AI task
TASK_SECONDS = 120       # and for all tasks together
DU = "/usr/bin/du"
APPLICATIONS = Path("/Applications")
SHARED = (Path("/Library"), Path("/opt"), Path("/private/var"), Path("/Users/Shared"))

# Folders that a tool downloads or builds again. The tool may be slower once.
CACHES = {
    "npm": (".npm/_cacache",), "npx": (".npm/_npx",), "uv": (".cache/uv",), "pip": ("Library/Caches/pip", ".cache/pip"),
    "Homebrew": ("Library/Caches/Homebrew",), "CocoaPods": ("Library/Caches/CocoaPods",),
    "Playwright": ("Library/Caches/ms-playwright",), "Deno": ("Library/Caches/deno",),
    "pnpm": ("Library/Caches/pnpm",), "Yarn": ("Library/Caches/Yarn",), "Go": ("Library/Caches/go-build",),
    "Electron": ("Library/Caches/electron",), "Swift packages": ("Library/Caches/org.swift.swiftpm",),
    "Gradle": (".gradle/caches",), "Bun": (".bun/install/cache",), "Cargo": (".cargo/registry",),
    "Xcode build data": ("Library/Developer/Xcode/DerivedData",),
}
MODELS = {"Ollama": ".ollama/models", "LM Studio": ".lmstudio/models", "DiffusionBee": ".diffusionbee",
          "Hugging Face": ".cache/huggingface"}
# Copies of a project that an AI assistant makes for one task.
TASKS = {"Codex": ".codex/worktrees", "Claude": ".claude/worktrees", "Cursor": ".cursor/worktrees"}
MANAGED = {"docker": ("Docker", "Library/Containers/com.docker.docker"),
           "simulators": ("iPhone and iPad simulators", "Library/Developer/CoreSimulator/Devices"),
           "archives": ("Xcode archives", "Library/Developer/Xcode/Archives"),
           "backups": ("iPhone and iPad backups", "Library/Application Support/MobileSync/Backup"),
           "trash": ("Trash", ".Trash")}
# Rows that would otherwise show a name only macOS uses.
NAMES = {"com.apple.wallpaper": ("wallpaper", "macOS wallpaper videos")}
PERSONAL = ("Pictures", "Movies", "Music", "Documents", "Desktop", "Downloads")


def real_folder(path):
    """A folder reached without following a link, so removal stays where it looks."""
    try:
        return stat.S_ISDIR(path.lstat().st_mode) and path.resolve() == path
    except OSError:
        return False


def children(path):
    """Folders inside a real folder. Links are left out."""
    try:
        with os.scandir(path) as entries:
            return sorted(path/entry.name for entry in entries if entry.is_dir(follow_symlinks=False))
    except OSError:
        return []


def touched(path):
    try:
        return path.lstat().st_mtime
    except OSError:
        return 0


def last_commit(log):
    """Time in the newest Git log entry. Cleanup rewrites the file without new work."""
    try:
        with log.open("rb") as file:
            file.seek(max(0, os.fstat(file.fileno()).st_size - 4096))
            details = file.read().rstrip().rpartition(b"\n")[2].partition(b"\t")[0]
        return int(details.rpartition(b"> ")[2].split()[0])
    except (IndexError, ValueError):
        return touched(log)
    except OSError:
        return 0


def in_use(copy, since, deadline):
    """Whether an AI task changed recently. Anything that can't be confirmed counts as in use."""
    pending, seen = [copy], 0
    if touched(copy) > since:
        return True
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    seen += 1
                    if (seen > TASK_ENTRIES or time.monotonic() > deadline
                            or entry.stat(follow_symlinks=False).st_mtime > since):
                        return True
                    if entry.name == ".git" and entry.is_file(follow_symlinks=False):
                        # A commit changes only the Git folder of the original project.
                        with open(entry.path, errors="replace") as file:
                            target = folder/file.read(4096).partition("gitdir:")[2].strip()
                        if max(touched(target/"index"), touched(target/"HEAD"), last_commit(target/"logs/HEAD")) > since:
                            return True
                    elif entry.name not in (".git", "node_modules") and entry.is_dir(follow_symlinks=False):
                        pending.append(folder/entry.name)
        except (OSError, ValueError):
            return True
    return False


def packages(copy, depth=3):
    """node_modules folders in one task copy, without entering them."""
    found, level = [], [copy]
    for _ in range(depth + 1):
        below = []
        for folder in level:
            for child in children(folder):
                if child.name == "node_modules":
                    found.append(child)
                elif child.name != ".git" and len(below) < 400:
                    below.append(child)
        level = below
    return found


def discover(home, moment):
    """Candidate rows before measurement."""
    rows = []

    def add(path, place, level, name, **extra):
        rows.append(dict(path=path, place=place, level=level, name=name, **extra))

    known, deadline = set(), time.monotonic() + TASK_SECONDS
    for name, places in CACHES.items():
        for place in places:
            known.add(home/place)
            if real_folder(home/place):
                add(home/place, "cache", "rebuild", name)
    for name, place in MODELS.items():
        if real_folder(home/place):
            add(home/place, "models", "manage", name)
    support = home/"Library/Application Support"
    for app in children(support):
        if app.name in NAMES:
            place, name = NAMES[app.name]
            add(app, place, "manage", name, at_least=GIB)
        if app.name == "MobileSync" or app.name.startswith("com.apple."):
            continue
        if real_folder(app/"Models"):
            add(app/"Models", "models", "manage", app.name)
        add(app, "appdata", "manage", app.name, at_least=2 * GIB)
    for tool, place in TASKS.items():
        folder = home/place
        if not real_folder(folder):
            continue
        add(folder, "tasks", "manage", tool)
        for copy in children(folder):
            places = packages(copy)
            # A task used in the last two weeks may still be running.
            recent = bool(places) and in_use(copy, moment - RECENT, deadline)
            for found in places:
                add(found, "packages", "choose" if recent else "rebuild", copy.name, tool=tool, recent=recent, at_least=PACKAGES)
    for app in children(home/"Library/Caches"):
        if app not in known and not app.name.startswith("com.apple."):
            add(app, "appcache", "choose", app.name, at_least=GIB)
    for place, (name, folder) in MANAGED.items():
        if real_folder(home/folder):
            add(home/folder, place, "manage", name)
    for name in PERSONAL:
        if real_folder(home/name):
            add(home/name, "personal", "manage", name)
    # Every other large folder, so the page can explain the whole disk.
    listed = {row["path"] for row in rows}
    for folder in children(home) + children(home/"Library"):
        if folder not in listed and folder != home/"Library":
            add(folder, "folder", "manage", str(folder.relative_to(home)), at_least=GIB)
    for folder in SHARED:
        if real_folder(folder):
            add(folder, "system", "manage", str(folder), at_least=GIB)
    if real_folder(APPLICATIONS):
        add(APPLICATIONS, "applications", "manage", "Applications")
    return rows


def installers(home, moment):
    """Old disk images and packages at the top of Downloads."""
    rows = []
    try:
        entries = list((home/"Downloads").iterdir())
    except OSError:
        return rows
    for path in entries:
        try:
            info = path.lstat()
        except OSError:
            continue
        if (path.suffix.lower() in (".dmg", ".pkg") and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_blocks and info.st_size >= 20 * MIB and moment - info.st_mtime > RECENT):
            rows.append(dict(path=path, place="installer", level="choose", name=path.name, partial=False, bytes=info.st_blocks * 512))
    return rows


def without(name):
    # Task packages have their own rows, so leave them out of the task total.
    return ["-I", name] if sys.platform == "darwin" else ["--exclude=" + name]


def readable(path):
    try:
        with os.scandir(path):
            return True
    except OSError:
        return False


def measure(paths, progress=lambda done, total: None, total_seconds=None, place_seconds=None, skip=()):
    """(allocated bytes, complete) for each folder, or None when it could not be measured."""
    total_seconds = TOTAL_SECONDS if total_seconds is None else total_seconds
    place_seconds = PLACE_SECONDS if place_seconds is None else place_seconds
    waiting, running, sizes = list(dict.fromkeys(paths)), [], {}
    count, end = len(waiting), time.monotonic() + total_seconds
    waiting.reverse()
    try:
        while waiting or running:
            moment = time.monotonic()
            while waiting and len(running) < WORKERS and moment < end:
                path = waiting.pop()
                process = subprocess.Popen([DU, "-skx", *(without("node_modules") if path in skip else ()), str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                           stderr=subprocess.DEVNULL, text=True, errors="replace")
                running.append((path, process, min(end, moment + place_seconds)))
            if moment >= end:
                sizes.update(dict.fromkeys(waiting))
                waiting.clear()
            for item in running[:]:
                path, process, limit = item
                if process.poll() is None:
                    # macOS holds a read while its permission question is open.
                    if moment < limit:
                        continue
                    process.kill()
                output = process.communicate()[0]
                running.remove(item)
                fields = output.split(None, 1)
                usable = (process.returncode in (0, 1) and fields and fields[0].isdigit()
                          and (process.returncode == 0 or readable(path)))
                sizes[path] = (int(fields[0]) * 1024, process.returncode == 0) if usable else None
                progress(len(sizes), count)
            if running:
                time.sleep(0.02)
    finally:
        # Cancelling a review must not leave a measurement behind.
        for _, process, _ in running:
            process.kill()
            process.communicate()
    return sizes


def snapshots():
    """Local Time Machine snapshots can hold deleted files for about a day."""
    try:
        result = subprocess.run(["/usr/bin/tmutil", "listlocalsnapshots", "/"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=10, check=False)
        return sum(line.startswith("com.apple.TimeMachine.") for line in result.stdout.splitlines())
    except (OSError, subprocess.SubprocessError):
        return 0


def holds_tasks(row, home):
    return row["place"] == "tasks" or (row["place"] == "folder" and any(row["path"] in (home/place).parents for place in TASKS.values()))


def split_large(rows, sizes, progress):
    """Show the folders inside a very large app cache, so newer ones can be kept."""
    inside = {}
    for row in rows:
        if row["place"] == "appcache" and (sizes.get(row["path"]) or [0])[0] >= 5 * GIB:
            below = children(row["path"])
            if 2 <= len(below) <= ROWS:
                inside[row["path"]] = below
    if not inside:
        return rows
    sizes.update(measure([path for below in inside.values() for path in below], progress))
    result = []
    for row in rows:
        below = [path for path in inside.get(row["path"], ()) if (sizes.get(path) or [0])[0] >= SMALLEST]
        # Keep one row when loose or small files would drop out of the list.
        if sum(sizes[path][0] for path in below) < (sizes.get(row["path"]) or [0])[0] * .9 or not below:
            result.append(row)
            continue
        newest = max(inside[row["path"]], key=touched)
        result.extend(dict(row, path=path, name=row["name"] + " · " + path.name, newest=path == newest,
                           at_least=SMALLEST) for path in below)
    return result


def review(home, progress=lambda message: None):
    """Return {total, free, rows, unmeasured, snapshots, hidden}. Changes nothing."""
    home = Path(home).resolve()
    moment = time.time()
    progress("Looking for folders that use a lot of space")
    rows = discover(home, moment)

    def step(done, total):
        progress(f"Measuring folders · {done} of {total}")
    # Start with the folders most likely to matter. A deadline may skip the rest.
    order = {"tasks":0, "docker":0, "cache":0, "models":0, "appcache":1, "packages":2, "folder":3, "system":3}
    rows.sort(key=lambda row: order.get(row["place"], 1))
    sizes = measure([row["path"] for row in rows], step, skip={row["path"] for row in rows if holds_tasks(row, home)})
    rows = split_large(rows, sizes, step)
    found, unmeasured = installers(home, moment), set()
    # Deepest first. A row leaves out anything inside it that has its own row.
    for row in sorted(rows, key=lambda row: -len(row["path"].parts)):
        result, smallest = sizes.get(row["path"]), row.pop("at_least", SMALLEST)
        if result is None:
            # Private macOS folders are expected to be unreadable. Name only what someone can act on.
            unmeasured.add({"appdata":"some app data", "appcache":"some app data", "folder":"some protected folders", "system":"some protected folders"}
                           .get(row["place"], row["name"]))
            continue
        inside = sum(other["bytes"] for other in found if row["path"] in other["path"].parents
                     and not (other["place"] == "packages" and holds_tasks(row, home)))
        size = result[0] - inside
        if size >= smallest:
            found.append(dict(row, bytes=size, partial=not result[1], rest=inside > 0))
    found.sort(key=lambda row: -row["bytes"])
    kept, hidden = [], {"count":0, "bytes":0}
    counts = {}
    for row in found:
        # One confirmation covers up to 120 items. Later reviews show the rest.
        counts[row["level"]] = counts.get(row["level"], 0) + 1
        if counts[row["level"]] <= ROWS:
            kept.append(row)
        else:
            hidden["count"] += 1
            hidden["bytes"] += row["bytes"]
    disk = shutil.disk_usage(home)
    return {"total":disk.total, "free":disk.free, "rows":kept, "hidden":hidden,
            "unmeasured":sorted(unmeasured, key=str.lower)[:ROWS], "snapshots":snapshots()}


def removable(path, place, home):
    """Check again that a reviewed row is a kind of item this app may move to Trash."""
    home = Path(home).resolve()
    path = Path(path)
    if place == "installer":
        return path.parent == home/"Downloads" and path.suffix.lower() in (".dmg", ".pkg") and path.is_file() and not path.is_symlink()
    if not real_folder(path):
        return False
    if place == "cache":
        return any(path == home/folder for folders in CACHES.values() for folder in folders)
    if place == "packages":
        return path.name == "node_modules" and any(home/folder in path.parents for folder in TASKS.values())
    if place == "appcache":
        inside = path.relative_to(home/"Library/Caches").parts if home/"Library/Caches" in path.parents else ()
        return 1 <= len(inside) <= 2 and not inside[0].startswith("com.apple.")
    return False
