"""Read shared Markdown through a verified path, never through the link."""
from contextlib import ExitStack
import os
from pathlib import Path
import stat

from ai_changes import SKILL_FOLDERS
from scanner import SF_DATALESS

ROOTS = (*SKILL_FOLDERS, ".cursor/skills", ".gemini/skills", ".copilot/skills")
GSTACK = ".gstack/repos/gstack"
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def destination(home, alias, raw):
    """Permit leading ../ for relative links, never collapse a/../ across a link."""
    source = next((home/p for p in ROOTS if alias.is_relative_to(home/p)), None)
    if source is None or alias == source or not raw.isprintable():
        return None
    path = Path(raw)
    if not path.is_absolute():
        base = alias.parent
        parts = path.parts
        while parts and parts[0] == "..":
            if base == home:
                return None
            base, parts = base.parent, parts[1:]
        path = base.joinpath(*parts)
    if ".." in path.parts or path == alias:
        return None
    root = next((home/p for p in (*ROOTS, GSTACK) if path.is_relative_to(home/p)), None)
    if root is None:
        return None
    relative = path.relative_to(root).parts
    if len(relative) > 10 or any(part.startswith(".") for part in relative):
        return None
    source_parts = alias.relative_to(source).parts
    if len(source_parts) == 1:
        # A whole skill folder may be shared. Only its manifest is read.
        if len(relative) != 1 and not (root == home/GSTACK and not relative):
            return None
        return path/"SKILL.md", True
    if raw.endswith(("/", "/.")):
        # Path normalizes these away, but the link itself requires a directory.
        return None
    if len(source_parts) == 2 and alias.name == "SKILL.md":
        if path.name != "SKILL.md" or len(relative) not in (1,2):
            return None
        return path, True
    if (path.name == alias.name and path.suffix.casefold() in {".md",".markdown"}
            and len(relative) <= 2):
        return path, True
    # An auxiliary link can represent an entire source tree. Only check its
    # metadata. Never classify a redirected instruction or setting as an asset.
    settings = {".json",".toml",".md",".markdown",".mdc",".instructions",".rules",".yaml",".yml"}
    if path.suffix.casefold() in settings or alias.suffix.casefold() in settings:
        return None
    return path, False


def read(review, home, alias, parent, link_info, inspect):
    """Only installed skill links use this path. Never grant actions on shared files."""
    raw = os.readlink(alias.name, dir_fd=parent)
    selected = destination(home, alias, raw)
    if selected is None or link_info.st_uid != os.getuid():
        return {"linked"}
    path, instruction = selected
    with ExitStack() as stack:
        def open_at(directory, name, folder):
            fd = os.open(name, FLAGS | (os.O_DIRECTORY if folder else 0), dir_fd=directory)
            stack.callback(os.close, fd)
            return fd

        directory = None
        for component in home.parts:
            directory = open_at(directory, component, True)
        device = os.fstat(directory).st_dev
        checked = [(parent, alias.name, link_info)]
        current = home
        parts = path.relative_to(home).parts
        for index, name in enumerate(parts):
            current = current/name
            try:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                review.observe(current, None)
                return {"missing-source"}
            review.observe(current, info)
            if (info.st_dev != device or info.st_uid != os.getuid() or info.st_mode & 0o022
                    or getattr(info, "st_flags", 0) & SF_DATALESS):
                return {"linked"}
            checked.append((directory, name, info))
            folder = stat.S_ISDIR(info.st_mode)
            if not folder and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
                return {"linked"}
            if index == len(parts)-1:
                break
            if not folder:
                return {"linked"}
            directory = open_at(directory, name, True)
            if review.stamp(info) != review.stamp(os.fstat(directory)):
                return {"changed"}

        if instruction:
            if folder:
                return {"linked"}
            if not review.reserve(info.st_size):
                return {"size-limit"}
            fd = open_at(directory, parts[-1], False)
            if review.stamp(info) != review.stamp(os.fstat(fd)):
                return {"changed"}
            with os.fdopen(fd,"rb",closefd=False) as stream:
                data = stream.read(info.st_size+1)
            if len(data) != info.st_size or review.stamp(info) != review.stamp(os.fstat(fd)):
                return {"changed"}
        # Revalidate the link and each parent before accepting even a stable
        # open descriptor. A concurrent move must not produce a saved comparison.
        for directory, name, before in reversed(checked):
            after = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if review.stamp(before) != review.stamp(after):
                return {"changed"}
        if not instruction:
            # A file helper may itself be code, even when it has no execute bit.
            # Keep a warning without opening arbitrary targets or counting them
            # among reviewed documents.
            return {"linked-helper"} if folder else {"linked-helper", "additional-code-or-binary"}
        return inspect(alias, data, info, shared=path)
