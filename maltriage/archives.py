"""
Archive recursion, and the safety work that has to come with it.

Opening an untrusted container is the first thing this tool does that has an
attack surface of its own. Every other extractor reads bytes and reports what
it saw; this one is handed a structure whose author chose the entry names, the
declared sizes, the nesting depth and the compression ratio, and acts on them.

So the rules are stated here rather than discovered later:

**Nothing an archive says about itself is believed.** A ZIP entry declares an
uncompressed size in its header. That number is a claim by the sample, and a
zip bomb is exactly the case where it is a lie, so every member is read
through a cap and the cap is what stops the read. The declared size is
recorded and never used as a bound.

**No member may land outside the staging directory.** Entry names are
attacker-controlled text: `../../../etc/cron.d/x`, `C:\\Windows\\System32\\x`,
a name that is a symlink to somewhere else. `safe_member_path` resolves the
candidate and refuses anything that escapes, and refusing is reported as a
finding rather than logged and skipped.

**The budget is shared by the whole tree, not by each archive.** A bomb does
not need one enormous member: it can be a thousand archives of a thousand
entries, each individually reasonable. Depth, entry count, total bytes written
and wall-clock time are therefore carried in one `Budget` down the recursion,
and the first one to run out stops the walk and says so.

**The pipeline recurses, not this module.** An extractor that called
`analyse` would import the pipeline that imports it, and would own a budget
that spans files it cannot see. This module stages members into a directory
the pipeline created and will delete, and records what it staged. The walk
belongs to whoever owns the tree.

**Nothing is executed, and nothing is decompressed in place.** Members are
written to a temporary directory under the pipeline's control and removed when
the scan of them finishes, successfully or not.
"""

from __future__ import annotations

import hashlib
import html
import io
import itertools
import mmap
import re
import shutil
import struct
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .base import RandomAccessExtractor
from .config import config_bool, config_int, config_list
from .models import machine_fault, mk_finding, reason
from . import (cab, chm, disk, inno, installers, mail, msi, nsis, onenote, passwords, pyinstaller, rar, resources,
               rtf, scripts, sevenzip, sfx,
               vdisk, volumes, xlm, zips)
from .embedded import Decoded

#: Families this extractor will open. 7z and RAR were thought to need a
#: third-party decompressor, an optional dependency that unpacks hostile
#: input, until v0.7.39 and v0.7.46.
ARCHIVE_FAMILIES = ("zip", "gzip", "tar", *vdisk.KINDS, "rtf", "onenote", "chm", "cab",
                    "7z", "xz", "bzip2", "zstd", "rar", "mail", "tnef", "activemime")

FINDING_KEY = "archive_member"


class _Slice(io.RawIOBase):
    """Part of an open file, as a file of its own: what `zipfile` reads a ZIP
    kept inside a program's resources through, without copying it out."""

    def __init__(self, handle, start: int, length: int):
        super().__init__()
        self._handle, self._start, self._length, self._at = handle, start, length, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._at

    def seek(self, offset: int, whence: int = 0) -> int:
        base = {0: 0, 1: self._at, 2: self._length}[whence]
        self._at = max(0, min(self._length, base + offset))
        return self._at

    def readinto(self, buffer) -> int:
        size = min(len(buffer), self._length - self._at)
        if size <= 0:
            return 0
        self._handle.seek(self._start + self._at)
        chunk = self._handle.read(size)
        buffer[:len(chunk)] = chunk
        self._at += len(chunk)
        return len(chunk)


def _reader(handle):
    """`read(offset, size)` over an open file."""
    def read(offset: int, size: int) -> bytes:
        if offset < 0 or size <= 0:
            return b""
        handle.seek(offset)
        return handle.read(size)
    return read


def _inflated(handle, bits: int):
    decoder = zlib.decompressobj(bits)
    while not decoder.eof:
        piece = decoder.unconsumed_tail or handle.read(65536)
        if not piece:
            raise EOFError("the data stops before its own end")
        out = decoder.decompress(piece, 262144)
        if out:
            yield out


@dataclass
class Budget:
    """What the whole recursion may spend, not what one archive may.

    One of these is created by the top-level `analyse` call and handed to
    every nested one. A thousand archives of a thousand small entries is the
    same attack as one enormous entry, and a per-archive limit does not see
    it.
    """

    max_depth: int = 6
    max_entries: int = 1000
    max_total_bytes: int = 268435456        # 256 MiB written across the tree
    max_member_bytes: int = 67108864        # 64 MiB for any single member
    min_ratio_bytes: int = 1048576          # below this, ratio is not judged
    max_ratio: int = 200                    # uncompressed:compressed
    #: Entries looked at, of any kind, across the tree. `max_entries` bounds
    #: what is unpacked; this bounds what is merely listed. They are two
    #: limits because the first one never saw a directory, an encrypted
    #: member or a tar link, and an archive made of nothing else walked past
    #: it: 3,000 encrypted entries against a cap of 10 were all recorded, and
    #: `truncated` stayed false.
    max_listed: int = 10000
    #: The largest ZIP central directory opened at all. `zipfile` parses the
    #: whole directory inside its own constructor, before any loop or budget
    #: here runs: 200,000 empty entries in a 17 MB file cost 114 MB to open.
    max_directory_bytes: int = 4194304
    deadline: float | None = None
    #: Passwords that came with what is looked at, and the seconds left to try
    #: them in, of the whole tree.
    keys: passwords.Keys = field(default_factory=passwords.Keys)
    password_seconds: list[float] = field(default_factory=lambda: [20.0])

    entries_used: int = 0
    listed_used: int = 0
    bytes_used: int = 0
    #: Why the walk stopped early, if it did. Carried into the report, because
    #: a scan that ran out of budget is thinner than one that did not and the
    #: reader cannot tell the difference from the findings alone.
    exhausted: list[str] = field(default_factory=list)

    #: Files unpacked so far by (name, bytes, depth): where each is, and its
    #: hash once that was asked for. And what each came to, by its hash.
    unpacked: dict[tuple[str, int, int], list[list[str | None]]] = field(default_factory=dict)
    analysed: dict[tuple[str, str, int], Any] = field(default_factory=dict)

    def seen_before(self, path: Path, size: int, depth: int) -> tuple[str, str] | None:
        """(where, hash) of a file under the same name with the same bytes
        that was unpacked at this depth already; if there is none, this one
        is the first."""
        known = self.unpacked.setdefault((path.name, size, depth), [])
        mine = _hash_of(path) if known else None
        for one in known:
            if one[1] is None:
                one[1] = _hash_of(Path(str(one[0])))
            if one[1] is not None and one[1] == mine:
                return str(one[0]), one[1]
        known.append([str(path), mine])
        return None

    def note(self, reason: str) -> None:
        if reason not in self.exhausted:
            self.exhausted.append(reason)

    def out_of_time(self) -> bool:
        if self.deadline is not None and time.monotonic() > self.deadline:
            self.note("time limit reached")
            return True
        return False

    def take_entry(self) -> bool:
        if self.entries_used >= self.max_entries:
            self.note(f"entry limit of {self.max_entries} reached")
            return False
        self.entries_used += 1
        return True

    def take_listing(self) -> bool:
        """Whether one more entry of any kind may be looked at."""
        if self.listed_used >= self.max_listed:
            self.note(f"listing limit of {self.max_listed} entries reached")
            return False
        self.listed_used += 1
        return True

    def room_for(self, want: int) -> int:
        """How many bytes this member may be given, which may be none."""
        left = self.max_total_bytes - self.bytes_used
        if left <= 0:
            self.note(f"total byte limit of {self.max_total_bytes} reached")
            return 0
        return min(want, left, self.max_member_bytes)

    def spend(self, used: int) -> None:
        self.bytes_used += used


def _hash_of(path: Path) -> str | None:
    try:
        with path.open("rb") as handle:
            digest = hashlib.sha256()
            while block := handle.read(1 << 20):
                digest.update(block)
            return digest.hexdigest()
    except OSError:
        return None


def budget_from(config: dict[str, Any]) -> Budget:
    """A budget built from validated config, with the clock started."""
    seconds = config_int(config, "archive_max_seconds", 60)
    return Budget(
        max_depth=config_int(config, "archive_max_depth", 6),
        max_entries=config_int(config, "archive_max_entries", 1000),
        max_total_bytes=config_int(config, "archive_max_total_bytes", 268435456),
        max_member_bytes=config_int(config, "archive_max_member_bytes", 67108864),
        min_ratio_bytes=config_int(config, "archive_ratio_floor_bytes", 1048576),
        max_ratio=config_int(config, "archive_max_ratio", 200),
        max_listed=config_int(config, "archive_max_listed_entries", 10000),
        max_directory_bytes=config_int(config, "archive_max_directory_bytes", 4194304),
        deadline=time.monotonic() + seconds,
        keys=passwords.Keys(tuple(str(word) for word in config_list(config, "archive_passwords", []))),
        password_seconds=[float(config_int(config, "archive_password_seconds", 20))],
    )


def safe_member_path(root: Path, name: str) -> Path | None:
    """Where a member may be written, or `None` if it may not be.

    The third use of a primitive this project keeps rewriting, after
    `loganalysis._safe_path` and claude-recon-agent's wordlist roots, which is
    why it is here rather than inside the one caller.

    Refused: an absolute path in either POSIX or Windows spelling, a drive
    letter, a UNC path, any `..` segment, an empty or dot-only name, and
    anything whose resolved location is not under `root`. The last check is
    the one that matters, because the others can be spelled in ways nobody
    enumerates correctly - mixed separators, `..` after a symlink, a name
    that is harmless until the filesystem normalises it.
    """
    if not name or name in (".", ".."):
        return None
    # Windows spellings first: a POSIX path parser treats `C:\x` as one
    # relative filename, which is how an absolute path survives a check that
    # only asked PurePosixPath.
    windows = PureWindowsPath(name)
    if windows.is_absolute() or windows.drive or name.startswith("\\\\"):
        return None
    posix = PurePosixPath(name.replace("\\", "/"))
    if posix.is_absolute() or any(part == ".." for part in posix.parts):
        return None

    candidate = (root / posix).resolve()
    root = root.resolve()
    if candidate != root and root not in candidate.parents:
        return None
    return candidate


#: Names Windows maps to a device rather than a file, in any case and with any
#: extension. A member written as `NUL` was discarded by the device, then
#: failed `is_file()`, and was skipped without a word.
_WINDOWS_DEVICES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{n}" for n in range(1, 10)} | {f"LPT{n}" for n in range(1, 10)}
    | {f"COM{n}" for n in "\u00b9\u00b2\u00b3"} | {f"LPT{n}" for n in "\u00b9\u00b2\u00b3"})

#: Characters no Windows filename may hold. `:` is the one that matters most:
#: `a.pdf:hidden` writes an alternate data stream onto `a.pdf`.
_WINDOWS_FORBIDDEN = set('<>:"|?*') | {chr(c) for c in range(32)}


def staging_name(raw_name: str, limit: int = 120) -> str:
    """The base name a member is written under, safe on any filesystem.

    Only the last component of the sample's name, because each member already
    has a directory of its own. The extension survives, since
    `extension_mismatch` reads it and a member renamed to `member` would hide
    exactly the disguise that rule exists to find. Everything a filesystem
    would reinterpret is neutralised: forbidden characters, a trailing dot or
    space that Windows silently strips, and device names.
    """
    base = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join("_" if ch in _WINDOWS_FORBIDDEN else ch for ch in base)
    base = base.rstrip(". ")
    if not base:
        return "member"
    if base.split(".", 1)[0].upper() in _WINDOWS_DEVICES:
        base = "_" + base
    if len(base) > limit:
        stem, dot, suffix = base.rpartition(".")
        if dot and 0 < len(suffix) <= 16:
            base = stem[: limit - len(suffix) - 1] + "." + suffix
        else:
            base = base[:limit]
    return base


def central_directory_bytes(path) -> int | None:
    """How large a ZIP says its central directory is, read without opening it.

    `zipfile` parses the whole directory in its constructor, so this has to
    run first and has to agree with it exactly: a check that read a different
    end record from the one `zipfile` then uses would guard nothing. So it
    asks `zipfile`'s own end-record reader, and falls back to a minimal
    parser only if a future Python removes that private function. A test
    holds the two to the same answer. `None` means no end record was found,
    in which case `zipfile` will refuse the file itself.

    The size is a claim by the sample, and that is safe here in one
    direction: `zipfile` reads exactly this many bytes of directory, so a
    file that understates it is parsed less, not more.
    """
    if hasattr(path, "read"):
        # A ZIP inside another file, through a window onto it.
        try:
            reader = getattr(zipfile, "_EndRecData", None)
            if reader is not None:
                record = reader(path)
                return None if record is None else int(record[zipfile._ECD_SIZE])
            return _central_directory_bytes_fallback(path)
        except (OSError, struct.error, IndexError, ValueError):
            return None
    try:
        with path.open("rb") as handle:  # binary API
            reader = getattr(zipfile, "_EndRecData", None)
            if reader is not None:
                record = reader(handle)
                return None if record is None else int(record[zipfile._ECD_SIZE])
            return _central_directory_bytes_fallback(handle)
    except (OSError, struct.error, IndexError, ValueError):
        return None


def _central_directory_bytes_fallback(handle) -> int | None:
    """The end-record search, for a Python whose `zipfile` no longer exposes it."""
    handle.seek(0, 2)
    size = handle.tell()
    start = max(size - 65535 - 22, 0)
    handle.seek(start)
    tail = handle.read()
    at = tail.rfind(b"PK\x05\x06")
    if at < 0 or len(tail) - at < 22:
        return None
    directory = struct.unpack_from("<L", tail, at + 12)[0]
    locator = at - 20
    if locator >= 0 and tail[locator:locator + 4] == b"PK\x06\x07":
        offset = struct.unpack_from("<Q", tail, locator + 8)[0]
        handle.seek(offset)
        record = handle.read(56)
        if len(record) == 56 and record[:4] == b"PK\x06\x06":
            directory = struct.unpack_from("<Q", record, 40)[0]
    return directory


class _Damaged(Exception):
    """A member stopped reading part way: how much of it was written."""

    def __init__(self, written: int, reason: str):
        super().__init__(reason)
        self.written, self.reason = written, reason


class _Unopened(io.RawIOBase):
    """Stands for a member that could not be opened, so that it costs only
    itself: reading it fails, and is recorded like any other damage."""

    def __init__(self, exc: Exception):
        self._exc = exc

    def read(self, size: int = -1) -> bytes:
        raise self._exc


def _copy_bounded(source, target: Path, budget: Budget,
                  chunk: int = 262144) -> tuple[int, bool]:
    """Write a member out, stopping at whatever the budget allows.

    Returns the bytes written and whether the member was truncated. The cap is
    what ends the read: a declared size is a claim by the sample, and this is
    the function a zip bomb is aimed at.
    """
    allowed = budget.room_for(budget.max_member_bytes)
    if allowed <= 0:
        return 0, True
    written = 0
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as out:
        failed: Exception | None = None
        truncated = False
        while written < allowed:
            try:
                block = source.read(min(chunk, allowed - written))
            except Exception as exc:    # the member's fault, not the disk's
                failed = exc
                break
            if not block:
                break
            out.write(block)
            written += len(block)
        if failed is None:
            try:
                truncated = bool(source.read(1))
            except Exception as exc:
                failed = exc
    budget.spend(written)
    if failed is not None:
        raise _Damaged(written, zips.describe(failed)) from failed
    return written, truncated


#: What a Packager object's file must be called for opening it to run it.
_RUNNABLE_EXTENSIONS = (".exe", ".scr", ".com", ".pif", ".cpl", ".dll", ".msi", ".bat",
                        ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
                        ".ps1", ".lnk", ".jar", ".chm", ".reg")

#: And what is a disk once it is opened, whose files have no mark of where they
#: came from.
_LOCKED_AWAY = _RUNNABLE_EXTENSIONS + (".iso", ".img", ".vhd", ".vhdx", ".url", ".docm", ".xlsm", ".one")
#: Files that somebody reads, or that hand a password to an unpacker.
_TEXTS = (".txt", ".htm", ".html", ".md", ".nfo", ".diz", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".wsf", ".ini",
          ".url", ".log", ".csv", ".rtf")
_MOST_SAID = 1 << 20

#: What a file is most likely for, by its name: Windows runs it, it can
#: carry something that runs, or it is only looked at. Any other name comes
#: before the last of these.
_RUNS = _RUNNABLE_EXTENSIONS + (".pyd", ".sys", ".ocx", ".appx", ".msix", ".url", "vbaproject.bin")
#: What says what kind of container this is, which decides how it is read.
_DECIDES = ("[content_types].xml", "meta-inf/manifest.mf", "androidmanifest.xml")
_CARRIES = (".doc", ".docx", ".docm", ".dot", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlam",
            ".ppt", ".pptx", ".pptm", ".ppsm", ".rtf", ".pdf", ".one", ".htm", ".html", ".svg",
            ".zip", ".cab", ".iso", ".img", ".vhd", ".vhdx", ".tar", ".tgz", ".gz", ".rar", ".7z",
            ".eml", ".msg", ".rels", ".elf", ".so", ".sh", ".py")
_INERT = (".txt", ".md", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp",
          ".css", ".json", ".csv", ".ttf", ".otf", ".woff", ".woff2", ".wav", ".mp3", ".ogg",
          ".mp4", ".avi", ".mo", ".po", ".pyc", ".pdb", ".log", ".ini", ".cfg", ".yml", ".yaml")


#: What an icon, a bitmap, a PNG, a GIF and a JPEG start with.
_PICTURES = (b"\x00\x00\x01\x00", b"BM", b"\x89PNG", b"GIF8", b"\xff\xd8\xff")


def _urgency(name: str) -> int:
    name = str(name).lower().rstrip(". ")
    return (-1 if name.endswith(_DECIDES) else 0 if name.endswith(_RUNS) else 1 if name.endswith(_CARRIES)
            else 3 if name.endswith(_INERT) or name.endswith("/") else 2)


class _Queue:
    """A container's files, in the order they are opened.

    That is the container's own order while the budget covers them all. When
    it does not, what Windows runs comes first and what is only looked at
    comes last: 1,500 text files in front of a dropper used to be all that
    was opened, and the report read as clean (v0.7.35). A name is the
    sample's to choose, but a file has to have the right one to be run by
    whoever opens it.

    Then too, the last quarter of the budget is kept from files that neither
    run nor carry anything by their names, because what was opened may have
    files of its own: a OneNote page beside 1,500 text files was opened, and
    the program on it was not.
    """

    def __init__(self, items, budget: Budget, data: dict[str, Any],
                 name=lambda item: item.name, size=lambda item: item.size or 0,
                 runs=lambda item: False, unreadable=lambda item: False):
        self._urgency = lambda item: 0 if runs(item) else _urgency(name(item))
        self._unreadable = unreadable
        self.items = list(items)
        self.at = 0
        self._data, self._budget = data, budget
        self._short = False
        if len(self.items) > budget.max_entries - budget.entries_used or \
                sum(map(size, self.items)) > budget.max_total_bytes - budget.bytes_used:
            self.items.sort(key=self._urgency)
            self._short = True
        data.setdefault("_queues", []).append(self)

    def __iter__(self):
        for self.at, item in enumerate(self.items):
            if self.spent(item):
                return
            yield item
        self.at = len(self.items)

    def spent(self, item) -> bool:
        """Whether `item` is to be left, so that what was opened can be."""
        budget = self._budget
        if not self._short or self._urgency(item) < 2:
            return False
        for used, most, what in ((budget.entries_used, budget.max_entries, "entry"),
                                 (budget.bytes_used, budget.max_total_bytes, "total byte")):
            if 4 * used >= 3 * most:
                budget.note(f"{what} limit of {most} reached, less a quarter kept for what "
                            "the opened files hold")
                self._data["truncated"] = True
                return True
        return False

    def left(self) -> int:
        """How many files that run, or can carry one that does, were not
        opened: the one the walk stopped at too, unless some of it was."""
        entries = self._data["entries"]
        at = self.at + bool(entries and entries[-1].get("staged"))
        return sum(1 for item in self.items[at:]
                   if self._urgency(item) < 2 and not self._unreadable(item))


class _Left:
    """Stands in for a `_Queue` whose choice was made beforehand."""

    def __init__(self, count: int):
        self.count = count

    def left(self) -> int:
        return self.count


def _within(items: list[Any], budget: Budget, unreadable) -> tuple[set[int], int]:
    """Which of `items` to open, by `id`, under what is left of the budget,
    and how many that run or carry something are not among them. The order is
    `_Queue`'s, a quarter kept back from the rest included."""
    entries = budget.max_entries - budget.entries_used
    room = budget.max_total_bytes - budget.bytes_used
    items = [item for item in items if not unreadable(item)]
    if len(items) <= entries and sum(min(i.size, budget.max_member_bytes) for i in items) <= room:
        return {id(item) for item in items}, 0
    chosen, left = set(), 0
    for item in sorted(items, key=lambda item: _urgency(item.name)):
        rest = _urgency(item.name) >= 2
        size = min(item.size, budget.max_member_bytes)
        if entries - 1 < (budget.max_entries // 4 if rest else 0) or \
                room - size < (budget.max_total_bytes // 4 if rest else 0):
            left += not rest
            continue
        entries, room = entries - 1, room - size
        chosen.add(id(item))
    return chosen, left


def _until_it_breaks(members, data: dict[str, Any]):
    """The files a container lists, as far as its list reads: one that stops
    in the middle still has the files before it."""
    try:
        yield from members
    except Exception as exc:
        data["parse_errors"].append(
            f"members: the list of files stops reading part way ({type(exc).__name__})")


class ArchiveExtractor(RandomAccessExtractor):
    """List and stage the members of a container, under a shared budget.

    Produces no findings about what is *inside* a member: the pipeline
    analyses each staged file and attaches the result as a child report. What
    this extractor reports is the container's own behaviour - an entry that
    tries to escape, a ratio that only a bomb reaches, an encrypted member
    nothing can read, and everything the budget refused.
    """

    name = "archive"

    def applies_to(self, path: Path, ctx: dict[str, Any],
                   config: dict[str, Any]) -> bool:
        if not config_bool(config, "archive_recursion", True):
            return False
        family = ctx.get("family")
        return (family in ARCHIVE_FAMILIES or bool(ctx.get("disk_image"))
                or ctx.get("container") in ("pyinstaller", "msi", "document") or bool(ctx.get("resource_archives"))
                or bool(ctx.get("embedded_programs")) or bool(ctx.get("written_files"))
                or bool(ctx.get("overlay_archives")))

    def parse(self, path: Path, ctx: dict[str, Any],
              config: dict[str, Any]) -> dict[str, Any]:
        family = ctx.get("family")
        budget: Budget = ctx.get("budget") or budget_from(config)
        depth = ctx.get("depth", 0)
        staging = ctx.get("staging")

        data: dict[str, Any] = {
            "format": family,
            "entries": [],
            "staged": [],
            "member_count": 0,
            "encrypted_members": 0,
            "refused": [],
            "parse_errors": [],
            "truncated": False,
        }

        if depth >= budget.max_depth:
            budget.note(f"depth limit of {budget.max_depth} reached")
            data["too_deep"] = True
            data["parse_errors"].append(
                f"depth: {depth} is at the configured limit, so the members "
                f"of this container were not unpacked")
            return data

        budget.keys.name(path.name)
        if ctx.get("written_files"):
            # Something written as text, so this is a page or a script, and what
            # it says to whoever opens it is for what it builds.
            budget.keys.sent = True
            with path.open("rb") as handle:
                budget.keys.text(handle.read(_MOST_SAID).decode("utf-8", "replace"), passwords.PAGE)
        data["_finder"] = passwords.Finder(budget.keys, budget.password_seconds, budget.out_of_time)
        data["_depth"] = depth
        beside = data["_beside"] = volumes.Beside(path, staged=depth > 0)
        if staging is None:
            data["parse_errors"].append(
                "staging: no directory was provided, so members were listed "
                "and not unpacked")

        try:
            if ctx.get("disk_image"):
                # Something else by how it starts, and a disk image to Windows.
                self._disk(path, ctx["disk_image"], Path(staging) if staging else None, budget, data)
            if data["truncated"]:
                pass
            elif family == "zip":
                self._zip(self._whole(None, data) or self._cut_zip(data) or path,
                          Path(staging) if staging else None, budget, data)
            elif family == "gzip":
                self._gzip(path, Path(staging) if staging else None, budget, data)
            elif family == "7z":
                with path.open("rb") as handle:
                    self._sevenzip(self._whole(handle, data) or handle,
                                   Path(staging) if staging else None, budget, data)
            elif family == "rar":
                with path.open("rb") as handle:
                    self._rar(self._whole(handle, data) or handle,
                              Path(staging) if staging else None, budget, data)
            elif family in ("xz", "bzip2", "zstd"):
                self._stream(path, family, Path(staging) if staging else None, budget, data)
            elif family == "rtf":
                self._rtf(path, Path(staging) if staging else None, budget, data, config)
            elif family == "onenote":
                self._onenote(path, Path(staging) if staging else None, budget, data, config)
            elif family == "chm":
                self._chm(path, Path(staging) if staging else None, budget, data, config)
            elif family == "cab":
                with path.open("rb") as handle:
                    self._cabinet(cab.Window(handle, 0, ctx.get("size") or path.stat().st_size),
                                  "", Path(staging) if staging else None, budget, data, config)
            elif ctx.get("container") == "document" or family in ("mail", "tnef", "activemime"):
                if ctx.get("container") == "document":
                    data["format"] = "document"
                self._document(path, ctx, Path(staging) if staging else None, budget, data, config)
                if family == "mail" and not data["truncated"]:      # and what is outside of its parts
                    if ctx.get("overlay_archives"):
                        self._overlay_archives(path, ctx, Path(staging) if staging else None, budget, data, config)
                    if ctx.get("written_files") and not data["truncated"]:
                        self._written_files(ctx, Path(staging) if staging else None, budget, data)
            elif ctx.get("container") == "msi":
                data["format"] = "msi"
                self._package(path, ctx, Path(staging) if staging else None, budget, data)
            elif (ctx.get("container") == "pyinstaller" or ctx.get("resource_archives")
                  or ctx.get("embedded_programs") or ctx.get("written_files")
                  or ctx.get("overlay_archives")):
                if ctx.get("container") == "pyinstaller":
                    data["format"] = "pyinstaller"
                    self._pyinstaller(path, ctx, Path(staging) if staging else None, budget, data)
                if ctx.get("resource_archives") and not data["truncated"]:
                    if data["format"] != "pyinstaller":
                        data["format"] = "resources"
                    self._resource_archives(path, ctx, Path(staging) if staging else None,
                                            budget, data, config)
                if ctx.get("overlay_archives") and not data["truncated"]:
                    if data["format"] not in ("pyinstaller", "resources"):
                        data["format"] = "appended"
                    self._overlay_archives(path, ctx, Path(staging) if staging else None,
                                           budget, data, config)
                if ctx.get("embedded_programs") and not data["truncated"]:
                    if data["format"] not in ("pyinstaller", "resources", "appended"):
                        data["format"] = "programs"
                    self._embedded_programs(path, ctx, Path(staging) if staging else None,
                                            budget, data)
                if ctx.get("written_files") and not data["truncated"]:
                    if data["format"] not in ("pyinstaller", "resources", "appended",
                                              "programs"):
                        data["format"] = "text"
                    self._written_files(ctx, Path(staging) if staging else None, budget, data)
            elif family in vdisk.KINDS:
                self._disk(path, family, Path(staging) if staging else None, budget, data)
            elif family == "tar":
                self._tar(path, Path(staging) if staging else None, budget, data)
        except Exception as exc:
            # A container that will not open is a fact about the sample, not a
            # failure of the scan: a truncated ZIP and a PE wearing a .zip
            # extension both land here.
            data["parse_errors"].append(f"{family}: {reason(exc)}")
            if machine_fault(exc):
                data["unwritten_members"] = data.get("unwritten_members", 0) + 1
                data.setdefault("_unwritten", reason(exc))

        beside.close()
        finder = data.pop("_finder", None)
        if finder is not None:
            if finder.found:
                data["password_was"] = sorted(set(finder.found.values()))
            if finder.gave_up:
                data["parse_errors"].append("passwords: not all that may be one were tried in the time there is")
        if budget.keys.sent and (data["encrypted_members"] or data.get("opened_members")):
            data["sent"] = True
        self._said(data, budget.keys)
        for key in ("_opened", "_depth", "_beside", "_disks"):
            data.pop(key, None)
        queues = data.pop("_queues", [])
        data["unopened_files"] = (
            sum(queue.left() for queue in queues) if data["truncated"] else 0)
        damage = data.pop("_damage", [])
        data["damaged_members"] = len(damage)
        if damage:
            data["parse_errors"].append(
                f"members: {len(damage)} member(s) could not be read to the end, the first "
                f"because of {damage[0]}; each was analysed as far as it was read")
        unwritten = data.pop("_unwritten", None)
        if unwritten:
            data["parse_errors"].append(
                f"unpacking: {data['unwritten_members']} member(s) could not be unpacked on this "
                f"computer and were not analysed, the first because of {unwritten}")
        if data.get("unsound_members"):
            data["parse_errors"].append(
                f"members: {data['unsound_members']} member(s) are not the size or do not have "
                "the checksum the archive gives; they were analysed as they are")
        if data.get("oversized_members"):
            data["parse_errors"].append(
                f"members: {data['oversized_members']} member(s) larger than "
                f"archive_max_member_bytes ({budget.max_member_bytes}) were analysed "
                "only up to it")
        if budget.exhausted:
            data["parse_errors"].extend(f"budget: {why}" for why in budget.exhausted)

        # What kind of container this turned out to be, read from the member
        # names rather than from the extension. A DOCX, a JAR and an APK are
        # all ZIP files, and the magic number cannot tell them apart - which
        # is why a corpus of 58 real documents reported `zip 58` and nothing
        # more useful.
        data["container_kind"] = _container_kind(data["entries"])
        data["duplicate_names"], data["case_collisions"] = _name_collisions(data["entries"])
        decoys = _folder_decoys(data["entries"])
        if decoys:
            data["folder_decoys"] = decoys
        data["macro_project"] = _has_macro_project(data["entries"])
        if data["container_kind"] == "ooxml":
            # Read now, while the parts are still staged: the directory is
            # deleted once the members have been analysed.
            data["relationships"] = external_relationships(data["staged"])
            sheets = xlm.from_parts(_staged_reader(data["staged"]),
                                    [str(m.get("inside", "")) for m in data["staged"]])
            data["parse_errors"].extend(sheets["problems"])
            data["xlm"] = xlm.describe(sheets)
            data["dde"] = dde_fields(data["staged"])
            if data["dde"]["partial_parts"]:
                data["parse_errors"].append(
                    f"fields: {data['dde']['partial_parts']} part(s) larger than "
                    "was read, so a DDE field past that point would not be seen")
            if data["dde"]["truncated"]:
                data["parse_errors"].append(
                    "fields: more DDE fields than were kept, so the list is partial")
            if data["truncated"] and not data["dde"]["fields"]:
                data["parse_errors"].append(
                    "fields: the listing stopped at the budget, so finding no "
                    "DDE field is not evidence that there is none")
            if data["relationships"]["truncated"]:
                data["parse_errors"].append(
                    "relationships: more external relationships than were kept, "
                    "so the list is partial")
            if data["truncated"] and not data["relationships"]["external"]:
                # The macro caveat's reasoning: a document built to put the
                # part that carries its remote template after the point the
                # budget stops would otherwise read as having none.
                data["parse_errors"].append(
                    "relationships: the listing stopped at the budget, so finding "
                    "no external relationship is not evidence that there is none")
        # Where the members are in the container, for the YARA extractor: a
        # match that lies wholly inside members is the members' to report.
        # Kept out of the report; it is offsets, but there can be thousands.
        ctx["member_extents"] = data.pop("_member_extents", [])
        data["macro_capable_name"] = (
            path.suffix.lower() in config_list(config, "macro_capable_extensions", []))
        if data["truncated"] and not data["macro_project"] and family == "zip":
            # Absence of evidence. The listing stopped early, so "no macro
            # project" means "none among the members we got to", and a
            # container built to put its VBA last would read as clean.
            data["parse_errors"].append(
                "members: the listing stopped at the budget, so finding no "
                "macro project is not evidence that there is none")
        return data

    @staticmethod
    def _said(data: dict[str, Any], keys: passwords.Keys) -> None:
        """Look for passwords in the texts among what was unpacked, before any
        of it is analysed: one may be for the file beside it."""
        read = 0
        for member in data["staged"]:
            name = str(member.get("inside") or "")
            if data["format"] != "ooxml":
                keys.name(name)
            if not name.lower().endswith(_TEXTS) or read >= 64:
                continue
            try:
                with open(member["path"], "rb") as handle:
                    raw = handle.read(_MOST_SAID)
            except OSError:
                continue
            read += 1
            text = scripts.decode(raw)
            if text is not None:
                keys.text(text, passwords.MESSAGE if data["format"] in ("mail", "tnef") else passwords.BESIDE)

    # One reader per format. Each one yields the same shape so the findings
    # below do not have to know which container they came from.

    def _zip(self, path, staging: Path | None, budget: Budget,
             data: dict[str, Any], prefix: str = "", floor: int = 0) -> None:
        """`path` is a file's path, or a file object over a ZIP inside one,
        whose members are named under `prefix`. Files that its directory does
        not list are looked for from `floor`."""
        # Before `zipfile` is constructed, because construction is where the
        # cost is: it parses the whole central directory into memory, and no
        # loop below can take that back.
        directory = central_directory_bytes(path)
        if directory is not None and directory > budget.max_directory_bytes:
            budget.note(f"central directory larger than "
                        f"{budget.max_directory_bytes} bytes")
            data["truncated"] = True
            data["parse_errors"].append(
                f"zip: central directory of {directory} bytes is larger than "
                f"archive_max_directory_bytes ({budget.max_directory_bytes}), "
                "so the archive was not opened")
            return
        if hasattr(path, "read"):
            self._zip_members(path, staging, budget, data, prefix, floor)
        else:
            with Path(path).open("rb") as handle:
                self._zip_members(handle, staging, budget, data, prefix)

    def _zip_members(self, handle, staging: Path | None, budget: Budget,
                     data: dict[str, Any], prefix: str, floor: int = 0) -> None:
        archive = zips.Archive(handle, disks=data.pop("_disks", None), finder=data.get("_finder"))
        hidden = archive.unlisted(max(0, budget.max_listed - budget.listed_used), floor)
        if archive.has_directory and hidden:
            data["unlisted_members"] = data.get("unlisted_members", 0) + len(hidden)
        data["parse_errors"].extend(archive.problems)
        if prefix.startswith("appended") and rar.script(archive.comment):
            self._comment(archive.comment, staging, budget, data, prefix)
        if archive.comment:
            budget.keys.text(archive.comment.decode("utf-8", "replace"), passwords.COMMENT)
        shut = sorted((m for m in archive.listed + hidden if m.encrypted and not m.is_directory and m.size),
                      key=lambda m: m.stored or 0)
        # Whether any opens is asked of the smallest, before what to open first
        # is decided.
        opens = any(self._unlocked(archive, member, budget) is not None for member in shut[:3])
        for member in _Queue(archive.listed + hidden, budget, data,
                             unreadable=lambda m: m.encrypted and not opens):
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            if member.is_directory:
                continue
            data["member_count"] += 1
            encrypted = archive.is_encrypted(member)
            entry = {
                "name": _display(prefix + member.name),
                "declared_size": member.size,
                "compressed_size": member.stored,
                "encrypted": encrypted,
            }
            if not member.listed and archive.has_directory:
                entry["unlisted"] = True
            if encrypted:
                content = self._unlocked(archive, member, budget) if opens else None
                if content is None:
                    data["encrypted_members"] += 1
                    entry["staged"] = False
                    data["entries"].append(entry)
                    continue
                data["opened_members"] = data.get("opened_members", 0) + 1
            else:
                try:
                    content = archive.contents(member, budget.max_member_bytes)
                except Exception as exc:
                    content = _Unopened(exc)
            self._stage(content, prefix + member.name, entry, staging, budget, data)
            if data["truncated"]:
                return

    @staticmethod
    def _unlocked(archive: zips.Archive, member: zips.Member, budget: Budget):
        try:
            return archive.unlocked(member, budget.max_member_bytes)
        except (ValueError, struct.error, IndexError, EOFError, TimeoutError):
            return None

    def _tar(self, path: Path, staging: Path | None, budget: Budget,
             data: dict[str, Any]) -> None:
        # "r:" is a TAR and nothing else. Left to choose, `tarfile` tries each
        # compression on a TAR it cannot read, and LZMA takes the first file's
        # name for a header: "0.txt" asked for a dictionary of 2 GB (v0.7.35).
        # `ignore_zeros` looks past a header that does not read, and past the
        # end of a TAR with another joined to it, as `tar -i` does.
        with tarfile.open(path, "r:", ignore_zeros=True) as archive:  # binary API
            found, stopped, seen = [], False, 0
            for member in _until_it_breaks(archive, data):
                seen += 1
                # `TarFile` keeps every member it has read in a list, so the
                # listing limit is also what bounds its memory.
                if budget.out_of_time() or not budget.take_listing():
                    stopped = True
                    break
                if not member.isfile():
                    # Symlinks, hard links, devices and FIFOs. Named rather
                    # than followed: a link is a path the sample chose, and
                    # following one is how an extractor writes outside itself
                    # without any `..` appearing anywhere.
                    if member.issym() or member.islnk():
                        data["refused"].append(
                            {"name": _display(member.name), "reason": "link entry"})
                    continue
                found.append(member)
            if not seen:
                data["parse_errors"].append("tar: no header in it reads")
            for member in _Queue(found, budget, data):
                data["member_count"] += 1
                entry = {
                    "name": _display(member.name),
                    "declared_size": member.size,
                    "compressed_size": None,
                    "encrypted": False,
                }
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                data.setdefault("_member_extents", []).append((member.offset_data, member.size))
                self._stage(handle, member.name, entry, staging, budget, data)
                if data["truncated"] or budget.out_of_time():
                    data["truncated"] = True
                    return
            data["truncated"] = data["truncated"] or stopped

    def _gzip(self, path: Path, staging: Path | None, budget: Budget,
              data: dict[str, Any]) -> None:
        # A gzip stream is one member and carries no entry list. The stored
        # name is optional and is a name the sample chose, so it goes through
        # the same path check as any other.
        stored = _gzip_stored_name(path) or (path.stem or "member")
        data["member_count"] += 1
        entry = {
            "name": _display(stored),
            "declared_size": None,
            "compressed_size": path.stat().st_size,
            "encrypted": False,
        }
        with zips.Gunzip(path.open("rb")) as handle:
            self._stage(handle, stored, entry, staging, budget, data)

    def _stream(self, path: Path, family: str, staging: Path | None, budget: Budget,
                data: dict[str, Any]) -> None:
        """One file under one compression, as gzip is, with no name in it."""
        data["member_count"] += 1
        name = path.stem or "member"
        entry = {"name": _display(name), "declared_size": None,
                 "compressed_size": path.stat().st_size, "encrypted": False}
        with zips.Unpacked(path.open("rb"), family) as handle:
            self._stage(handle, name, entry, staging, budget, data)

    def _sevenzip(self, handle, staging: Path | None, budget: Budget,
                  data: dict[str, Any], prefix: str = "") -> None:
        """The files of a 7z, in the order they are packed: most are one
        stream, so what is worth opening is chosen before any is."""
        try:
            archive = sevenzip.Archive(handle, data.get("_finder"))
        except sevenzip.Encrypted as exc:
            data["encrypted_members"] += 1
            data["parse_errors"].append(f"7z: {exc}, so not even names are known")
            return
        files = [m for m in archive.members if not m.is_directory]
        archive.unlock()
        chosen, left = _within(files, budget, lambda m: m.encrypted and not archive.unlocked)
        data["_queues"] = [*data.get("_queues", []), _Left(left)]
        for member in files:
            if member.encrypted and not archive.unlocked or member.folder is None:
                if not budget.take_listing():
                    data["truncated"] = True
                    return
                data["member_count"] += 1
                data["encrypted_members"] += member.encrypted
                data["entries"].append({
                    "name": _display(prefix + member.name), "declared_size": member.size,
                    "compressed_size": None, "encrypted": member.encrypted, "staged": False})
        for member, content in archive.contents(budget.out_of_time):
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": _display(prefix + member.name), "declared_size": member.size,
                     "compressed_size": None, "encrypted": member.encrypted}
            if member.encrypted:
                data["opened_members"] = data.get("opened_members", 0) + 1
            if id(member) not in chosen:
                data["truncated"] = True
                data["entries"].append({**entry, "staged": False})
                continue
            self._stage(content, prefix + member.name, entry, staging, budget, data)
        if data["truncated"]:
            budget.note("more in the archive than may be opened, so what runs came first")

    def _whole(self, handle, data: dict[str, Any]):
        """This file and those it goes on in as one, or `None` when there are
        no others."""
        beside = data["_beside"]
        parts = beside.plain()
        if len(parts) < 2:
            return None
        data["volumes"] = {"read": len(parts)}
        return volumes.Joined([beside.handle(part) for part in parts])

    def _cut_zip(self, data: dict[str, Any]):
        """A ZIP that was cut, as one, or `None` when it was not or the other
        parts are not there: then its files are looked for in this one alone."""
        beside = data["_beside"]

        def before(path: Path) -> int:
            return installers.cut_zip(_reader(beside.file(path)), path.stat().st_size)
        last = beside.path.suffix.lower() == ".zip" and before(beside.path) > 0
        if not last and _reader(beside.file(beside.path))(0, 4) != b"PK\x07\x08":
            return None
        parts, whole = beside.zip_parts(before)
        data["volumes"] = {"read": len(parts)}
        if not whole:
            data["parse_errors"].append(
                "zip: one part of several, and not all of them are beside it, so its files "
                "were looked for in what there is")
        joined = volumes.Joined([beside.handle(part) for part in parts])
        if whole:
            data["_disks"] = joined.starts
        return joined if len(parts) > 1 else None

    def _follow(self, archive: rar.Archive, budget: Budget, data: dict[str, Any]) -> None:
        """The volumes after this one that are beside it."""
        beside = data["_beside"]
        part = beside.path

        def find(number: int):
            nonlocal part
            for part in beside.after(part, archive.numbered) if number < volumes.MOST else []:
                yield beside.handle(part)
        read = archive.follow(find, budget.out_of_time, volumes.is_first(part.name))
        data["volumes"] = {"read": read + 1}
        if archive.missing:
            data["parse_errors"].append(
                "rar: one volume of several, and the next is not beside it: a file that "
                "goes on in it is read as far as it goes, and what else is in it is not known")

    def _rar(self, handle, staging: Path | None, budget: Budget,
             data: dict[str, Any], prefix: str = "") -> None:
        """The files of a RAR, in the order they are packed, as with a 7z. Its
        comment is a member too: in one that unpacks itself it says what is
        run, and `prefix` is given for those."""
        try:
            archive = rar.Archive(handle, data.get("_finder"))
        except rar.Encrypted as exc:
            data["encrypted_members"] += 1
            data["parse_errors"].append(f"rar: {exc}, so not even names are known")
            return
        data["parse_errors"].extend(f"rar: {note}" for note in archive.notes)
        if archive.volume:
            self._follow(archive, budget, data)
        if archive.damaged_headers:
            data["parse_errors"].append(
                f"rar: {archive.damaged_headers} header(s) do not have the checksum they "
                "give, and were read as they are")
        elsewhere = sum(m.begins_before for m in archive.members)
        if elsewhere:
            data["parse_errors"].append(
                f"rar: one volume of several: {elsewhere} file(s) begin in the one before "
                "and cannot be read from here")
        comment = archive.comment(budget.out_of_time)
        if comment:
            budget.keys.text(comment.decode("utf-8", "replace"), passwords.COMMENT)
        hidden = archive.version and archive._headers is not None
        archive.unlock(budget.out_of_time)
        if comment:
            self._comment(comment, staging, budget, data, prefix)
        elif any(not m.version and m.method for m in archive.comments):
            data["parse_errors"].append("rar: its comment is packed by a method that is not read")

        def named(member: rar.Member) -> str:
            return prefix + (f"{member.of}:{member.name}" if member.stream else member.name)

        files = [m for m in archive.members if not m.is_directory]
        chosen, left = _within(files, budget, lambda m: not archive.readable(m))
        data["_queues"] = [*data.get("_queues", []), _Left(left)]
        for member in files:
            if id(member) in chosen:
                continue
            if not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            data["encrypted_members"] += member.encrypted and not member.key
            data["truncated"] = data["truncated"] or archive.readable(member)
            if member.link:
                data["refused"].append({"name": _display(named(member)), "reason": "link entry"})
            data["entries"].append({
                "name": _display(named(member)), "declared_size": member.size,
                "compressed_size": member.packed, "encrypted": member.encrypted, "staged": False})
        for member, content in archive.contents(lambda m: id(m) in chosen, budget.out_of_time):
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": _display(named(member)), "declared_size": member.size,
                     "compressed_size": member.packed, "encrypted": member.encrypted or hidden}
            if entry["encrypted"]:
                data["opened_members"] = data.get("opened_members", 0) + 1
            place = prefix + member.name
            if member.stream:
                # A stream has no folder, so a name with one leads out of the
                # file it belongs to (CVE-2025-8088).
                own = re.split(r"[\\/]", member.name)
                if len(own) > 1:
                    data["refused"].append({"name": entry["name"],
                                            "reason": "path escapes the container"})
                place = f"{prefix}{member.of} stream/{own[-1] or 'stream'}"
            self._stage(content, place, entry, staging, budget, data)
            if budget.bytes_used >= budget.max_total_bytes:
                return
        if data["truncated"]:
            budget.note("more in the archive than may be opened, so what runs came first")

    def _comment(self, comment: bytes, staging: Path | None, budget: Budget,
                 data: dict[str, Any], prefix: str) -> None:
        script = rar.script(comment) if prefix else {}
        if script:
            data["rar_script"] = sfx.from_script(script)
        self._text(prefix + ("archive script.txt" if script else "archive comment.txt"), comment,
                   staging, budget, data)

    def _text(self, name: str, text: bytes, staging: Path | None, budget: Budget,
              data: dict[str, Any]) -> None:
        if budget.out_of_time() or not budget.take_listing():
            data["truncated"] = True
            return
        data["member_count"] += 1
        self._stage(io.BytesIO(text), name,
                    {"name": name, "declared_size": len(text), "compressed_size": None,
                     "encrypted": False}, staging, budget, data)

    def _settings(self, read, archive: int, staging: Path | None, budget: Budget,
                  data: dict[str, Any], prefix: str) -> None:
        """What the 7z behind a program starts, from the settings 7-Zip's
        module reads. Read first: they are small, and say what the rest is for."""
        found, text, is_module = sfx.seven_zip(read, archive)
        if text or is_module:
            # Of two in one program, the one that starts more.
            data["sfx_settings"] = max(data.get("sfx_settings") or found, found,
                                       key=lambda said: said["starts"])
        if is_module and not found["starts"]:
            data["_unsaid"] = prefix + "setup.exe"
        if text:
            self._text(prefix + "archive settings.txt", text, staging, budget, data)

    def _disk(self, path: Path, kind: str, staging: Path | None, budget: Budget,
              data: dict[str, Any]) -> None:
        """A disk image of any kind, read by `vdisk.py` through one handle.

        The image says where every member is; each offset is checked against
        the image and `ExtentReader` cannot read outside it. The hidden flag
        is kept, because which files Explorer shows is the point of the shape
        `_disk_findings` looks for.
        """
        data["disk_image"] = kind
        size = path.stat().st_size
        extents = data.setdefault("_member_extents", [])
        with path.open("rb") as image:
            read = _reader(image)
            found, stopped = [], False
            for member in _until_it_breaks(vdisk.members(kind, read, size, data["parse_errors"]), data):
                # Listed to the end before any is opened, so that what runs is
                # opened first wherever it is: a thousand texts in front of a
                # program were all there was to see of a disk (v0.7.52).
                if budget.out_of_time() or len(found) >= _MOST_ON_DISK:
                    stopped = True
                    break
                found.append(member)
            for member in _Queue(found, budget, data):
                if not budget.take_listing():
                    data["truncated"] = True
                    break
                data["member_count"] += 1
                entry = {
                    "name": _display(member.name),
                    "declared_size": member.size,
                    "compressed_size": None,
                    "encrypted": member.encrypted,
                    "hidden": member.hidden,
                }
                if member.unshown:
                    entry["not_shown"] = True
                extents.extend((start, length) for start, length in member.extents if start != disk.HOLE)
                if member.encrypted:
                    data["encrypted_members"] += 1
                    entry["staged"] = False
                    data["entries"].append(entry)
                    continue
                place = member.name
                if member.of:
                    # A stream of a file, which has a name like `a.txt:b.exe`.
                    place = f"{member.of} stream/{re.split(r'[:/]', member.name)[-1] or 'stream'}"
                self._stage(member.unpack(read) if member.unpack else
                            disk.ExtentReader(image, member.extents, size),
                            place, entry, staging, budget, data)
                if data["truncated"] or budget.out_of_time():
                    data["truncated"] = True
                    return
            data["truncated"] = data["truncated"] or stopped

    def _document(self, path: Path, ctx: dict[str, Any], staging: Path | None, budget: Budget,
                  data: dict[str, Any], config: dict[str, Any]) -> None:
        """The files in a Word, Excel, PowerPoint or Outlook file of the old
        kind, and the document itself when it is encrypted and opens without a
        password. `office.py` finds them, and `mail.py` those in a message."""
        from . import office        # which needs `ole`, which needs this

        inside = ctx.pop("carried", None)
        if inside is None:
            return
        kinds = data["carried"] = dict(getattr(inside, "counts", {}))
        mailed = isinstance(inside, mail.Outline)
        if mailed:
            data["parse_errors"].extend(f"{data['format']}: {one}" for one in inside.problems)
        if inside.shut:
            data["parse_errors"].append(f"document: encrypted, and stays shut: {inside.shut}")
        extents = data.setdefault("_member_extents", [])

        def stage(one) -> bool:
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return False
            data["member_count"] += 1
            if one.what == "decrypted":     # what it is called says what it should be
                one.name += path.suffix
            entry = {"name": _display(one.name), "declared_size": len(one.content), "compressed_size": None,
                     "encrypted": False, "what": one.what}
            if not mailed:
                kinds[one.what] = kinds.get(one.what, 0) + 1
            if getattr(one, "names", 1) > 1:
                entry["names"] = one.names
            extents.extend(one.places)
            self._stage(io.BytesIO(one.content), one.name, entry, staging, budget, data)
            return not data["truncated"]
        if inside.kept is not None:
            for one in _Queue(inside.kept, budget, data, size=lambda one: len(one.content)):
                if not stage(one):
                    return
            return
        read = inside.size if mailed else 0
        with path.open("rb") as handle, mmap.mmap(handle.fileno(), read, access=mmap.ACCESS_READ) as mapped:
            if mailed:
                for one in inside.again(mapped, []):
                    if one.what not in ("picture", "readable") and not stage(one):
                        return
                return
            document = office.Document(mapped, config_int(config, "ole_max_directory_entries", 8192))
            for one in office.carried(document, inside.finder):
                if not stage(one):
                    return
            data["parse_errors"].extend(document.problems)

    def _rtf(self, path: Path, staging: Path | None, budget: Budget,
             data: dict[str, Any], config: dict[str, Any]) -> None:
        """The objects embedded in an RTF, each payload staged as a member.

        `rtf.py` decodes them; what it hands back is an OLE2 compound file,
        or for a Packager object the packaged file under its own name, and
        each is analysed as a child like any other member.
        """
        cap = config_int(config, "rtf_max_bytes", 67108864)
        with path.open("rb") as handle:
            body = handle.read(cap + 1)
        if len(body) > cap:
            data["parse_errors"].append(f"rtf: read the first {cap} bytes of a longer document")
            body = body[:cap]
        found, payloads = rtf.members(
            body, config_int(config, "rtf_max_object_bytes", 67108864), data["parse_errors"])
        data["rtf"] = {"objects": [obj.describe() for obj in found]}
        for name, payload in payloads:
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": _display(name), "declared_size": len(payload),
                     "compressed_size": None, "encrypted": False}
            self._stage(io.BytesIO(payload), name, entry, staging, budget, data)
            if data["truncated"]:
                return

    def _onenote(self, path: Path, staging: Path | None, budget: Budget,
                 data: dict[str, Any], config: dict[str, Any]) -> None:
        """The files embedded in a OneNote section, each staged as a member.

        `onenote.py` finds where each file's bytes are and what extension the
        section gives it; the member is named for both, so a child analysis
        and `extension_mismatch` see the name Windows would open it by.
        """
        cap = config_int(config, "onenote_max_bytes", 268435456)
        with path.open("rb") as handle:
            body = handle.read(cap + 1)
        if len(body) > cap:
            data["parse_errors"].append(f"onenote: read the first {cap} bytes of a longer section")
            body = body[:cap]
        found = onenote.files(body, data["parse_errors"])
        # Extension and size only. What the content is, a child analysis
        # says: a program filed as `report.pdf` is that member's
        # `extension_mismatch`, as it would be in a ZIP.
        data["onenote"] = {"files": [{"extensions": [e for e in item.extensions if e],
                                      "bytes": item.length,
                                      "runnable": any(_runnable(e) for e in item.extensions)}
                                     for item in found]}
        extents = data.setdefault("_member_extents", [])
        for item in found:
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            name = onenote.member_name(item)
            entry = {"name": _display(name), "declared_size": item.length,
                     "compressed_size": None, "encrypted": False}
            extents.append((item.offset, item.length))
            self._stage(io.BytesIO(body[item.offset:item.offset + item.length]),
                        name, entry, staging, budget, data)
            if data["truncated"]:
                return

    def _chm(self, path: Path, staging: Path | None, budget: Budget,
             data: dict[str, Any], config: dict[str, Any]) -> None:
        """The files in a Compiled HTML Help file, each staged as a member.

        `chm.py` reads the directory and decompresses the LZX section; each
        page, script and image is then analysed as a child under its own
        name. The two shapes only the container sees, an HTML Help control
        told to run a program and a program carried inside, are counted
        here for `_chm_findings`.
        """
        cap = config_int(config, "chm_max_bytes", 67108864)
        with path.open("rb") as handle:
            body = handle.read(cap + 1)
        if len(body) > cap:
            data["parse_errors"].append(f"chm: read the first {cap} bytes of a longer help file")
            body = body[:cap]
        found = chm.members(body, config_int(config, "chm_max_decompressed_bytes", 67108864),
                            data["parse_errors"])
        pages = [m for m in found if m.name.lower().endswith((".htm", ".html", ".xhtml"))]
        commands = [program for m in pages for program in chm.shortcut_commands(m.data)]
        data["chm"] = {
            "files": len(found),
            "pages": len(pages),
            "scripted_pages": sum(1 for m in pages if _SCRIPT_TAG.search(m.data[:4 << 20])),
            "shortcut_commands": commands,
            "programs": sum(1 for m in found if m.data[:2] == b"MZ"),
        }
        for member in found:
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": _display(member.name), "declared_size": len(member.data),
                     "compressed_size": None, "encrypted": False}
            self._stage(io.BytesIO(member.data), member.name, entry, staging, budget, data)
            if data["truncated"]:
                return

    def _pyinstaller(self, path: Path, ctx: dict[str, Any], staging: Path | None,
                     budget: Budget, data: dict[str, Any]) -> None:
        """The files a PyInstaller program carries, each staged as a member.

        The scripts the author wrote are there as compiled code, beside the
        Python runtime, extension modules and data files; each is analysed as
        a child under its own name. Entries with no bytes of their own (run
        time options, dependencies on another program's files, all stored
        empty) are counted and not staged.
        """
        signature = ctx.get("certificate_range")
        size = ctx.get("size") or path.stat().st_size
        package = pyinstaller.locate(path, size, signature[0] if signature else None)
        if package is None:
            data["parse_errors"].append("pyinstaller: the archive's cookie no longer reads")
            return
        found = pyinstaller.members(path, package, data["parse_errors"])
        kinds: dict[str, int] = {}
        for member in found:
            label = pyinstaller.KINDS.get(member.kind, "other")
            kinds[label] = kinds.get(label, 0) + 1
        data["pyinstaller"] = {
            "python": package.python,
            "library": package.library,
            "members": len(found),
            "kinds": kinds,
            # What the author wrote, as opposed to PyInstaller's own boot
            # scripts and run-time hooks, whose names it chooses.
            "scripts": [_display(m.name) for m in found
                        if m.kind == "s" and not m.name.startswith("pyi")][:32],
            "unreadable": 0,
        }
        # The author's scripts are the program, whatever they are called.
        for member in _Queue([m for m in found if m.stored], budget, data,
                             runs=lambda m: m.kind == "s"):
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": _display(member.name), "declared_size": member.size,
                     "compressed_size": member.stored, "encrypted": False}
            content = pyinstaller.read(path, member, budget.max_member_bytes)
            if content is None:
                data["pyinstaller"]["unreadable"] += 1
                data["parse_errors"].append("pyinstaller: a compressed member does not inflate")
                entry["staged"] = False
                data["entries"].append(entry)
                continue
            body, longer = content
            if longer:
                # One byte past the allowance, so the copy below sees a member
                # larger than it may write and says so.
                body += b"\x00"
            self._stage(io.BytesIO(body), member.name, entry, staging, budget, data)
            if data["truncated"]:
                return

    def _cabinet(self, source: "cab.Window", prefix: str, staging: Path | None,
                 budget: Budget, data: dict[str, Any], config: dict[str, Any]) -> None:
        """The files in a cabinet, each cut from its folder's decompressed
        bytes and staged as a member named under `prefix`."""
        try:
            cabinet = cab.read(source)
        except cab.CabError as exc:
            data["parse_errors"].append(f"cab: {exc}")
            return
        limit = config_int(config, "cab_max_decompressed_bytes", 67108864)
        info = data.setdefault("cab", {"cabinets": 0, "folders": 0, "files": 0,
                                       "compression": {}, "unread_files": 0})
        info["cabinets"] += 1
        info["folders"] += len(cabinet.folders)
        info["files"] += len(cabinet.members)
        for index in range(len(cabinet.folders)):
            kind = cabinet.compression(index)
            info["compression"][kind] = info["compression"].get(kind, 0) + 1
        # Folder by folder, because each is one compressed stream.
        folders: dict[int, list[Any]] = {}
        for member in _Queue(cabinet.members, budget, data).items:
            folders.setdefault(member.folder, []).append(member)
        queue = data["_queues"][-1]
        queue.items = [m for members in folders.values() for m in members]
        passed = 0
        for index, members in folders.items():
            queue.at, passed = passed, passed + len(members)
            if not 0 <= index < len(cabinet.folders):
                continue
            if budget.out_of_time():
                data["truncated"] = True
                break
            needed = min(limit, max(m.offset + m.size for m in members))
            try:
                content = cab.folder_bytes(source, cabinet, index, needed)
            except cab.CabError as exc:
                data["parse_errors"].append(str(exc))
                info["unread_files"] += len(members)
                for member in members:
                    data["entries"].append({"name": _display(prefix + member.name),
                                            "declared_size": member.size,
                                            "compressed_size": None, "encrypted": False,
                                            "staged": False})
                continue
            begins = cabinet.folders[index][0]
            data.setdefault("_member_extents", []).append(
                (source.start + begins, cabinet.ends[index] - begins))
            for queue.at, member in enumerate(members, passed - len(members)):
                if queue.spent(member):
                    break
                if budget.out_of_time() or not budget.take_listing():
                    data["truncated"] = True
                    break
                data["member_count"] += 1
                body = content[member.offset:member.offset + member.size]
                if len(body) < member.size:
                    info["unread_files"] += 1
                entry = {"name": _display(prefix + member.name), "declared_size": member.size,
                         "compressed_size": None, "encrypted": False}
                self._stage(io.BytesIO(body), prefix + member.name, entry, staging, budget, data)
                if data["truncated"]:
                    break
            if data["truncated"]:
                break
        if info["unread_files"]:
            data["parse_errors"].append(
                f"cab: {info['unread_files']} file(s) were read only in part or not at all")
        data["parse_errors"].extend(dict.fromkeys(cabinet.problems))

    def _resource_archives(self, path: Path, ctx: dict[str, Any], staging: Path | None,
                           budget: Budget, data: dict[str, Any],
                           config: dict[str, Any]) -> None:
        """The ZIPs and cabinets a program keeps in its resources, opened
        where they lie and each file in them staged as a member, named under
        "resource N.zip/" or "resource N.cab/"."""
        found = ctx.get("resource_archives") or []
        described = []
        with path.open("rb") as handle:
            if any(kind == "cab" for _, _, kind in found):
                read = _reader(handle)
                starts, text = sfx.iexpress(resources.named(read, path.stat().st_size, sfx.IEXPRESS))
                if starts:
                    data["sfx_settings"] = starts
                if text:
                    self._text("package settings.txt", text, staging, budget, data)
            for number, (offset, length, kind) in enumerate(found, start=1):
                if data["truncated"]:
                    break
                before = data["member_count"]
                prefix = f"resource {number}.{kind}/"
                try:
                    if kind == "zip":
                        self._zip(_Slice(handle, offset, length), staging, budget, data, prefix)
                    else:
                        self._cabinet(cab.Window(handle, offset, length), prefix, staging,
                                      budget, data, config)
                except Exception as exc:
                    data["parse_errors"].append(
                        f"resources: archive {number} ({kind}): {type(exc).__name__}: {exc}")
                described.append({"kind": kind, "bytes": length,
                                  "files": data["member_count"] - before})
        data["resource_archives"] = described

    def _overlay_archives(self, path: Path, ctx: dict[str, Any], staging: Path | None,
                          budget: Budget, data: dict[str, Any],
                          config: dict[str, Any]) -> None:
        """What `carve.py` found in a program: archives, installers' data and
        compressed programs. Each file is a member, named under "appended
        N.7z/", or "inside N.7z/" for one that is not behind the program."""
        described = []
        opened, looked = [], False
        if ctx.get("family") == "unknown":
            data["carried_by"] = "file"
        data["_opened"] = opened
        # One in a program carried whole is that program's.
        programs = [(p["offset"], p["offset"] + p["length"]) for p in ctx.get("embedded_programs") or []
                    if p["length"] and not p["key_bytes"]]
        with path.open("rb") as handle:
            read = _reader(handle)
            behind = installers.overlay_start(read)
            for number, found in enumerate(ctx["overlay_archives"], start=1):
                kind, start, end = found.kind, found.start, found.end
                if data["truncated"]:
                    break
                if any(low <= found.first < high for low, high in opened) or \
                        any(low < found.first < high for low, high in programs):
                    continue
                short = {"7-Zip": "7z", "cabinet": "cab", "Inno Setup": "inno", "gzip": "gz",
                         "bzip2": "bz2"}.get(kind, kind.lower())
                where = "appended" if found.first >= behind > 0 else "inside"
                prefix = f"{where} {number}.{short}/"
                if short == "7z" and not looked:
                    looked = True
                    self._settings(read, start, staging, budget, data, prefix)
                before = data["member_count"]
                try:
                    if short == "7z":
                        self._sevenzip(_Slice(handle, start, end - start), staging, budget, data,
                                       prefix)
                    elif short == "rar":
                        self._rar(_Slice(handle, start, end - start), staging, budget, data,
                                  prefix)
                    elif short == "cab":
                        self._cabinet(cab.Window(handle, start, end - start), prefix, staging,
                                      budget, data, config)
                    elif short == "zip":
                        # Files it does not list are looked for from where the
                        # program ends, or from the end of what was opened.
                        floor = max([min(found.first, behind or found.first)]
                                    + [high for _, high in opened if high <= found.first])
                        self._zip(_Slice(handle, start, end - start), staging, budget, data,
                                  prefix, max(0, floor - start))
                    elif short == "inno":
                        self._inno(read, end, staging, budget, data, prefix)
                    elif short == "nsis":
                        self._nsis(read, start, end, staging, budget, data, prefix)
                    else:
                        self._one(_Slice(handle, start, end - start), short, f"{where} {number}",
                                  staging, budget, data)
                except Exception as exc:
                    if machine_fault(exc):
                        raise
                    data["parse_errors"].append(f"appended: {kind}: {reason(exc)}")
                files = data["member_count"] - before
                described.append({"kind": kind, "bytes": end - found.first, "files": files,
                                  "opened": bool(files)})
                if files:
                    opened.append((found.first, end))
        # What 7-Zip's module starts when nothing says what.
        unsaid = data.pop("_unsaid", None)
        if unsaid and any(e["name"].lower() == unsaid for e in data["entries"]):
            data["sfx_settings"] = {**data["sfx_settings"], "starts": max(1, data["sfx_settings"]["starts"])}
        data["appended_archives"] = described

    def _one(self, handle, kind: str, name: str, staging: Path | None, budget: Budget,
             data: dict[str, Any]) -> None:
        """A package kept whole, or one compressed file with no name."""
        if kind == "msi":
            name += ".msi"
        elif kind in ("zlib", "deflate"):
            handle = sevenzip.Pieces(_inflated(handle, 15 if kind == "zlib" else -15))
        elif kind == "gz":
            handle = zips.Gunzip(handle)
        else:
            handle = zips.Unpacked(handle, {"bz2": "bzip2"}.get(kind, kind))
        if budget.out_of_time() or not budget.take_listing():
            data["truncated"] = True
            return
        data["member_count"] += 1
        entry = {"name": name, "declared_size": None, "compressed_size": None, "encrypted": False}
        self._stage(handle, name, entry, staging, budget, data)

    def _package(self, path: Path, ctx: dict[str, Any], staging: Path | None,
                 budget: Budget, data: dict[str, Any]) -> None:
        """The files in an MSI: its cabinets, and what it runs or shows while
        it installs them."""
        size = ctx.get("size") or path.stat().st_size
        extents = data.setdefault("_member_extents", [])
        with path.open("rb") as handle:
            # Its names say nothing of what it runs, so by not being the
            # picture that most of the others are.
            read = _reader(handle)
            tables = {name: disk.ExtentReader(handle, places, size).read(msi._MOST_TABLE)
                      for name, _, places in ctx.get("package_tables") or []}
            found = []
            try:
                later, taken, lines = msi.starts(tables)
                data["msi"] = {"starts_by_itself": later, "takes_over": taken}
                if lines:
                    found.append(("startup.txt", "\n".join(lines)))
            except (ValueError, struct.error) as exc:
                data["parse_errors"].append(f"msi: what is to start later does not read ({reason(exc)})")
            try:
                found = msi.actions(tables) + found
            except (ValueError, struct.error) as exc:
                data["parse_errors"].append(f"msi: what it runs does not read ({reason(exc)})")
            for name, text in found:
                if not budget.take_listing():
                    data["truncated"] = True
                    return
                body = text.encode("utf-8", "replace")
                data["member_count"] += 1
                entry = {"name": name, "declared_size": len(body), "compressed_size": None,
                         "encrypted": False}
                self._stage(io.BytesIO(body), name, entry, staging, budget, data)
                if data["truncated"]:
                    return
            runs = {name for name, _, places in ctx["package_streams"]
                    if places and not read(places[0][0], 8).startswith(_PICTURES)}
            for name, length, places in _Queue(ctx["package_streams"], budget, data,
                                               name=lambda s: s[0], size=lambda s: s[1],
                                               runs=lambda s: s[0] in runs):
                if budget.out_of_time() or not budget.take_listing():
                    data["truncated"] = True
                    return
                data["member_count"] += 1
                entry = {"name": _display(name), "declared_size": length,
                         "compressed_size": None, "encrypted": False}
                extents.extend(places)
                self._stage(disk.ExtentReader(handle, places, size), name, entry, staging,
                            budget, data)
                if data["truncated"]:
                    return

    def _inno(self, read, end: int, staging: Path | None, budget: Budget,
              data: dict[str, Any], prefix: str) -> None:
        """The files an Inno Setup installer writes, with the text of its
        script and the program that does the installing as two more."""
        try:
            installer = inno.Installer(read, end)
        except inno.Encrypted as exc:
            data["encrypted_members"] += 1
            data["parse_errors"].append(f"appended: {exc}, so not even names are known")
            return
        installer.name_files()
        engine = installer.engine()
        for name, body in (("installer script.txt", installer.text.encode("utf-8", "replace")),
                           ("setup engine.exe", engine or b"")):
            if not body:
                continue
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": _display(prefix + name), "declared_size": len(body),
                     "compressed_size": None, "encrypted": False}
            self._stage(io.BytesIO(body), prefix + name, entry, staging, budget, data)
            if data["truncated"]:
                return
        # The rows have a hash each, so what is there twice is known before
        # any of it is unpacked, and is given room only once.
        first: dict[tuple[str, bytes], Any] = {}
        for file in installer.files:
            if not (file.encrypted or file.elsewhere):
                first.setdefault((file.name, file.digest), file)
        chosen, left = _within(list(first.values()), budget, lambda f: False)
        again = [file for file in installer.files if not (file.encrypted or file.elsewhere)
                 and first[file.name, file.digest] is not file]
        repeats = {id(file) for file in again}
        data.setdefault("_queues", []).append(_Left(left))
        away = 0
        for file in installer.files:
            if id(file) in chosen or id(file) in repeats:
                continue
            if not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            data["encrypted_members"] += file.encrypted
            away += file.elsewhere
            data["entries"].append({"name": _display(prefix + file.name), "declared_size": file.size,
                                    "compressed_size": None, "encrypted": file.encrypted,
                                    "staged": False})
            data["truncated"] = data["truncated"] or not (file.encrypted or file.elsewhere)
        if away:
            data["parse_errors"].append(
                f"appended: {away} of the installer's files are in another file beside it")
        if data["truncated"]:
            budget.note("more in the installer than may be opened, so what runs came first")
        short, data["truncated"] = data["truncated"], False
        there: dict[tuple[str, bytes], dict[str, Any]] = {}
        for file, content in installer.contents(lambda f: id(f) in chosen, budget.out_of_time):
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": _display(prefix + file.name), "declared_size": file.size,
                     "compressed_size": None, "encrypted": False}
            self._stage(content, prefix + file.name, entry, staging, budget, data)
            if entry.get("staged") and not entry.get("truncated") and content.sound:
                there[file.name, file.digest] = entry
            if data["truncated"]:
                return
        for file in again:
            if not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = there.get((file.name, file.digest))
            if entry is None:       # its first was not unpacked, and is said not to be
                data["entries"].append({"name": _display(prefix + file.name), "declared_size": file.size,
                                        "compressed_size": None, "encrypted": False, "staged": False})
                continue
            data["entries"].append({**entry, "repeated": True})
        data["truncated"] = short

    def _nsis(self, read, start: int, end: int, staging: Path | None, budget: Budget,
              data: dict[str, Any], prefix: str) -> None:
        """The files an NSIS installer writes, and the strings of its script
        as one more. How long a file is comes out only as it is read, so they
        are taken as they are stored, and the last quarter of the budget is
        kept from the ones that neither run nor carry anything."""
        installer = nsis.Installer(read, start, end)
        names = list(installer.names.values())
        # As `_Queue` does, for a container whose sizes are not known.
        short = len(names) > budget.max_entries - budget.entries_used
        left = 0
        data.setdefault("_queues", []).append(tally := _Left(0))
        found = itertools.chain(
            [("installer script.txt", None, iter([installer.text.encode("utf-8", "replace")]))]
            if installer.text else [], installer.files(budget.out_of_time))
        for name, size, pieces in found:
            runs = _urgency(name) < 2
            if data["truncated"]:
                # Nothing more is unpacked. What is left is counted from the
                # names, which are all known.
                left += runs
                continue
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                left += runs
                break
            data["member_count"] += 1
            entry = {"name": _display(prefix + name), "declared_size": size,
                     "compressed_size": None, "encrypted": False}
            spent = 4 * budget.bytes_used >= 3 * budget.max_total_bytes or \
                (short and 4 * budget.entries_used >= 3 * budget.max_entries)
            if spent and not runs:
                data["entries"].append({**entry, "staged": False})
                data["passed_over"] = data.get("passed_over", 0) + 1
                continue
            self._stage(sevenzip.Pieces(pieces), prefix + name, entry, staging, budget, data)
            left += runs and data["truncated"] and not entry["staged"]
        if data.pop("passed_over", 0):
            data["truncated"] = True
            budget.note("more in the installer than may be opened, so what runs came first")
        tally.count = left

    def _embedded_programs(self, path: Path, ctx: dict[str, Any], staging: Path | None,
                           budget: Budget, data: dict[str, Any]) -> None:
        """The whole programs `embedded` found inside this one, each decoded
        and staged as "program N.exe" or "program N.dll", N counting in file
        order (v0.7.33).

        One inside another is left for the outer one's own analysis to find,
        and one inside an archive already opened here is that archive's
        member. A program that says it is longer than what is left of the
        file is analysed as far as the file goes, and said to be cut short.
        """
        size = ctx.get("size") or path.stat().st_size
        opened = [(start, start + length)
                  for start, length, _ in ctx.get("resource_archives") or []]
        opened.extend(data.get("_opened") or [])
        if ctx.get("container") == "pyinstaller":
            signature = ctx.get("certificate_range")
            package = pyinstaller.locate(path, size, signature[0] if signature else None)
            if package:
                opened.append((package.start, package.start + package.length))
        info = data["embedded_programs"] = {"opened": 0, "nested": 0, "cut_short": 0,
                                            "unreadable": 0}
        with path.open("rb") as handle:
            for number, program in enumerate(ctx["embedded_programs"], start=1):
                start = program["offset"]
                if any(lo <= start < hi for lo, hi in opened):
                    info["nested"] += 1
                    continue
                if budget.out_of_time() or not budget.take_listing():
                    data["truncated"] = True
                    return

                left, length = size - start, program["length"]
                if length is None:
                    info["unreadable"] += 1
                    data["parse_errors"].append(
                        f"programs: the headers of program {number} do not say how long it is")
                    continue
                if length > left:
                    info["cut_short"] += 1
                    data["parse_errors"].append(
                        f"programs: program {number} is cut short by the end of the file")
                    length = left
                opened.append((start, start + length))
                kind = "dll" if program["library"] else "exe"
                name = f"program {number}.{kind}"
                data["member_count"] += 1
                entry = {"name": name, "declared_size": length, "compressed_size": None,
                         "encrypted": False}
                source = Decoded(handle, start, length, program["key"], program["keeps_zeros"])
                self._stage(source, name, entry, staging, budget, data)
                info["opened"] += bool(entry["staged"])
                if data["truncated"]:
                    return

    def _written_files(self, ctx: dict[str, Any], staging: Path | None, budget: Budget,
                       data: dict[str, Any]) -> None:
        """The files `written.py` read out of text, under names it gives them."""
        for name, body in ctx["written_files"]:
            if budget.out_of_time() or not budget.take_listing():
                data["truncated"] = True
                return
            data["member_count"] += 1
            entry = {"name": name, "declared_size": len(body), "compressed_size": None,
                     "encrypted": False}
            self._stage(io.BytesIO(body), name, entry, staging, budget, data)
            if data["truncated"]:
                return

    def _stage(self, handle, raw_name: str, entry: dict[str, Any],
               staging: Path | None, budget: Budget, data: dict[str, Any]) -> None:
        if not budget.take_entry():
            data["truncated"] = True
            entry["staged"] = False
            data["entries"].append(entry)
            return

        if staging is None:
            entry["staged"] = False
            data["entries"].append(entry)
            return

        if safe_member_path(staging, raw_name) is None:
            # Said, and then analysed like any other (v0.7.42): where it is
            # written below has nothing to do with its name, and a program with
            # such a name is the one to look at.
            data["refused"].append(
                {"name": entry["name"], "reason": "path escapes the container"})

        # Checked above, and then not used. The name does not decide where a
        # member is written. Two entries both called
        # `invoice.pdf` used to share one file, the second overwrote the
        # first, and recursion analysed the second payload twice and the
        # first not at all. On a case-insensitive filesystem `Payload.exe`
        # and `payload.exe` collided the same way without even matching. Each
        # member now gets a slot of its own, and keeps only its base name, so
        # its extension still means what `extension_mismatch` needs it to.
        # Every reader counts a member before staging it, so the count is
        # unique within this container, and each container stages into a
        # directory of its own.
        slot = staging / f"{data['member_count']:06d}"
        target = slot / staging_name(raw_name)
        if target.parent != slot or target.name in ("", ".", ".."):
            raise ValueError("a member's place that is not in its own directory")

        with handle:
            try:
                slot.mkdir(exist_ok=False)
                written, truncated = _copy_bounded(handle, target, budget)
            except (OSError, MemoryError) as exc:
                # This computer's fault, as `_copy_bounded` keeps the member's
                # to itself. What was written is given back, so that a smaller
                # member after this one may still fit (v0.7.36).
                shutil.rmtree(slot, ignore_errors=True)
                data["unwritten_members"] = data.get("unwritten_members", 0) + 1
                data.setdefault("_unwritten", reason(exc))
                entry["staged"] = False
                data["entries"].append(entry)
                return
            except _Damaged as damage:
                # Analysed as far as it was read, which is what is left on
                # the disk of somebody who extracts it.
                written, truncated = damage.written, False
                entry["damaged"] = True
                data.setdefault("_damage", []).append(damage.reason)
        if getattr(handle, "sound", None) is False:
            data["unsound_members"] = data.get("unsound_members", 0) + 1
        entry["bytes_staged"] = written
        entry["truncated"] = truncated
        entry["staged"] = written > 0
        if truncated:
            if budget.bytes_used >= budget.max_total_bytes:
                # Nothing left for the next member, so the walk stops here,
                # and says which limit stopped it.
                budget.note(f"total byte limit of {budget.max_total_bytes} reached")
                data["truncated"] = True
            else:
                # One member over the per-member limit. Until v0.7.6 this
                # stopped the walk too, and an ISO of installer media, which
                # always has one large file, had most of its members never
                # analysed and said only that "the listing stopped". The
                # member is analysed as far as it was written, and the walk
                # goes on under the total budget.
                data["oversized_members"] = data.get("oversized_members", 0) + 1
        if written:
            # Both halves: where the bytes are now, and where they came from.
            # The second is taken from the container rather than from the
            # staging path, because a path is spelled by the filesystem that
            # holds it - on Windows that produced `lib\thing.bin` for a ZIP
            # entry the archive itself calls `lib/thing.bin`, so the same
            # container described itself differently depending on who scanned
            # it.
            member = {"path": str(target), "inside": _inside(raw_name)}
            before = budget.seen_before(target, written, data.get("_depth", 0))
            if before:
                # The same file again, as an installer for two systems has
                # most of its files twice. It is analysed once and reported
                # for both, and costs nothing of what may be written.
                budget.spend(-written)
                target.unlink(missing_ok=True)
                member = {"path": before[0], "inside": member["inside"], "sha256": before[1]}
            data["staged"].append(member)
        data["entries"].append(entry)

    def findings(self, data: dict[str, Any],
                 config: dict[str, Any]) -> list[dict[str, Any]]:
        out = []

        duplicates = (data.get("duplicate_names") or 0) + (data.get("case_collisions") or 0)
        if duplicates:
            # Every one of them was analysed; that is the fix. The finding is
            # the ambiguity that remains: an extractor writes one file per
            # name, so what a person gets by opening this archive depends on
            # which entry their tool keeps, and that need not be the one that
            # looked harmless here. `low`, because appending to a ZIP without
            # rewriting it produces the same shape for an innocent reason.
            out.append(mk_finding(
                self.name, "archive_duplicate_entry",
                f"{duplicates} entr{'y' if duplicates == 1 else 'ies'} share a name "
                f"with another ({data.get('duplicate_names') or 0} exactly, "
                f"{data.get('case_collisions') or 0} by case only); each was "
                "analysed, and an extractor will keep only one", "low",
                evidence=[{"name": "duplicate_names", "value": data.get("duplicate_names") or 0},
                          {"name": "case_collisions", "value": data.get("case_collisions") or 0}]))

        unlisted = data.get("unlisted_members") or 0
        if unlisted:
            out.append(mk_finding(
                self.name, "archive_unlisted_files",
                f"{unlisted} file(s) in this ZIP are not in its directory: some programs "
                "extract them, and others do not show them; each was analysed", "low",
                evidence=[{"name": "unlisted_files", "value": unlisted}]))

        left = data.get("unopened_files") or 0
        if left:
            out.append(mk_finding(
                self.name, "archive_unopened_files",
                f"{left} program(s), script(s), document(s) or archive(s), by their names, were "
                "left unopened when the budget for this file ran out: nothing in this "
                "report says what they are", "low",
                evidence=[{"name": "unopened_files", "value": left}]))

        relationships = data.get("relationships") or {}
        by_type: dict[str, list[dict[str, Any]]] = {}
        for relation in relationships.get("external") or []:
            by_type.setdefault(relation["type"], []).append(relation)
        for kind, relations in sorted(by_type.items()):
            first = relations[0]
            more = f", and {len(relations) - 1} more" if len(relations) > 1 else ""
            hashes = any(r["scheme"] in ("unc", "file") for r in relations)
            if kind == "attachedTemplate":
                key, what = "ooxml_remote_template", "fetches its template from"
            else:
                key, what = "ooxml_external_reference", f"loads an external {kind} from"
            # `low`, every one, for the reason the macro keys are `low`. A
            # corporate template on SharePoint and a linked image on a file
            # share are ordinary, so neither reaches the gate without a
            # measurement. What does not load by itself is `info`.
            out.append(mk_finding(
                self.name, key,
                f"the document {what} {first['target']}{more}"
                + ("; Windows authenticates to a UNC or file target, which hands "
                   "a password hash to whoever serves it" if hashes else ""),
                "low" if first["autoloads"] else "info",
                evidence=[{"name": "count", "value": len(relations)},
                          {"name": "scheme", "value": first["scheme"]},
                          {"name": "part", "value": first["part"]}],
                discriminator=kind))

        out.extend(dde_findings(self.name, "ooxml",
                                (data.get("dde") or {}).get("fields") or []))
        out.extend(xlm.findings(self.name, data.get("xlm") or {}))

        if data.get("macro_project"):
            # Both at `low`, and that is a decision rather than an oversight.
            # A macro-enabled document is ordinary in most organisations, and
            # this project does not put a key at the gate without a false
            # positive rate behind it. The counterfactual over a document
            # corpus is what should raise either of these, not an argument
            # about how bad macros are.
            if data.get("macro_capable_name"):
                out.append(mk_finding(
                    self.name, "ooxml_macros",
                    "the document carries a compiled VBA project, which its "
                    "extension already says it may", "low"))
            else:
                # The more interesting half. `extension_mismatch` is high in
                # this project because content that lies about what it is
                # deserves a human on that alone, and this is the same shape
                # one layer in: the name promises a document that cannot run
                # code and the content carries code. Held at `low` until a
                # corpus says what it costs, which is the same restraint
                # every other key here was given.
                out.append(mk_finding(
                    self.name, "ooxml_macros_unexpected",
                    "the document carries a compiled VBA project, and its "
                    "extension says it should not be able to", "low"))

        for refusal in data.get("refused") or []:
            if refusal["reason"] == "path escapes the container":
                # High, and the second finding in this project to earn it.
                # The argument is `extension_mismatch`'s: content that lies
                # about what it is deserves a human on that alone, and an
                # entry naming a path outside its own container is a lie with
                # no benign reading. A build script that produces one is
                # broken in a way worth knowing about too.
                out.append(mk_finding(
                    self.name, "archive_path_traversal",
                    f"entry {refusal['name']!r} names a path outside the "
                    f"container, which no extractor should honour", "high",
                    evidence=[{"name": "entry_name", "value": refusal["name"]}]))
            else:
                out.append(mk_finding(
                    self.name, "archive_link_entry",
                    f"entry {refusal['name']!r} is a link rather than a file, "
                    f"so it was named and not followed", "low",
                    evidence=[{"name": "entry_name", "value": refusal["name"]}]))

        if data.get("too_deep"):
            out.append(mk_finding(
                self.name, "archive_too_deep",
                "a container inside so many others that it was not opened; nothing ordinary is "
                "packed like that, and nothing here says what is in it", "medium"))

        encrypted = data.get("encrypted_members") or 0
        opened = data.get("opened_members") or 0
        if opened:
            # Ordinary by itself: statements and pay slips are sent like this.
            out.append(mk_finding(
                self.name, "archive_password_given",
                f"{opened} encrypted member(s), opened with a password that was "
                f"{' and '.join(data.get('password_was') or ['found'])}, and examined", "low",
                evidence=[{"name": "opened_members", "value": opened}]))
        locked = sorted({str(entry.get("name") or "").lower().rstrip(". ").rpartition(".")[2]
                         for entry in data.get("entries") or [] if entry.get("encrypted")
                         and str(entry.get("name") or "").lower().rstrip(". ").endswith(_LOCKED_AWAY)})
        if locked and data.get("sent"):
            out.append(mk_finding(
                self.name, "archive_locked_program",
                "an encrypted archive that was sent, in a message or built by a page, with a file in it that "
                f"Windows runs or opens as a disk ({', '.join(locked[:6])}). Encrypted, no mail filter sees it",
                "medium", evidence=[{"name": "kinds", "value": locked[:6]}]))
        if encrypted:
            # Low. An encrypted archive is ordinary; what is not ordinary is
            # that nothing inside it can be examined, which is a fact about
            # the scan rather than about the sample.
            out.append(mk_finding(
                self.name, "archive_encrypted",
                f"{encrypted} encrypted member(s), which cannot be read and "
                f"were not analysed", "low",
                evidence=[{"name": "encrypted_members", "value": encrypted}]))

        out.extend(_disk_findings(self.name, data))
        out.extend(_document_findings(self.name, data))
        out.extend(_rtf_findings(self.name, data))
        out.extend(_onenote_findings(self.name, data))
        out.extend(_chm_findings(self.name, data))
        out.extend(_pyinstaller_findings(self.name, data))
        out.extend(_resource_findings(self.name, data))
        out.extend(_appended_findings(self.name, data))
        out.extend(_msi_findings(self.name, data))
        out.extend(_script_findings(self.name, data))

        decoys = data.get("folder_decoys") or 0
        if decoys:
            # Medium: no computer can have a file and a folder of one name in
            # one place, so nobody packs that by accident, and what is counted
            # has a program or script named after the file in the folder too.
            out.append(mk_finding(
                self.name, "archive_folder_decoy",
                f"{decoys} file(s) here share their name with a folder that holds a program or "
                "script named after them: old versions of WinRAR run that when the file is "
                "opened (CVE-2023-38831)", "medium",
                evidence=[{"name": "files", "value": decoys}]))

        ratio = _expansion_ratio(data)
        floor = config_int(config, "archive_ratio_floor_bytes", 1048576)
        limit = config_int(config, "archive_max_ratio", 200)
        staged = sum(e.get("bytes_staged") or 0 for e in data.get("entries") or [])
        if ratio is not None and staged >= floor and ratio >= limit:
            out.append(mk_finding(
                self.name, "archive_expansion_ratio",
                f"members expand to {ratio:.0f} times the container's size, "
                f"which compression of ordinary content does not reach",
                "medium",
                evidence=[{"name": "expansion_ratio", "value": round(ratio, 1)},
                          {"name": "threshold", "value": limit},
                          {"name": "bytes_staged", "value": staged}]))

        return out


#: Extensions Explorer runs, or hands to something that runs them, when a
#: file is opened from a mounted image.
_LURE_EXTENSIONS = (".lnk",)


#: Files of a disk image that are listed, of which the budget opens a part.
_MOST_ON_DISK = 500_000
_WINDOWS_OWN = re.compile(
    r"(?i)(?:partition \d+/)?(?:system volume information/(?:wpsettings\.dat|indexervolumeguid|tracking\.log)"
    r"|\$recycle\.bin/(?:s-[\d-]+/)?desktop\.ini)")


def _disk_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """What a disk image shows and what it hides.

    The shape every write-up of 2022's ISO campaigns describes: a shortcut
    is the visible file, and what it starts sits beside it with the hidden
    flag set, so a person who mounts the image sees one icon and opens it.
    """
    if not data.get("disk_image"):
        return []
    entries = data.get("entries") or []
    # Not what Windows itself hides on every disk it formats.
    hidden = [e for e in entries if e.get("hidden") and not _WINDOWS_OWN.fullmatch(str(e.get("name") or ""))]
    visible = [e for e in entries if not e.get("hidden")]
    lures = [e for e in visible
             if str(e.get("name") or "").lower().endswith(_LURE_EXTENSIONS)]
    out = []
    if hidden and lures:
        # At the gate. Neither half is unusual alone: installers ship
        # shortcuts, and an image can hide a file for an ordinary reason. A
        # shortcut on show with the rest hidden is the arrangement made for
        # someone who will double-click the one thing they can see.
        out.append(mk_finding(
            extractor, "disk_image_lure",
            f"a disk image showing {len(lures)} shortcut(s) and hiding "
            f"{len(hidden)} file(s), the way a lure is laid out", "medium",
            evidence=[{"name": "visible_shortcuts", "value": len(lures)},
                      {"name": "hidden_files", "value": len(hidden)},
                      {"name": "visible_files", "value": len(visible)}]))
    elif hidden:
        out.append(mk_finding(
            extractor, "disk_hidden_files",
            f"a disk image with {len(hidden)} hidden file(s), which Explorer "
            "does not show when it is mounted", "low",
            evidence=[{"name": "hidden_files", "value": len(hidden)}]))
    return out



def _document_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """Files in a document or a message that Windows runs when they are opened.

    `medium`, as for one in an RTF: a document has pictures, tables and other
    documents in it, and somebody who puts a script there means it to be run.
    """
    if data.get("format") not in ("document", "mail", "tnef"):
        return []
    out = []
    for what, where in (("package", "in the document, shown as an icon"), ("attachment", "attached to the message")):
        runs = [e for e in data.get("entries") or [] if e.get("what") == what
                and str(e.get("name") or "").lower().rstrip(". ").endswith(_RUNNABLE_EXTENSIONS)]
        if runs:
            kinds = sorted({str(e["name"]).lower().rstrip(". ").rpartition(".")[2] for e in runs})
            out.append(mk_finding(
                extractor, "document_runnable_file",
                f"{len(runs)} file(s) {where}, that Windows runs when opened ({', '.join(kinds[:6])})", "medium",
                evidence=[{"name": "count", "value": len(runs)}, {"name": "kinds", "value": kinds[:6]}],
                discriminator=what))
    return out


def _rtf_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """What the objects in an RTF are, by class and by packaged name.

    Three shapes reach the gate, each because an ordinary document has no
    use for it: an Equation Editor object (Office removed the editor in
    January 2018, and an object of its class today exists to exploit it),
    an `OLE2Link` object (the CVE-2017-0199 shape: a document fetched from
    a server when this one opens), and a Packager object holding a file
    Windows runs when it is opened. Every other object is `low`: an
    embedded chart or spreadsheet is what objects are for.
    """
    if data.get("format") != "rtf":
        return []
    objects = (data.get("rtf") or {}).get("objects") or []
    out = []
    equation = [o for o in objects if o.get("equation")]
    link = [o for o in objects if o.get("ole2link")]
    runnable = [o for o in objects
                if str(o.get("package_name") or "").lower().endswith(_RUNNABLE_EXTENSIONS)]
    if equation:
        out.append(mk_finding(
            extractor, "rtf_equation_object",
            f"{len(equation)} Equation Editor object(s): the editor was removed from "
            "Office in 2018, and an object of its class now exists to exploit it", "medium",
            evidence=[{"name": "count", "value": len(equation)}]))
    if link:
        out.append(mk_finding(
            extractor, "rtf_ole2link_object",
            f"{len(link)} OLE2Link object(s), which fetch a document from wherever "
            "they point when this one opens", "medium",
            evidence=[{"name": "count", "value": len(link)}]))
    if runnable:
        names = ", ".join(str(o["package_name"]) for o in runnable[:4])
        out.append(mk_finding(
            extractor, "rtf_embedded_executable",
            f"{len(runnable)} packaged file(s) Windows runs when opened: {names}", "medium",
            evidence=[{"name": "count", "value": len(runnable)}]))
    rest = [o for o in objects if o not in equation and o not in link and o not in runnable]
    if rest:
        classes = sorted({str(o.get("class") or "unnamed") for o in rest})
        out.append(mk_finding(
            extractor, "rtf_embedded_object",
            f"{len(rest)} embedded object(s) of class {', '.join(classes[:6])}", "low",
            evidence=[{"name": "count", "value": len(rest)}]))
    updating = [o for o in objects if o.get("autoupdate")]
    if updating:
        out.append(mk_finding(
            extractor, "rtf_object_autoupdate",
            f"{len(updating)} object(s) marked to update when the document opens, so "
            "they load without a click", "low",
            evidence=[{"name": "count", "value": len(updating)}]))
    return out


def _runnable(extension: str) -> bool:
    """Whether Windows runs a file with this extension when it is opened."""
    return str(extension or "").lower() in _RUNNABLE_EXTENSIONS


def _onenote_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """What a OneNote section carries, by the extension it gives each file.

    A notebook with attachments is ordinary: a PDF or a spreadsheet filed on
    a page is what the feature is for, and those are `low`. The lure in
    every write-up of 2023's campaigns is a file Windows runs, placed under
    a picture of a button, and OneNote opens an embedded file by its
    extension, so one Windows runs is at the gate.
    """
    if data.get("format") != "onenote":
        return []
    found = (data.get("onenote") or {}).get("files") or []
    out = []
    runnable = [f for f in found if f.get("runnable")]
    if runnable:
        kinds = sorted({e for f in runnable for e in f.get("extensions") or []
                        if _runnable(e)})
        out.append(mk_finding(
            extractor, "onenote_runnable_file",
            f"{len(runnable)} embedded file(s) Windows runs when opened from the page "
            f"({', '.join(kinds[:6])})", "medium",
            evidence=[{"name": "count", "value": len(runnable)}]))
    rest = [f for f in found if f not in runnable]
    if rest:
        kinds = sorted({e for f in rest for e in f.get("extensions") or []}
                       or {"no extension"})
        out.append(mk_finding(
            extractor, "onenote_embedded_file",
            f"{len(rest)} embedded file(s) ({', '.join(kinds[:6])})", "low",
            evidence=[{"name": "count", "value": len(rest)}]))
    return out


_SCRIPT_TAG = re.compile(rb"(?i)<script\b")


def _chm_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """What a help file's pages ask hh.exe to do, and what it carries.

    hh.exe renders pages with the browser engine and lets them script, so a
    scripted page is ordinary in a help file and `low`; the child analysis
    of the page says what the script does. Two shapes have no use in a help
    file and are at the gate: an HTML Help control told to run a shortcut,
    which starts the program its first item names with no script at all
    (T1218.001), and a program carried inside the help file.
    """
    if data.get("format") != "chm":
        return []
    info = data.get("chm") or {}
    out = []
    commands = info.get("shortcut_commands") or []
    if commands:
        named = sorted({c for c in commands if c != "a program"})
        out.append(mk_finding(
            extractor, "chm_shortcut_command",
            f"{len(commands)} HTML Help control(s) told to run a program"
            + (f" ({', '.join(named[:4])})" if named else "")
            + ", which hh.exe does when the page opens or is clicked", "medium",
            evidence=[{"name": "count", "value": len(commands)}]))
    if info.get("programs"):
        out.append(mk_finding(
            extractor, "chm_embedded_program",
            f"{info['programs']} program(s) inside the help file, which a page can "
            "reach and a help file has no use for", "medium",
            evidence=[{"name": "count", "value": info["programs"]}]))
    if info.get("scripted_pages"):
        out.append(mk_finding(
            extractor, "chm_scripted_page",
            f"{info['scripted_pages']} of {info.get('pages', 0)} page(s) carry script, "
            "which hh.exe runs; each page's own analysis says what it does", "low",
            evidence=[{"name": "count", "value": info["scripted_pages"]}]))
    return out


def _pyinstaller_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """That a program is a PyInstaller bundle, and what it bundles.

    `low`: PyInstaller is an ordinary way to ship a Python program, and how
    many ordinary programs are built with it is a number a corpus has not
    yet given. It is said because the bundle is where the program's own code
    is, which is now analysed member by member, and because it is the usual
    wrapper of Python information stealers. What a member says about itself
    reaches the gate on its own.
    """
    if data.get("format") != "pyinstaller":
        return []
    info = data.get("pyinstaller") or {}
    kinds = info.get("kinds") or {}
    scripts = info.get("scripts") or []
    python = info.get("python")
    detail = (f"a PyInstaller program{' for Python ' + python if python else ''}: "
              f"{info.get('members', 0)} bundled file(s)"
              + (" (" + ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items()))
                 + ")" if kinds else "")
              + (f"; entry script(s) {', '.join(scripts[:4])}" if scripts else "")
              + ", each analysed as a member")
    return [mk_finding(extractor, "pyinstaller_bundle", detail, "low",
                       evidence=[{"name": "members", "value": info.get("members", 0)},
                                 {"name": "scripts", "value": len(scripts)}])]


def _resource_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """That a program carries archives in its resources, and how many files.

    `low`: installers do this as a matter of course, and an IExpress package
    is nothing else. It is said because the files are the payload and are
    now analysed one by one; what one of them says about itself reaches the
    gate on its own.
    """
    found = data.get("resource_archives") or []
    if not found:
        return []
    kinds = sorted({a["kind"] for a in found})
    files = sum(a["files"] for a in found)
    names = {"zip": "ZIP", "cab": "cabinet"}
    return [mk_finding(
        extractor, "resource_archive",
        f"{len(found)} {' and '.join(names[k] for k in kinds)} archive(s) in the program's "
        f"resources, holding {files} file(s), each analysed as a member", "low",
        evidence=[{"name": "archives", "value": len(found)},
                  {"name": "files", "value": files}])]


def _msi_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """What a package leaves behind to start by itself, as kinds and counts:
    the command lines are read as a member of it.

    A service or a program at sign-in is what a great many ordinary packages
    are for, so that is `low`. Having Windows start one program in place of
    another, or Defender leave a folder out, is `medium`.
    """
    found, out = data.get("msi") or {}, []
    for key, field, severity, says in (
            ("msi_starts_by_itself", "starts_by_itself", "low",
             "the package sets up what starts by itself once it is installed: "),
            ("msi_takes_over", "takes_over", "medium",
             "the package changes a setting of Windows that an installer has no need of: it ")):
        kinds = found.get(field) or {}
        if kinds:
            out.append(mk_finding(
                extractor, key, says + ", ".join(
                    f"{n} {what}(s)" if severity == "low" else what + (f" ({n} times)" if n > 1 else "")
                    for what, n in sorted(kinds.items())), severity,
                evidence=[{"name": what, "value": n} for what, n in sorted(kinds.items())]))
    return out


def _script_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """What a self-extracting archive does by itself. `low`: it is how a great
    many installers are made, and also how a program is given one to carry in
    front of it. What it says is a member, and says which."""
    found = max((data.get("rar_script") or {}, data.get("sfx_settings") or {}),
                key=lambda said: said.get("starts", 0))
    if not found.get("starts"):
        return []
    return [mk_finding(
        extractor, "sfx_starts_by_itself",
        sfx.describe(found), "low",
        evidence=[{"name": "starts", "value": found["starts"]},
                  {"name": "silent", "value": int(found["silent"])}]
        + ([{"name": "hidden", "value": 1}] if found.get("hidden") else []))]


def _appended_findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    """That a program unpacks files from behind itself, and how many.

    `low`, as for the archives in its resources and for the same reason:
    nearly every installer does. What was in it is reported file by file.
    """
    found = [a for a in data.get("appended_archives") or [] if a["opened"]]
    if not found:
        return []
    kinds = sorted({a["kind"] for a in found})
    files = sum(a["files"] for a in found)
    return [mk_finding(
        extractor, "self_extracting",
        f"the {data.get('carried_by', 'program')} carries {' and '.join(kinds)} data holding {files} file(s), each "
        "analysed as a member", "low",
        evidence=[{"name": "archives", "value": len(found)},
                  {"name": "files", "value": files}])]


def _expansion_ratio(data: dict[str, Any]) -> float | None:
    """Staged bytes over compressed bytes, from what was actually read.

    Computed from bytes written rather than from declared sizes, for the
    reason the module docstring gives: the declared size is the number a bomb
    lies about.
    """
    staged = sum(e.get("bytes_staged") or 0 for e in data.get("entries") or [])
    compressed = sum(e.get("compressed_size") or 0 for e in data.get("entries") or [])
    if not compressed or not staged:
        return None
    return staged / compressed


def _gzip_stored_name(path: Path) -> str | None:
    """The original filename a gzip header may carry, if it is usable."""
    try:
        with path.open("rb") as handle:
            head = handle.read(10)
            if len(head) < 10 or head[:2] != b"\x1f\x8b" or not head[3] & 0x08:
                return None
            name = bytearray()
            while len(name) < 256:
                byte = handle.read(1)
                if not byte or byte == b"\x00":
                    break
                name += byte
        return name.decode("utf-8", "replace") or None
    except OSError:
        return None


#: The member that makes a ZIP an Office Open XML document. Every OOXML file
#: has one at the root: it is the part map the format is built around, and
#: nothing else puts a file at that name.
OOXML_MARKER = "[content_types].xml"

#: The same question for a Java archive, which is the other thing a ZIP in an
#: ordinary corpus usually turns out to be.
JAR_MARKER = "meta-inf/manifest.mf"

#: The compiled VBA project. Its presence is what "this document carries
#: macros" means structurally, whatever the extension claims.
MACRO_MEMBER = "vbaproject.bin"


def _name_collisions(entries: list[dict[str, Any]]) -> tuple[int, int]:
    """Entries that share a name with an earlier one, exactly and by case.

    Both counts are of the later entries, so one pair is one collision. Case
    is counted separately because it is a different claim: two identical
    names collide on every filesystem, two names differing only in case
    collide where the person opening the archive is most likely to be,
    which is Windows.
    """
    seen, folded = set(), set()
    exact = by_case = 0
    for entry in entries:
        name = str(entry.get("name") or "").replace("\\", "/")
        if name in seen:
            exact += 1
        elif name.casefold() in folded:
            by_case += 1
        seen.add(name)
        folded.add(name.casefold())
    return exact, by_case


def _folder_decoys(entries: list[dict[str, Any]]) -> int:
    """Files that share their name with a folder in which something Windows
    runs is named after them: `a.pdf ` beside `a.pdf /a.pdf .cmd`."""
    files, folders = set(), {}
    for entry in entries:
        name = str(entry.get("name") or "").replace("\\", "/").casefold()
        folder, _, last = name.rpartition("/")
        if not last:
            continue
        files.add(name)
        own = folder.rpartition("/")[2].rstrip()
        if own and last.startswith(own) and last.rstrip().endswith(_RUNS):
            folders[folder] = True
    return len(files & folders.keys())


#: Relationship types that make Office fetch the target by itself, on open.
#: A hyperlink is also an external relationship, and every document with a
#: link in it has one, so the rule is about what loads without a click.
#: `attachedTemplate` is remote template injection; `oleObject` is how the
#: Follina chain reached its `mhtml:` payload; `frame` and `subDocument` pull
#: whole documents in; `externalLinkPath` is Excel's linked workbook; an
#: external `image` is fetched to render, which is how a UNC path leaks an
#: NTLM hash to whoever serves it.
AUTOLOADING_RELATIONSHIPS = ("attachedTemplate", "oleObject", "frame", "subDocument",
                             "externalLinkPath", "image")

_RELATIONSHIP = re.compile(rb"<(?:[A-Za-z_][\w.-]*:)?Relationship\b([^>]*)>")
_ATTRIBUTE = re.compile(r"""([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_RELS_READ_LIMIT = 1048576
_RELATIONSHIPS_KEPT = 256


def external_relationships(staged: list[dict[str, Any]]) -> dict[str, Any]:
    """Every external relationship in a document's `.rels` parts.

    Read with a pattern rather than an XML parser, which keeps an
    attacker-shaped XML document away from a parser here, and so it has to
    do itself what Word's parser would do before acting: decode character
    references (`Ext&#101;rnal` is `External` to Word), accept either quote,
    accept a namespace prefix on the element, and honour a UTF-16 byte order
    mark. Each of those was a way past the first version of this sketch.

    Hyperlinks are counted and not listed: one in a document is ordinary,
    and a rule that reported them would fire on every document with a link.
    """
    out: dict[str, Any] = {"external": [], "hyperlinks": 0, "truncated": False}
    for member in staged:
        if not str(member.get("inside", "")).lower().endswith(".rels"):
            continue
        try:
            with open(member["path"], "rb") as handle:  # binary API
                raw = handle.read(_RELS_READ_LIMIT)
        except OSError:
            continue
        for found in _RELATIONSHIP.finditer(_as_utf8(raw)):
            attributes = {}
            for name, double, single in _ATTRIBUTE.findall(
                    found.group(1).decode("utf-8", "replace")):
                # Exact names. `foo:TargetMode` is a different attribute from
                # `TargetMode` to Word, so stripping the prefix would only
                # invent external relationships that Word treats as internal.
                attributes[name] = html.unescape(
                    double if double or not single else single)
            if attributes.get("TargetMode") != "External":
                continue
            kind = attributes.get("Type", "").rstrip("/").rsplit("/", 1)[-1]
            if kind == "hyperlink":
                out["hyperlinks"] += 1
                continue
            if len(out["external"]) >= _RELATIONSHIPS_KEPT:
                out["truncated"] = True
                continue
            target = attributes.get("Target", "")
            out["external"].append({
                "type": _display(kind or "unknown"),
                "target": _display(target),
                "scheme": _target_scheme(target),
                "part": _inside(str(member["inside"])),
                "autoloads": kind in AUTOLOADING_RELATIONSHIPS,
            })
    return out


#: Applications that, named as a DDE server, mean the field runs a command.
#: A DDE field that links a document to a range in a workbook names `Excel`;
#: one that names a command interpreter has no reading but the one the 2017
#: DDE campaigns gave it.
DDE_COMMAND_SERVERS = ("cmd", "powershell", "pwsh", "mshta", "wscript", "cscript",
                       "rundll32", "regsvr32", "msiexec", "certutil", "bitsadmin",
                       "msdt", "conhost", "forfiles", "wmic", "schtasks")
_DDE_FIELDS = ("DDE", "DDEAUTO")
_PREFIX = rb"(?:[A-Za-z_][\w.-]*:)?"
#: One pass over a part, in document order. Each alternative is one thing a
#: field is made of: the marks that open, divide and close a complex field,
#: the pieces of its instruction, the runs of its cached result, a simple
#: field, and Excel's DDE link. The self-closing forms come first so an empty
#: element cannot swallow everything up to the next one's closing tag.
_FIELD_TOKEN = re.compile(
    rb"<" + _PREFIX + rb"fldChar\b(?P<char>[^>]*)>"
    rb"|<" + _PREFIX + rb"instrText\b[^>]*/>"
    rb"|<" + _PREFIX + rb"instrText\b[^>]*>(?P<instr>.*?)</" + _PREFIX + rb"instrText\s*>"
    rb"|<" + _PREFIX + rb"t\b[^>]*/>"
    rb"|<" + _PREFIX + rb"t\b[^>]*>(?P<text>.*?)</" + _PREFIX + rb"t\s*>"
    rb"|<" + _PREFIX + rb"fldSimple\b(?P<simple>[^>]*)>"
    rb"|<" + _PREFIX + rb"ddeLink\b(?P<dde>[^>]*)>",
    re.DOTALL)
_FIELD_READ_LIMIT = 8 * 1048576
_MAX_FIELD_NESTING = 64
_FIELDS_KEPT = 256


def _local_attributes(raw: bytes) -> dict[str, str]:
    """Attributes by local name, decoded the way Word decodes them.

    By local name, unlike `.rels`. There the attributes are unprefixed and a
    prefixed one is a different attribute; here they live in the
    WordprocessingML namespace under whatever prefix the author bound to it,
    and `w:` is a convention, not a requirement.
    """
    out = {}
    for name, double, single in _ATTRIBUTE.findall(raw.decode("utf-8", "replace")):
        out[name.rsplit(":", 1)[-1]] = html.unescape(
            double if double or not single else single)
    return out


def _field_words(instruction: str) -> list[str]:
    """A field instruction split as Word splits it: on spaces, quotes kept
    together, and the quotes themselves dropped."""
    return [double if double or not single else single
            for double, single in re.findall(r'"([^"]*)"|(\S+)', instruction)]


def _quote_result(words: list[str]) -> str | None:
    """What a `QUOTE` field of character codes evaluates to, or `None`.

    `{ QUOTE 68 68 69 }` is `DDE`. A field name built that way never appears
    in the instruction text at all, so reading the instruction alone sees a
    field with no name. Only the all-numeric form is evaluated; anything else
    falls back to the result Word cached when the document was saved.
    """
    if len(words) < 2 or words[0].upper() != "QUOTE":
        return None
    try:
        return "".join(chr(int(word)) for word in words[1:])
    except (ValueError, OverflowError):
        return None


def _command_server(server: str) -> str | None:
    """The interpreter a DDE server names, from this module's own list.

    Returned from the list rather than from the sample, so the finding says
    which interpreter without carrying the bytes that named it.
    """
    base = re.split(r"[\\/]+", server.strip().strip('"'))[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base if base in DDE_COMMAND_SERVERS else None


def dde_findings(extractor: str, prefix: str,
                 fields: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings for DDE fields and links, one per kind with a count.

    Shared by the OOXML reader and the `.doc` reader, which find fields in
    different places and must say the same thing about them: one question,
    one computation. `prefix` names the format, as `ooxml_macros` and
    `ole_macros` do, so a corpus can tell where each one came from.
    """
    out = []
    by_field: dict[str, list[dict[str, Any]]] = {}
    for field_ in fields:
        by_field.setdefault(field_["field"], []).append(field_)
    for kind, group in sorted(by_field.items()):
        commands = sorted({f["command"] for f in group if f["command"]})
        more = f", {len(group)} in all" if len(group) > 1 else ""
        where = "a DDE link" if kind == "ddeLink" else f"a {kind} field"
        evidence = [{"name": "count", "value": len(group)},
                    {"name": "part", "value": group[0]["part"]}]
        if commands:
            # The one document key above `low` besides the VBA one. A DDE
            # field that names a workbook is a document linking to data; one
            # that names a command interpreter starts it, and there is no
            # ordinary document that does that. Measured quiet on 237
            # ordinary documents in v0.6.0.
            out.append(mk_finding(
                extractor, f"{prefix}_dde_command",
                f"the document carries {where} that starts "
                f"{', '.join(commands)}{more}; Office asks before it runs, "
                "and that prompt is the only thing between opening and execution",
                "medium", evidence=evidence, discriminator=kind))
        else:
            out.append(mk_finding(
                extractor, f"{prefix}_dde",
                f"the document carries {where} naming {group[0]['server'] or 'no server'}"
                f"{more}; DDE starts the application it names and talks to it",
                "low", evidence=evidence, discriminator=kind))
    return out


def dde_fields(staged: list[dict[str, Any]]) -> dict[str, Any]:
    """Every DDE field in a document, and every DDE link in a workbook.

    A DDE field asks Office to start an application and talk to it. Word
    updates a `DDEAUTO` field when the document opens; Excel does the same
    for a `ddeLink`. Both ask first, and both were used in 2017 to run
    `cmd.exe` from a document with no macros in it.

    Every part is read, not only `word/document.xml`. OPC finds the main
    document through a relationship, so its name is the author's choice, and
    a rule that read one name would be a rule about filenames.

    A complex field's instruction is the concatenation of every `instrText`
    between its opening and dividing marks, because Word builds it that way
    and splitting `DDE` and `AUTO` across two runs is the first thing an
    author tries. A nested field contributes its value, as it does in Word:
    a numeric `QUOTE` evaluated here, anything else its cached result.
    """
    out: dict[str, Any] = {"fields": [], "truncated": False, "partial_parts": 0}
    for member in staged:
        inside = str(member.get("inside", ""))
        if inside.lower().endswith(".rels"):
            continue
        try:
            with open(member["path"], "rb") as handle:  # binary API
                raw = handle.read(_FIELD_READ_LIMIT + 1)
        except OSError:
            continue
        if len(raw) > _FIELD_READ_LIMIT:
            raw = raw[:_FIELD_READ_LIMIT]
            out["partial_parts"] += 1
        text = _as_utf8(raw)
        if b"instr" not in text and b"ddeLink" not in text:
            continue

        found: list[tuple[str, str, str]] = []
        #: Open complex fields, innermost last: [instruction pieces, result
        #: pieces, state]. Lists, joined when the field closes: growing a
        #: string a piece at a time is quadratic, and an 8 MiB part of tiny
        #: `instrText` elements took 10.5 s at 5 MiB before v0.6.5.
        stack: list[list[Any]] = []
        #: Fields opened past the nesting cap and not yet closed. Their
        #: content belongs to them, not to the field around them, so it is
        #: skipped until they close, as the `.doc` reader does.
        skipped = 0
        for token in _FIELD_TOKEN.finditer(text):
            if token.group("char") is not None:
                kind = _local_attributes(token.group("char")).get("fldCharType")
                if kind == "begin":
                    if skipped or len(stack) >= _MAX_FIELD_NESTING:
                        skipped += 1
                    else:
                        stack.append([[], [], "instr"])
                elif skipped:
                    if kind == "end":
                        skipped -= 1
                elif kind == "separate" and stack:
                    stack[-1][2] = "result"
                elif kind == "end" and stack:
                    pieces, result, _ = stack.pop()
                    words = _field_words("".join(pieces))
                    if words:
                        found.append(("field", words[0], " ".join(words[1:2])))
                    value = _quote_result(words)
                    if stack and stack[-1][2] == "instr":
                        stack[-1][0].append(value if value is not None else "".join(result))
            elif skipped:
                continue
            elif token.group("instr") is not None:
                if stack and stack[-1][2] == "instr":
                    stack[-1][0].append(html.unescape(token.group("instr").decode("utf-8", "replace")))
            elif token.group("text") is not None:
                if stack and stack[-1][2] == "result":
                    stack[-1][1].append(html.unescape(token.group("text").decode("utf-8", "replace")))
            elif token.group("simple") is not None:
                words = _field_words(_local_attributes(token.group("simple")).get("instr", ""))
                if words:
                    found.append(("field", words[0], " ".join(words[1:2])))
            elif token.group("dde") is not None:
                attributes = _local_attributes(token.group("dde"))
                found.append(("link", "ddeLink", attributes.get("ddeService", "")))

        for kind, name, server in found:
            if kind == "field" and name.upper() not in _DDE_FIELDS:
                continue
            if len(out["fields"]) >= _FIELDS_KEPT:
                out["truncated"] = True
                continue
            out["fields"].append({
                "field": "ddeLink" if kind == "link" else name.upper(),
                "server": _display(server),
                "command": _command_server(server),
                "part": _inside(inside),
            })
    # A `.xlsb` keeps external links as BIFF12, not XML, so the pattern
    # above cannot see a DDE link there. The parts are found through their
    # relationships, as the workbook is, because the names are the author's.
    read = _staged_reader(staged)
    names = {str(m.get("inside", "")).lower(): str(m.get("inside", "")) for m in staged}
    linked: set[str] = set()
    for rels in [n for n in names.values() if n.lower().endswith(".rels")]:
        raw = read(rels)
        if raw is None:
            continue
        for found in _RELATIONSHIP.finditer(_as_utf8(raw)):
            attributes = {}
            for name, double, single in _ATTRIBUTE.findall(found.group(1).decode("utf-8", "replace")):
                attributes[name] = html.unescape(double if double or not single else single)
            if not attributes.get("Type", "").rstrip("/").lower().endswith("/externallink"):
                continue
            target = _resolve_part(rels, attributes.get("Target", ""))
            if not target.lower().endswith(".bin") or target.lower() not in names:
                continue
            # Once per part, however many relationships name it: two
            # relationships to one link are one link, and reading it again
            # for each was work an author could multiply.
            if target.lower() in linked:
                continue
            linked.add(target.lower())
            body = read(names[target.lower()])
            if body is None:
                continue
            problems: list[str] = []
            for server in xlm.dde_servers(body, problems):
                if len(out["fields"]) >= _FIELDS_KEPT:
                    out["truncated"] = True
                    break
                out["fields"].append({"field": "ddeLink", "server": _display(server),
                                      "command": _command_server(server),
                                      "part": _inside(names[target.lower()])})

    return out


def _resolve_part(rels: str, target: str) -> str:
    """A relationship's target as a member name.

    `xl/_rels/workbook.bin.rels` describes `xl/workbook.bin`, so a relative
    target resolves against `xl/`; a target starting `/` is from the root.
    """
    target = target.replace("\\", "/")
    if target.startswith("/"):
        parts = []
        target = target.lstrip("/")
    else:
        parts = rels.replace("\\", "/").split("/")[:-2]
    for piece in target.split("/"):
        if piece == "..":
            if parts:
                parts.pop()
        elif piece and piece != ".":
            parts.append(piece)
    return "/".join(parts)


def _staged_reader(staged: list[dict[str, Any]]):
    """Read a staged member by the name the container gave it, bounded."""
    by_name = {str(m.get("inside", "")): m["path"] for m in staged}

    def read(name: str) -> bytes | None:
        path = by_name.get(name)
        if path is None:
            return None
        try:
            with open(path, "rb") as handle:  # binary API
                return handle.read(xlm._READ_LIMIT)
        except OSError:
            return None
    return read


def _as_utf8(raw: bytes) -> bytes:
    """`.rels` as UTF-8 bytes, honouring a UTF-16 byte order mark.

    XML may be UTF-16, and a pattern written for UTF-8 sees nothing in it but
    alternate NUL bytes, which is the cheapest evasion there is.
    """
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace").encode("utf-8")
    return raw


def _target_scheme(target: str) -> str:
    """What kind of place the target is, which is most of what it means.

    A UNC path or a `file:` URL makes Windows authenticate to whoever serves
    it, so an external image pointing at one leaks a hash with no click.
    """
    lowered = target.strip().lower()
    if lowered.startswith("\\\\") or lowered.startswith("//"):
        return "unc"
    for scheme in ("https", "http", "file", "mhtml", "ftp", "ms-msdt", "search-ms"):
        if lowered.startswith(scheme + ":"):
            return scheme
    return "other"


def _member_names(entries: list[dict[str, Any]]) -> list[str]:
    return [str(entry.get("name") or "").replace("\\", "/").lower()
            for entry in entries]


def _container_kind(entries: list[dict[str, Any]]) -> str | None:
    """What this ZIP actually is, or `None` when it is just a ZIP.

    Read from member names, which is the only place the answer lives: the
    magic number of a DOCX, a JAR, an APK and a backup are the same four
    bytes.
    """
    names = _member_names(entries)
    if OOXML_MARKER in names:
        return "ooxml"
    if JAR_MARKER in names:
        return "jar"
    return None


def _has_macro_project(entries: list[dict[str, Any]]) -> bool:
    return any(name.rsplit("/", 1)[-1] == MACRO_MEMBER
               for name in _member_names(entries))


def _inside(raw_name: str) -> str:
    """A member's name as the container spells it.

    Forward slashes, because every format here uses them internally: the ZIP
    specification requires it, and TAR and GZIP are POSIX formats. A name is
    sanitised the same way the displayed one is, since this reaches a report.
    """
    return _display(raw_name.replace("\\", "/").lstrip("./"))


def _display(name: str) -> str:
    """An entry name as it appears in a report.

    Entry names are sample-supplied text and reach a terminal, so they are
    sanitised on the way out like every other string this project reports.
    """
    from .base import safe_text
    return safe_text(name, limit=256)
