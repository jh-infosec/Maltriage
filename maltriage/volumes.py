"""
Archives cut into several files.

A set is one archive, and one file of it holds little that can be read alone:
what is packed goes on across the cut. So the other parts are looked for beside
the one that is scanned: in its own folder, or among the members of the archive
it came in. Nothing else on the computer is looked at.

What a part is called says where the next one is: `a.part1.rar` and
`a.part2.rar`, or `a.rar`, `a.r00` and `a.r01`, or `a.7z.001` and `a.7z.002`, or
`a.z01`, `a.z02` and, last, `a.zip`.
The name is only where to look. Whether a file is the next part of a RAR is
decided by what its headers say (`rar.Archive.follow`). The last part of a ZIP
says how many there are.

A link is not followed, and nothing that is not an ordinary file is opened: the
names come with the sample.
"""

from __future__ import annotations

import bisect
import io
import os
import re
import stat
from pathlib import Path
from typing import Any, Callable, Iterator

#: The most parts there can be, which is what the old names have room for.
MOST = 1000
_MOST_LISTED = 100_000

_NUMBERED = re.compile(r"(?i)(.*?)(\d{1,9})(\D*)\.(?:rar|exe|sfx)$")
_OLD_FIRST = re.compile(r"(?i)(.*)\.(?:rar|exe|sfx)$")
_OLD = re.compile(r"(?i)(.*)\.([r-z])(\d\d)$")
_ZIP_PART = re.compile(r"(?i)(.*)\.(z01|zip)$")
_PLAIN = re.compile(r"(?i)(.*\.(?:7z|zip|rar)\.)(\d{3,4})$")


def _next_numbered(name: str) -> str | None:
    match = _NUMBERED.match(name)
    if not match:
        return None
    before, number, after = match.groups()
    return f"{before}{int(number) + 1:0{len(number)}d}{after}.rar"


def _next_old(name: str) -> str | None:
    match = _OLD.match(name)
    if not match:
        first = _OLD_FIRST.match(name)
        return f"{first[1]}.r00" if first else None
    letter, number = match[2], int(match[3]) + 1
    if number > 99:
        if letter in "zZ":
            return None
        letter, number = chr(ord(letter) + 1), 0
    return f"{match[1]}.{letter}{number:02d}"


def is_first(name: str) -> bool:
    """By its name alone, for an archive that does not say."""
    match = _NUMBERED.match(name)
    return not _OLD.match(name) and (match is None or int(match[2]) <= 1)


class Beside:
    """The files beside `path`. One of them is open at a time: there can be
    more parts than a program may have files open."""

    def __init__(self, path: Path, staged: bool = False):
        self.path, self._staged = path, staged
        self._names: dict[str, list[Path]] | None = None
        self._count = 0
        self._open: tuple[Path, Any] | None = None

    def close(self) -> None:
        if self._open:
            self._open[1].close()
            self._open = None

    def _listed(self) -> dict[str, list[Path]]:
        """By name without its case, since Windows keeps none."""
        if self._names is None:
            self._names = {}
            # A member is unpacked into a folder of its own, beside the others'.
            folders = [self.path.parent]
            if self._staged:
                folders = [Path(e.path) for e in _entries(self.path.parent.parent)
                           if e.is_dir(follow_symlinks=False)]
            for folder in folders:
                for entry in _entries(folder):
                    if self._count >= _MOST_LISTED:
                        break
                    if entry.is_file(follow_symlinks=False):
                        self._count += 1
                        self._names.setdefault(entry.name.casefold(), []).append(Path(entry.path))
        return self._names

    def find(self, name: str | None, of: Path) -> list[Path]:
        """The files called `name`. An archive can hold two sets of the same
        names in two folders, so what was packed right behind `of` is first."""
        found = self._listed().get(name.casefold(), []) if name else []
        here = of.parent.name       # its place in the archive, as six digits
        return sorted(found, key=lambda path: (path.parent.name < here, path.parent.name))

    def after(self, part: Path, numbered: bool) -> list[Path]:
        """What can be the part that follows `part`, by the way of naming the
        archive says it has, or else by the other."""
        ways = (_next_numbered, _next_old) if numbered else (_next_old, _next_numbered)
        return self.find(ways[0](part.name), part) or self.find(ways[1](part.name), part)

    def handle(self, path: Path) -> "_Part":
        return _Part(self, path)

    def file(self, path: Path) -> Any:
        if self._open and self._open[0] == path:
            return self._open[1]
        self.close()
        # Looked at again once it is open: it may be another file by now.
        handle = path.open("rb")
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            handle.close()
            raise ValueError("a part that is not a file")
        self._open = (path, handle)
        return handle

    def zip_parts(self, before: Callable[[Path], int]) -> tuple[list[Path], bool]:
        """The parts of a cut ZIP, `.z01`, `.z02` and so on with `.zip` last,
        and whether that is all of them. `before` says how many parts a `.zip`
        has before it, by what is in it."""
        match = _ZIP_PART.match(self.path.name)
        if not match:
            return [self.path], False
        is_last = match[2].lower() == "zip"
        # In an archive the first is packed in front of the last, nearest first.
        firsts = self.find(f"{match[1]}.z01", self.path)[::-1] if is_last else [self.path]
        found = [self.path]
        for first in firsts:
            parts = [first]
            while len(parts) < MOST and (after := self.find(f"{match[1]}.z{len(parts) + 1:02d}", parts[-1])):
                parts.append(after[0])
            for last in [self.path] if is_last else self.find(f"{match[1]}.zip", first):
                count = before(last)
                if 0 < count <= len(parts):
                    return [*parts[:count], last], True
            if not is_last:
                found = parts
        return found, False

    def plain(self) -> list[Path]:
        """This file and those it goes on in, when it was cut without a word
        about it in the data, and is the first."""
        match = _PLAIN.match(self.path.name)
        if not match or int(match[2]) != 1:
            return [self.path]
        out = [self.path]
        while len(out) < MOST:
            found = self.find(f"{match[1]}{len(out) + 1:0{len(match[2])}d}", out[-1])
            if not found:
                break
            out.append(found[0])
        return out


def _entries(folder: Path) -> Iterator[os.DirEntry[str]]:
    try:
        with os.scandir(folder) as entries:
            yield from entries
    except OSError:
        return


class _Part(io.RawIOBase):
    """One of the files, opened when it is read."""

    def __init__(self, beside: Beside, path: Path):
        super().__init__()
        self._beside, self._at = beside, 0
        self.path, self.size = path, path.stat().st_size

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._at

    def seek(self, offset: int, whence: int = 0) -> int:
        self._at = max(0, offset + {0: 0, 1: self._at, 2: self.size}[whence])
        return self._at

    def readinto(self, buffer: Any) -> int:
        handle = self._beside.file(self.path)
        handle.seek(self._at)
        data = handle.read(len(buffer))
        buffer[:len(data)] = data
        self._at += len(data)
        return len(data)


class Joined(io.RawIOBase):
    """Several files as one. `starts` is where each begins."""

    def __init__(self, parts: list[_Part]):
        super().__init__()
        self._at, self._parts, self.starts = 0, parts, [0]
        for part in parts:
            self.starts.append(self.starts[-1] + part.size)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._at

    def seek(self, offset: int, whence: int = 0) -> int:
        self._at = max(0, offset + {0: 0, 1: self._at, 2: self.starts[-1]}[whence])
        return self._at

    def readinto(self, buffer: Any) -> int:
        done = 0
        while done < len(buffer) and self._at < self.starts[-1]:
            number = bisect.bisect_right(self.starts, self._at) - 1
            part, start = self._parts[number], self.starts[number]
            part.seek(self._at - start)
            data = part.read(min(len(buffer) - done, part.size - (self._at - start)))
            if not data:        # shorter than it was
                break
            buffer[done:done + len(data)] = data
            done, self._at = done + len(data), self._at + len(data)
        return done
