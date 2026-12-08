"""
The archive a PyInstaller program carries, and the files in it.

PyInstaller turns a Python program into one executable: its own bootloader,
a native program, with an archive appended (a "CArchive", or PKG) holding
the program's scripts as compiled code, the Python runtime, extension
modules, data files and a second archive of library modules. Everything the
program does is in that appended archive, so until v0.7.23 maltriage looked
at the bootloader, which is the same in every PyInstaller program, and at an
overlay of compressed bytes, and at nothing the author wrote. It is also the
shape a great many information stealers ship in.

The archive ends with a fixed cookie: an 8-byte magic, the archive's length,
where its table of contents is and how long, the Python version it was built
for and the name of its Python library, 88 bytes in all. The table lists each
member's offset, stored and full length, whether it is zlib-compressed, a
one-letter type and its name. This module finds the cookie in the last 4 KiB
before the end of the file, or before an Authenticode signature when there
is one, checks it against itself, and reads the table and members.

What is not opened: the second archive (type `z`, "PYZ"), whose index is a
marshalled Python object, and `marshal` is not safe to run on untrusted
bytes. It is staged and analysed as one member. The scripts themselves are
marshalled code objects, which are not decompiled; their strings are read
like any other file's.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

from .base import safe_text

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
_COOKIE = struct.Struct("!8sIIII64s")
_ENTRY = struct.Struct("!IIIIBc")
_TAIL = 4096
_MAX_MEMBERS = 10_000
_MAX_TOC = 16 << 20

#: What each type letter means, from PyInstaller's own archive writer.
KINDS = {
    "b": "binary", "z": "library archive", "Z": "zip", "s": "script",
    "m": "module", "M": "package", "x": "data", "o": "option",
    "d": "dependency", "l": "splash", "n": "link",
}


@dataclass
class Package:
    start: int
    length: int
    toc_offset: int
    toc_length: int
    python: str | None
    library: str


@dataclass
class Member:
    name: str
    kind: str
    offset: int
    stored: int
    size: int
    compressed: bool


def locate(source, size: int, end: int | None = None) -> Package | None:
    """The archive a PyInstaller program carries, or `None`.

    `source` is a path, or a file already open, whose position is put back
    afterwards: the pipeline asks through the handle it is reading with, so
    finding out costs one seek and 4 KiB rather than another open.

    `end` is where the file's own content ends: the start of an Authenticode
    signature when there is one, which a signed program carries after the
    archive. The cookie must describe an archive that ends at the cookie,
    starts inside the file, and keeps its table between its data and its
    cookie, or it is not believed.
    """
    end = size if end is None else min(end, size)
    begin = max(0, end - _TAIL)
    try:
        if hasattr(source, "seek"):
            position = source.tell()
            source.seek(begin)
            tail = source.read(end - begin)
            source.seek(position)
        else:
            with Path(source).open("rb") as handle:
                handle.seek(begin)
                tail = handle.read(end - begin)
    except OSError:
        return None
    at = tail.rfind(MAGIC)
    if at < 0 or at + _COOKIE.size > len(tail):
        return None
    _, length, toc_offset, toc_length, version, library = _COOKIE.unpack_from(tail, at)
    cookie = begin + at
    start = cookie + _COOKIE.size - length
    if (start < 0 or length < _COOKIE.size
            or toc_offset + toc_length + _COOKIE.size != length):
        return None
    python = f"{version // 100}.{version % 100}" if 200 <= version < 1000 else None
    return Package(start, length, toc_offset, toc_length, python,
                   safe_text(library.split(b"\x00", 1)[0], limit=64))


def members(path: Path, package: Package, problems: list[str]) -> list[Member]:
    """Every member the table of contents lists, in its order. An entry that
    does not fit, or whose data is not inside the archive before the table,
    is reported and left out."""
    if package.toc_length > _MAX_TOC:
        problems.append(f"pyinstaller: a table of {package.toc_length} bytes was not read")
        return []
    with path.open("rb") as handle:
        handle.seek(package.start + package.toc_offset)
        table = handle.read(package.toc_length)
    out: list[Member] = []
    at = 0
    while at + _ENTRY.size <= len(table):
        length, offset, stored, size, flag, kind = _ENTRY.unpack_from(table, at)
        if length < _ENTRY.size or at + length > len(table):
            problems.append("pyinstaller: an entry in the table runs past its end")
            break
        raw = table[at + _ENTRY.size:at + length].split(b"\x00", 1)[0]
        at += length
        if offset + stored > package.toc_offset:
            problems.append("pyinstaller: an entry's data lies outside the archive")
            continue
        if len(out) >= _MAX_MEMBERS:
            problems.append(f"pyinstaller: more than {_MAX_MEMBERS} entries; the rest "
                            "were not read")
            break
        out.append(Member(raw.decode("utf-8", "replace"), kind.decode("latin-1"),
                          package.start + offset, stored, size, bool(flag)))
    return out


def read(path: Path, member: Member, limit: int) -> tuple[bytes, bool] | None:
    """Up to `limit` bytes of a member, decompressed, and whether there was
    more; `None` if a compressed member does not inflate."""
    with path.open("rb") as handle:
        handle.seek(member.offset)
        if not member.compressed:
            data = handle.read(min(member.stored, limit + 1))
            return data[:limit], len(data) > limit
        # Read and inflate a piece at a time, so a member's compressed size
        # costs no more memory than its allowance does.
        inflater = zlib.decompressobj()
        out = bytearray()
        left = member.stored
        pending = b""
        try:
            while len(out) <= limit:
                if not pending:
                    if not left:
                        break
                    pending = handle.read(min(left, 1 << 20))
                    if not pending:
                        break
                    left -= len(pending)
                out += inflater.decompress(pending, limit + 1 - len(out))
                pending = inflater.unconsumed_tail
                if inflater.eof:
                    break
        except zlib.error:
            return None
    return bytes(out[:limit]), len(out) > limit
