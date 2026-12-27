"""
Archives and compressed programs anywhere in a program.

A self-extracting file has its archive after its last section, and until
v0.7.42 that is where one was looked for, once. An archive behind another, a
second installer behind the first, or one with 512 bytes of nothing in front
of it was not seen, though the program that unpacks it does not mind any of
that. Nor was one kept in a section, or a program that is only compressed.

So the whole of a program is searched for the marks these start or end with,
and a mark counts for nothing on its own: programs that handle archives have
all of them as constants. What follows has to hold, by a checksum, by lengths
that agree, or, where a format has neither, by what comes out of it being a
program or an archive in its turn.
"""

from __future__ import annotations

import bz2
import lzma
import re
import struct
import zlib
from dataclasses import dataclass
from typing import Any, Iterator

from . import cab, installers, msi, resources

Read = installers.Read

_CHUNK, _OVERLAP = 4 << 20, 64
#: Marks looked at, of each kind, and what is given out in all. A block of
#: BZip2 has to be read whole to say anything, so fewer of those.
_MOST_TRIED, _MOST_BZIP2, _MOST_FOUND = 65536, 256, 1000
_MOST_SEARCHED = 1 << 30
#: What is inflated to know where a compressed program ends.
_MOST_INFLATED = 64 << 20
_LOOK = 4096

_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MARKS = (("7-Zip", b"7z\xbc\xaf\x27\x1c"), ("RAR", b"Rar!\x1a\x07"), ("NSIS", b"\xef\xbe\xad\xdeNullsoftInst"),
          ("cabinet", b"MSCF\x00\x00\x00\x00"), ("ZIP", b"PK\x05\x06"), ("MSI", _OLE),
          ("gzip", b"\x1f\x8b\x08"), ("xz", b"\xfd7zXZ\x00"), ("bzip2", b"1AY&SY"))
_ZLIB = re.compile(rb"\x78[\x01\x5e\x9c\xda]")


@dataclass(frozen=True)
class Found:
    kind: str
    #: What its offsets count from, which for a ZIP can be the program's start.
    start: int
    end: int
    #: Where its own first byte is.
    first: int


def find(read: Read, size: int, end: int) -> tuple[list[Found], bool]:
    """What there is in a program of `size` bytes whose own content ends at
    `end`, from its start to its end, and whether that is all of it. One can
    be inside another."""
    short: list[str] = []
    out: dict[tuple[str, int], Found] = {}

    def add(kind: str, start: int, last: int, first: int | None = None) -> None:
        found = Found(kind, start, last, start if first is None else first)
        # The program itself is not in itself.
        if 0 < found.first < last <= size:
            if len(out) < _MOST_FOUND:
                out.setdefault((kind, found.first), found)
            else:
                short.append(kind)

    for kind, start, last in installers.carried(read, end):
        if kind != "ZIP":
            add(kind, start, last)
    for start, length in resources.declared(read, size) + resources.managed_values(read, size):
        # Costura keeps a .NET program's libraries like this. There is no
        # mark to find it by, but a resource says where it starts.
        if _worth(_begin(_Raw(), read(start, _LOOK))):
            add("deflate", start, min(size, start + length))
    for kind, at in _marks(read, min(size, _MOST_SEARCHED), short):
        if len(out) >= _MOST_FOUND:
            short.append(kind)
            break
        try:
            for span in _holds(kind, read, at, end if at < end else size):
                add(*span)
        except (ValueError, struct.error, EOFError, OSError, lzma.LZMAError, zlib.error):
            continue
    return (sorted(out.values(), key=lambda found: (found.first, -found.end)),
            not short and size <= _MOST_SEARCHED)


def spans(read: Read, found: list[Found]) -> list[tuple[int, int]]:
    """Where in the file what will be opened is."""
    out: list[tuple[int, int]] = []
    for one in found:
        if one.kind in ("gzip", "xz", "bzip2", "zlib", "deflate", "MSI"):
            out.append((one.first, one.end))
        else:
            out.extend(installers.member_spans(read, one.kind, one.start, one.end))
    return out


def _marks(read: Read, size: int, short: list[str]) -> Iterator[tuple[str, int]]:
    """Each mark in turn. A kind that there are too many of goes in `short`."""
    tried = dict.fromkeys([kind for kind, _ in _MARKS] + ["zlib"], 0)
    base = 0
    while base < size:
        chunk = read(base, min(_CHUNK + _OVERLAP, size - base))
        if not chunk:
            return
        for kind, mark in _MARKS:
            at, most = chunk.find(mark), _MOST_BZIP2 if kind == "bzip2" else _MOST_TRIED
            while 0 <= at < _CHUNK:
                if tried[kind] >= most:
                    short.append(kind)
                    break
                tried[kind] += 1
                yield kind, base + at
                at = chunk.find(mark, at + 1)
        for match in _ZLIB.finditer(chunk, 0, _CHUNK + 1):
            # Two bytes are everywhere, so they are not counted until what
            # they start gives the first two of a program.
            at = match.start()
            if _begin(zlib.decompressobj(), chunk[at:at + 256], 2) == b"MZ":
                if tried["zlib"] >= _MOST_TRIED:
                    short.append("zlib")
                    break
                tried["zlib"] += 1
                yield "zlib", base + at
        base += _CHUNK


def _holds(kind: str, read: Read, at: int, end: int) -> Iterator[tuple[Any, ...]]:
    if kind == "7-Zip":
        head = read(at, 32)
        if zlib.crc32(head[12:]) == struct.unpack_from("<I", head, 8)[0]:
            offset, size = struct.unpack_from("<QQ", head, 12)
            if size and at + 32 + offset + size <= end:
                yield kind, at, at + 32 + offset + size
    elif kind == "RAR":
        # Its blocks have to follow each other, by their checksums, to its end.
        span = installers.rar(read, at, end)
        if span and span[0] == at:
            yield kind, *span
    elif kind == "NSIS":
        last = installers.nsis(read, at - 4, end) if at >= 4 else None
        if last:
            yield kind, at - 4, last
    elif kind == "cabinet":
        size = cab.validates(read(at, 64), end - at)
        if size:
            yield kind, at, at + size
    elif kind == "ZIP":
        found = installers.zip_ending(read, at, end)
        if found:
            yield (kind, *found)
    elif kind == "MSI":
        head = read(at, 512)
        if msi.is_package(head, lambda offset, size: read(at + offset, size)):
            shift, tables = struct.unpack_from("<H", head, 30)[0], struct.unpack_from("<I", head, 44)[0]
            # As far as its table of sectors goes.
            yield kind, at, min(end, at + ((tables << shift - 2) + 1 << shift))
    else:
        at -= 4 * (kind == "bzip2")
        decoder = _decoder(kind)
        if decoder is None or at < 0 or (kind == "bzip2" and read(at, 3) != b"BZh"):
            return
        # A block of BZip2 gives nothing before all of it is there.
        look = _begin(decoder, read(at, 1 << 20 if kind == "bzip2" else _LOOK))
        if _worth(look):
            yield kind, at, _end(_decoder(kind), read, at, end)


class _Raw:
    def __init__(self) -> None:
        self._inner = zlib.decompressobj(-15)
        self.decompress = self._inner.decompress


def _decoder(kind: str) -> Any:
    return {"gzip": lambda: zlib.decompressobj(31), "zlib": zlib.decompressobj,
            "xz": lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=256 << 20),
            "bzip2": bz2.BZ2Decompressor}[kind]()


def _begin(decoder: Any, data: bytes, most: int = _LOOK) -> bytes:
    try:
        return decoder.decompress(data, most)
    except (zlib.error, lzma.LZMAError, OSError, ValueError, EOFError):
        return b""


def _worth(head: bytes) -> bool:
    """Whether what comes out runs, or carries something that can."""
    if head[:2] == b"MZ" and len(head) >= 0x40:
        at = struct.unpack_from("<I", head, 0x3C)[0]
        return at > len(head) - 4 and at < 1 << 16 or head[at:at + 4] == b"PE\x00\x00"
    return (head.startswith((b"\x7fELF", b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"MSCF\x00\x00\x00\x00", _OLE))
            or head[257:262] == b"ustar")


def _end(decoder: Any, read: Read, at: int, end: int) -> int:
    """Where the compressed data stops, or as far as it was followed."""
    out = 0
    while at < end and out < _MOST_INFLATED:
        piece = read(at, 65536)
        at += len(piece)
        while piece or not getattr(decoder, "needs_input", True):
            try:
                made = decoder.decompress(piece, 1 << 20)
            except (zlib.error, lzma.LZMAError, OSError):
                return min(at, end)
            piece = getattr(decoder, "unconsumed_tail", b"")
            out += len(made)
            if decoder.eof:
                return at - len(decoder.unused_data)
            if out >= _MOST_INFLATED or not (made or piece):
                break
    return min(at, end)
