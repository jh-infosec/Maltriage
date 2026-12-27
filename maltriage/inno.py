"""
What an Inno Setup installer installs.

Inno Setup makes more of the world's ordinary installers than anything but
NSIS, and is used to wrap malware for the same reason. Until v0.7.41 its data
was recognised, and the report said that it was not opened.

A table in the program's resources says where three things are. One is the
description: two blocks, compressed, each piece of them with its checksum.
The first is everything the author of the installer wrote, whose layout has
changed with nearly every version, and the second is a plain table with a
row for each file: where it is, how long, and its hash. The next is the files
themselves, many to a chunk. The last is the program that does the
installing, compressed like the description.

So the second block is what is read. Its rows have had a few lengths over the
years, and the one that fits is the one that is used. Every file is checked
against the hash the installer has of it. The first block is read only for
the names, which are looked for by the shape of the entries they are in; a
file whose entry is not found for certain is numbered. Its text, with the
commands the installer runs and the strings of its script, is a member too.

Not read: files under a password, files kept in another file beside the
program, and versions before 5.2.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import re
import struct
import zlib
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable, Iterator

from . import resources, sevenzip, zips

Read = Callable[[int, int], bytes]

_TABLE = b"rDlPtS"
_TABLES = {1: "<IIIIII", 2: "<qqIIqqI"}
_NAMED = re.compile(rb"Inno Setup Setup Data \((\d+)\.(\d+)\.(\d+)")
_CHUNK = b"zlb\x1a"
_PIECE, _BLOCK = 4096, 65536
_MOST_DESCRIPTION, _MOST_ENGINE, _MOST_DICTIONARY = 64 << 20, 32 << 20, 256 << 20
_MOST_FILES = 100_000
#: How far after its name the description's first block can be: since 6.5 what
#: is said about the password is in between.
_BETWEEN = 256

#: (bytes of a chunk's offset, bytes of the hash, bytes of the flags) in a
#: row. The rest of it has not changed: which disks, where in the chunk, two
#: lengths, a time and a version.
_ROWS = ((4, 20, 2), (8, 32, 1), (4, 32, 1), (4, 16, 2), (4, 32, 2), (8, 32, 2))
_HASHES = {16: "md5", 20: "sha1", 32: "sha256"}
#: Which bits of the flags say (a program's calls are rewritten, encrypted,
#: compressed), by how many bytes there are.
_FLAGS = {2: (1 << 4, 1 << 6, 1 << 7), 1: (1 << 2, 1 << 3, 1 << 4)}


class Unreadable(ValueError):
    pass


class Encrypted(Unreadable):
    pass


@dataclass
class File:
    name: str
    chunk: int
    offset: int
    size: int
    packed: int
    digest: bytes
    calls: bool
    encrypted: bool
    compressed: bool
    elsewhere: bool


def table_of(read: Read, end: int) -> bytes | None:
    """The table that says where everything is, from the resources."""
    for at, size in resources.declared(read, end):
        if size >= 40 and read(at, 6) == _TABLE:
            return read(at, min(size, 256))
    return None


# Rewritten calls.

_CALL = re.compile(rb"[\xe8\xe9].{4}", re.S)


def _calls_put_back(data: bytes, base: int, flips: bool) -> bytes:
    """A program compresses better when its calls name where they go to and
    not how far that is, so they are rewritten, in blocks of 64 KiB. This is
    the way back. Since 5.3.9 the last byte is turned over as well."""
    out = bytearray(data)
    for found in _CALL.finditer(data):
        at = found.start() + 1
        if data[at + 3] not in (0, 0xFF):
            continue
        far = int.from_bytes(data[at:at + 3], "little") - (base + at + 4) & 0xFFFFFF
        out[at:at + 3] = far.to_bytes(3, "little")
        if flips and far & 0x800000:
            out[at + 3] ^= 0xFF
    return bytes(out)


# The description.

def _wide(version: tuple[int, ...]) -> bool:
    return version >= (7,)


def _stored(read: Read, at: int, end: int, wide: bool) -> tuple[int, int, bool] | None:
    """(where a block's pieces start, where they end, whether they are
    compressed), if a block is here."""
    layout = "<IQB" if wide else "<IIB"
    head = read(at, struct.calcsize(layout))
    if len(head) < struct.calcsize(layout) or zlib.crc32(head[4:]) != struct.unpack_from("<I", head)[0]:
        return None
    _, size, packed = struct.unpack(layout, head)
    start = at + len(head)
    return (start, start + size, bool(packed)) if packed < 2 and start + size <= end else None


def _block(read: Read, where: tuple[int, int, bool], most: int) -> bytes:
    at, end, packed = where
    if end - at > most:
        raise Unreadable(f"a block of {end - at} bytes")
    pieces = []
    while at < end:
        piece = read(at, min(_PIECE + 4, end - at))
        if len(piece) < 5 or zlib.crc32(piece[4:]) != struct.unpack_from("<I", piece)[0]:
            raise Unreadable("a block whose checksum does not hold")
        pieces.append(piece[4:])
        at += len(piece)
    if not packed:
        return b"".join(pieces)
    out = bytearray()
    for piece in _unpacked(iter(pieces)):
        out += piece
        if len(out) > most:
            raise Unreadable(f"a block of more than {most} bytes")
    return bytes(out)


def _taken(pieces: Iterator[bytes], size: int) -> tuple[bytes, Iterator[bytes]]:
    """The first `size` bytes, and what is left."""
    held = b""
    while len(held) < size:
        piece = next(pieces, None)
        if piece is None:
            raise EOFError("the data stops before its own end")
        held += piece

    def rest() -> Iterator[bytes]:
        if held[size:]:
            yield held[size:]
        yield from pieces
    return held[:size], rest()


def _unpacked(pieces: Iterator[bytes]) -> Iterator[bytes]:
    """By what it starts with: the method is said only in the first block."""
    first = next(pieces, b"")
    while 0 < len(first) < 6:
        more = next(pieces, None)
        if more is None:
            break
        first += more

    def everything() -> Iterator[bytes]:
        yield first
        yield from pieces
    if first[:3] == b"BZh":
        yield from sevenzip._through(bz2.BZ2Decompressor(), everything())
        return
    if len(first) > 1 and first[0] == 0x78 and int.from_bytes(first[:2], "big") % 31 == 0:
        decoder = zlib.decompressobj()
        for piece in everything():
            while piece and not decoder.eof:
                out = decoder.decompress(piece, _BLOCK)
                piece = decoder.unconsumed_tail
                if out:
                    yield out
        return
    if len(first) > 5 and first[0] < 225 and first[5] == 0:
        settings, rest = _taken(everything(), 5)
        packed, dictionary = struct.unpack("<BI", settings)
        step: dict[str, int] = {"id": lzma.FILTER_LZMA1, "lc": packed % 9, "lp": packed // 9 % 5,
                                "pb": packed // 45}
    elif first and first[0] <= 40:
        settings, rest = _taken(everything(), 1)
        dictionary = 0xFFFFFFFF if settings[0] == 40 else (2 | settings[0] & 1) << (settings[0] // 2 + 11)
        step = {"id": lzma.FILTER_LZMA2}
    else:
        raise Unreadable("a compression that is not one this reader knows")
    if dictionary > _MOST_DICTIONARY:
        raise Unreadable(f"a dictionary of {dictionary} bytes")
    step["dict_size"] = max(4096, dictionary)
    yield from sevenzip._through(lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[step]), rest)


class Installer:
    """`read` over the whole program, whose own content ends at `end`."""

    def __init__(self, read: Read, end: int):
        table = table_of(read, end)
        layout = _TABLES.get(struct.unpack_from("<I", table, 12)[0]) if table else None
        if table is None or layout is None or len(table) < 16 + struct.calcsize(layout):
            raise Unreadable("no table of where its parts are")
        self._read = read
        self.end, self._engine, _, self._engine_crc, about, self._data = struct.unpack_from(
            layout, table, 16)[:6]
        named = _NAMED.match(read(about, 64))
        if named is None:
            raise Unreadable("a description that does not say its version")
        self.version = tuple(int(n) for n in named.groups())
        at = about + 64
        first = next((found for skip in range(_BETWEEN)
                      if (found := _stored(read, at + skip, end, _wide(self.version)))), None)
        second = _stored(read, first[1], end, _wide(self.version)) if first else None
        if first is None or second is None:
            raise Unreadable("a description that is not where it should be")
        try:
            self._about = _block(read, first, _MOST_DESCRIPTION)
            self.files = self._rows(_block(read, second, _MOST_DESCRIPTION))
        except (lzma.LZMAError, Unreadable, EOFError) as exc:
            # Since 6.5 all of it can be under the password.
            if self.version >= (6, 5) and first[0] > at + 32:
                raise Encrypted("the description of it is encrypted") from exc
            raise
        self._described = (about, second[1])

    def name_files(self) -> None:
        for number, name in _names(self._about, len(self.files), self.version).items():
            self.files[number].name = name

    def extents(self) -> list[tuple[int, int]]:
        """Where in the program the parts of it that are read are."""
        engine = _stored(self._read, self._engine, self.end, _wide(self.version))
        chunks = {(f.chunk, f.packed) for f in self.files if not f.encrypted and not f.elsewhere}
        return [self._described, *([(self._engine, engine[1])] if engine else []),
                *((self._data + at, self._data + at + 4 + size) for at, size in chunks)]

    def _rows(self, data: bytes) -> list[File]:
        if not data:
            return []
        for offset, digest, flags in _ROWS:
            size = 8 + offset + 24 + digest + 16 + flags
            if len(data) % size or len(data) // size > _MOST_FILES:
                continue
            found = [self._row(data[at:at + size], n, offset, digest, flags)
                     for n, at in enumerate(range(0, len(data), size), start=1)]
            if all(found):
                return found
        raise Unreadable("a table of files in no layout this reader knows")

    def _row(self, row: bytes, number: int, offset: int, digest: int, flags: int) -> File | None:
        first, last = struct.unpack_from("<ii", row)
        chunk = int.from_bytes(row[8:8 + offset], "little")
        inside, size, packed = struct.unpack_from("<qqq", row, 8 + offset)
        elsewhere = first > 0 or last > 0 or not self._data
        if min(first, last, inside, size, packed) < 0 or last < first or \
                not elsewhere and self._data + chunk + 4 + packed > self.end:
            return None
        calls, encrypted, compressed = (bool(int.from_bytes(row[-flags:], "little") & bit)
                                        for bit in _FLAGS[flags])
        return File(f"file {number}", chunk, inside, size, packed,
                    row[32 + offset:32 + offset + digest], calls, encrypted, compressed, elsewhere)

    @property
    def text(self) -> str:
        """Every line of text in what the author wrote."""
        found = [(m.start(), m[0].decode("utf-16-le")) for m in _WIDE_TEXT.finditer(self._about)]
        found += [(m.start(), m[0].decode("ascii")) for m in _TEXT.finditer(self._about)]
        return "\n".join(text for _, text in sorted(found))

    def engine(self) -> bytes | None:
        """The program that does the installing, when it is as long and has
        the checksum the table says."""
        where = _stored(self._read, self._engine, self.end, _wide(self.version))
        if where is None:
            return None
        packed = _block(self._read, where, _MOST_ENGINE)
        for flips in (True, False, None):
            data = packed if flips is None else _calls_put_back(packed, 0, flips)
            if zlib.crc32(data) == self._engine_crc:
                return data
        return packed

    def contents(self, chosen: Callable[[File], bool],
                 stop: Callable[[], bool] = lambda: False) -> Iterator[tuple[File, "Content"]]:
        """The files `chosen` picks, chunk by chunk, each read before the
        next is asked for."""
        chunks: dict[int, list[File]] = {}
        for file in self.files:
            if not file.encrypted and not file.elsewhere and chosen(file):
                chunks.setdefault(file.chunk, []).append(file)
        for chunk, files in chunks.items():
            files.sort(key=lambda file: file.offset)
            stream, at = self._stream(files[0]), 0
            for file in files:
                if file.offset < at:
                    # The same bytes under another name, or two files that
                    # share some: from the start again.
                    stream, at = self._stream(file), 0
                content = Content(stream, file, file.offset - at, self.version >= (5, 3, 9), stop)
                yield file, content
                if not content.finish():
                    if stop():
                        return
                    break
                at = file.offset + file.size

    def _stream(self, file: File) -> "sevenzip._Stream":
        at = self._data + file.chunk

        def pieces() -> Iterator[bytes]:
            if self._read(at, 4) != _CHUNK:
                raise Unreadable("a chunk without its mark")
            yield from _raw(self._read, at + 4, at + 4 + file.packed)
        return sevenzip._Stream(_unpacked(pieces()) if file.compressed else pieces())


def _raw(read: Read, at: int, end: int) -> Iterator[bytes]:
    while at < end:
        piece = read(at, min(_BLOCK, end - at))
        if not piece:
            raise EOFError("the data stops before its own end")
        yield piece
        at += len(piece)


class Content(io.RawIOBase):
    """One file's bytes, its calls put back, and its hash looked at."""

    def __init__(self, stream: "sevenzip._Stream", file: File, before: int, flips: bool,
                 stop: Callable[[], bool]):
        self._stream, self._file, self._before = stream, file, before
        self._flips, self._stop = flips, stop
        self._left, self._held, self._at = file.size, b"", 0
        self._hash = hashlib.new(_HASHES[len(file.digest)], usedforsecurity=False)
        self._failed: Exception | None = None
        #: Whether all of it was read and the hash holds.
        self.sound: bool | None = None

    def readable(self) -> bool:
        return True

    def _exactly(self, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            piece = self._stream.read(size - len(out))
            if not piece:
                raise EOFError("the data stops before its own end")
            out += piece
        return bytes(out)

    def _next(self) -> bytes:
        if self._failed is not None:
            raise zips.kept(self._failed)
        try:
            while self._before > 0:
                if self._stop():
                    raise Unreadable("there was no time to get to it")
                self._before -= len(self._exactly(min(_BLOCK, self._before)))
            block = self._exactly(min(_BLOCK, self._left))
        except Exception as exc:
            self._failed = zips.kept(exc)
            raise
        if self._file.calls:
            block = _calls_put_back(block, self._at, self._flips)
        self._left -= len(block)
        self._at += len(block)
        self._hash.update(block)
        return block

    def readinto(self, buffer: Any) -> int:
        if not self._held and (self._left or self._before):
            self._held = self._next()
        out, self._held = self._held[:len(buffer)], self._held[len(buffer):]
        buffer[:len(out)] = out
        if not out and self.sound is None:
            self.sound = self._hash.digest() == self._file.digest
        return len(out)

    def close(self) -> None:
        """Left open: `finish` passes over what was not read."""

    def finish(self) -> bool:
        """Passes over what is left. Whether the next file can be read."""
        try:
            while self._left > 0 or self._before > 0:
                if self._stop():
                    return False
                self._next()
        except Exception:
            return False
        return True


# Names.

_TEXT = re.compile(rb"[\x20-\x7e\t]{4,}")
_WIDE_TEXT = re.compile(rb"(?:[\x20-\x7e\t]\x00){4,}")
#: Strings in a file's entry, and what is between the last of them and the
#: number of its row: the versions of Windows it is for, and since 6.5 a hash.
#: Then what is between that and the next entry.
_ENTRY, _NEW_ENTRY = (10, 20, 19), (16, 53, 24)
#: The row of an entry with no file behind it: the uninstaller, for one.
_NO_ROW = 0xFFFFFFFF


def _names(about: bytes, files: int, version: tuple[int, ...]) -> dict[int, str]:
    """{row: name}. An entry begins with the name the file had for whoever
    made the installer, which is left out, so with an empty string, and then
    where it goes: "{app}\\setup.exe". Entries follow one another, and that is
    what says it is one: where only a single one reads, it is not believed."""
    wide = version >= (6,) or \
        about.count(b"{\x00a\x00p\x00p\x00}\x00") >= about.count(b"{app}")
    layout = _NEW_ENTRY if version >= (6, 5) else _ENTRY
    out: dict[int, str] = {}
    past = 0
    for start in re.finditer(rb"\x00{4}(?=....\{" + (rb"\x00" if wide else b"") + b")", about, re.S):
        at = start.start()
        if at < past:
            continue
        found = []
        while (entry := _entry(about, at, layout, wide)) and (entry[1] < files or entry[1] == _NO_ROW):
            found.append(entry[:2])
            at = entry[2]
        if len(found) > 1:
            past = at
            for name, row in found:
                if name and row != _NO_ROW:
                    out.setdefault(row, name)
    return out


def _entry(about: bytes, at: int, layout: tuple[int, int, int],
           wide: bool) -> tuple[str, int, int] | None:
    """(name, row, where the next one is) of the entry at `at`, if one is."""
    strings, between, after = layout
    name = ""
    for number in range(strings):
        if at + 4 > len(about):
            return None
        size = struct.unpack_from("<I", about, at)[0]
        at += 4
        if size > 65536 or at + size > len(about):
            return None
        if number == 1:
            name = about[at:at + size].decode("utf-16-le" if wide else "cp1252", "replace")
        at += size
    if at + between + 4 > len(about):
        return None
    row = struct.unpack_from("<I", about, at + between)[0]
    name = re.sub(r"[\x00-\x1f\x7f]", " ", name.replace("/", "\\").rsplit("\\", 1)[-1])
    return name.strip(), row, at + between + 4 + after
