"""
7-Zip archives.

Until v0.7.39 one was recognised and not opened, because unpacking it was
thought to need a decompressor this tool does not take. It does not: LZMA and
LZMA2, which nearly every one uses, are in Python's own `lzma`, and so are the
filters 7-Zip puts programs through, all but one that is written out here.

Files in a 7z are usually packed one after another as a single stream, so one
cannot be read without everything before it. They are given in that order, and
what is not wanted is decompressed and passed over.

Everything the archive says about itself is checked against the file or
bounded before it is used. PPMd is in `ppmd.py`, since v0.7.46. What is
encrypted is read when a password came with it (`passwords.py`).
"""

from __future__ import annotations

import bz2
import io
import lzma
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from . import inflate64, locks, ppmd, zips
from .passwords import Finder

MAGIC = b"7z\xbc\xaf\x27\x1c"
#: The largest list of files read, how many files, streams and coders one may
#: have, and the largest dictionary a stream may ask for.
_MOST_HEADER, _MOST_FILES, _MOST_FOLDERS, _MOST_CODERS = 16 << 20, 100_000, 100_000, 8
_MOST_DICTIONARY = 256 << 20
_PIECE = 1 << 18
#: What is asked of a decompressor at once. When it meets damage it says so and
#: gives nothing, so this is the most that is lost of what came before.
_AT_ONCE = 8192

_COPY, _LZMA, _LZMA2, _DELTA = b"\x00", b"\x03\x01\x01", b"\x21", b"\x03"
_DEFLATE, _DEFLATE64, _BZIP2 = b"\x04\x01\x08", b"\x04\x01\x09", b"\x04\x02\x02"
_BCJ2, _AES = b"\x03\x03\x01\x1b", b"\x06\xf1\x07\x01"
_BRANCH = {b"\x03\x03\x01\x03": lzma.FILTER_X86, b"\x04": lzma.FILTER_X86,
           b"\x03\x03\x02\x05": lzma.FILTER_POWERPC, b"\x05": lzma.FILTER_POWERPC,
           b"\x03\x03\x04\x01": lzma.FILTER_IA64, b"\x06": lzma.FILTER_IA64,
           b"\x03\x03\x05\x01": lzma.FILTER_ARM, b"\x07": lzma.FILTER_ARM,
           b"\x03\x03\x07\x01": lzma.FILTER_ARMTHUMB, b"\x08": lzma.FILTER_ARMTHUMB,
           b"\x03\x03\x08\x05": lzma.FILTER_SPARC, b"\x09": lzma.FILTER_SPARC}
_PPMD = b"\x03\x04\x01"
_NAMES = {b"\x04\xf7\x11\x01": "Zstandard", b"\x0a": "the ARM64 filter"}


class Encrypted(ValueError):
    """The list of files itself is encrypted."""


@dataclass
class _Folder:
    """A stream, and the steps that unpack it."""
    coders: list[tuple[bytes, int, int, bytes]] = field(default_factory=list)
    binds: dict[int, int] = field(default_factory=dict)     # input: the output it is
    packed: list[int] = field(default_factory=list)         # inputs that are in the file
    sizes: list[int] = field(default_factory=list)
    first_packed: int = 0
    files: int = 1

    @property
    def encrypted(self) -> bool:
        return any(coder[0] == _AES for coder in self.coders)

    @property
    def main(self) -> int:
        bound = set(self.binds.values())
        for output in range(len(self.sizes)):
            if output not in bound:
                return output
        raise ValueError("a stream with no end")

    @property
    def size(self) -> int:
        return self.sizes[self.main]


@dataclass
class Member:
    name: str
    size: int
    folder: int | None      # `None` for one with nothing in it
    crc: int | None
    encrypted: bool
    is_directory: bool


class _Header:
    def __init__(self, data: bytes):
        self._data, self._at = data, 0

    def byte(self) -> int:
        if self._at >= len(self._data):
            raise ValueError("a list of files that stops part way")
        self._at += 1
        return self._data[self._at - 1]

    def take(self, size: int) -> bytes:
        if size > len(self._data) - self._at:
            raise ValueError("a list of files that stops part way")
        self._at += size
        return self._data[self._at - size:self._at]

    def number(self) -> int:
        first, value = self.byte(), 0
        mask = 0x80
        for n in range(8):
            if not first & mask:
                return value | (first & (mask - 1)) << (8 * n)
            value |= self.byte() << (8 * n)
            mask >>= 1
        return value

    def count(self, most: int) -> int:
        value = self.number()
        if value > most:
            raise ValueError(f"{value} of something there can be {most} of")
        return value

    def flags(self, count: int) -> list[bool]:
        raw = self.take((count + 7) // 8)
        return [bool(raw[n // 8] & 0x80 >> n % 8) for n in range(count)]

    def flags_or_all(self, count: int) -> list[bool]:
        return [True] * count if self.byte() else self.flags(count)

    def checksums(self, count: int) -> list[int | None]:
        return [int.from_bytes(self.take(4), "little") if there else None
                for there in self.flags_or_all(count)]


class Archive:
    def __init__(self, handle, finder: Finder | None = None):
        self._handle, self._finder = handle, finder
        self._password: str | None = None
        self._keys: dict[tuple[str, bytes, int], bytes] = {}
        #: Whether what is encrypted in it can be read.
        self.unlocked = False
        self._size = handle.seek(0, io.SEEK_END)
        self.members: list[Member] = []
        self._folders: list[_Folder] = []
        self._packed: list[tuple[int, int]] = []
        self._listing: tuple[int, int] | None = None
        handle.seek(0)
        start = handle.read(32)
        if len(start) < 32 or start[:6] != MAGIC:
            raise ValueError("not a 7z archive")
        offset, size, crc = struct.unpack("<QQI", start[12:32])
        if not size:
            return
        header = self._bytes(32 + offset, size)
        self._listing = (32 + offset, 32 + offset + size)
        if zlib.crc32(header) != crc:
            raise ValueError("a list of files whose checksum does not hold")
        for _ in range(4):
            reader = _Header(header)
            kind = reader.byte()
            if kind == 1:
                self._read(reader)
                return
            if kind != 0x17:
                break
            packed, folders, parts = self._streams(reader)
            if len(folders) != 1:
                break
            if folders[0].encrypted and not self._opened(folders[0], packed, folders[0].size, parts[0][2]):
                raise Encrypted("the list of files is encrypted")
            if folders[0].size > _MOST_HEADER:
                raise ValueError(f"a list of files of {folders[0].size} bytes")
            header = b"".join(self._unpacked(folders[0], packed))
        raise ValueError("a list of files that does not read")

    def _opened(self, folder: _Folder, packed: list[tuple[int, int]], size: int, crc: int | None) -> bool:
        """Whether a password is found that the first `size` bytes of this
        stream unpack with. Nothing else tells a wrong one."""
        if self._finder is None or size > _MOST_HEADER << 2:
            return False
        finder = self._finder

        def opens(word: str) -> bool:
            self._password = word
            found = 0
            left = size
            try:
                for piece in self._unpacked(folder, packed):
                    found = zlib.crc32(piece[:left], found)
                    left -= min(len(piece), left)
                    if not left:
                        break
                    if finder.stop():
                        return False
            except Exception:
                return False
            return not left and (found == crc if crc is not None else len(folder.coders) > 1)
        self._password = finder.find(opens)
        self.unlocked = self._password is not None
        return self.unlocked

    def unlock(self) -> bool:
        """Look for the password of the files, by the one that is quickest to
        unpack. A list of files that was encrypted has the same."""
        first: dict[int, Member] = {}
        for member in self.members:
            if member.encrypted and member.folder is not None:
                first.setdefault(member.folder, member)
        for folder, member in sorted(first.items(), key=lambda item: item[1].size)[:3]:
            if self._opened(self._folders[folder], self._packed, member.size, member.crc):
                return True
        return False

    def _deciphered(self, settings: bytes, pieces: Iterator[bytes]) -> Iterator[bytes]:
        if self._password is None or len(settings) < 2:
            raise ValueError("encrypted, and no password opens it")
        first, second = settings[:2]
        salt_size = (first >> 7 & 1) + (second >> 4)
        start_size = (first >> 6 & 1) + (second & 15)
        salt, start = settings[2:2 + salt_size], settings[2 + salt_size:2 + salt_size + start_size]
        power = first & 63
        if power > locks.MOST_POWER and power != 63:
            raise ValueError(f"a key that is hashed 2 to the {power} times")
        known = (self._password, salt, power)
        if known not in self._keys:
            self._keys.clear()
            self._keys[known] = locks.seven_key(*known)
        return locks.chained(self._keys[known], start.ljust(16, b"\0")[:16], pieces)

    def extents(self, base: int) -> list[tuple[int, int]]:
        """Where the packed streams of what is not encrypted are, counted
        from `base`, and the list of files."""
        out = [(base + self._listing[0], base + self._listing[1])] if self._listing else []
        for folder in self._folders:
            if not folder.encrypted:
                out.extend((base + at, base + at + size) for at, size in
                           self._packed[folder.first_packed:folder.first_packed + len(folder.packed)])
        return out

    def _bytes(self, offset: int, size: int) -> bytes:
        if size > _MOST_HEADER or offset + size > self._size:
            raise ValueError("a list of files that is not in the file")
        self._handle.seek(offset)
        return self._handle.read(size)

    # The list of files.

    def _streams(self, reader: _Header):
        packed: list[tuple[int, int]] = []
        folders: list[_Folder] = []
        parts: list[tuple[int, int, int | None]] | None = None
        checks: list[int | None] = []
        while (kind := reader.byte()) != 0:
            if kind == 6:
                at = 32 + reader.number()
                count = reader.count(_MOST_FOLDERS * 4)
                while (kind := reader.byte()) != 0:
                    if kind == 9:
                        for _ in range(count):
                            size = reader.number()
                            packed.append((at, size))
                            at += size
                    elif kind == 0x0A:
                        reader.checksums(count)
                    else:
                        raise ValueError("a packed stream described in no known way")
            elif kind == 7:
                if reader.byte() != 0x0B:
                    raise ValueError("streams with no steps")
                count = reader.count(_MOST_FOLDERS)
                if reader.byte():
                    raise ValueError("steps kept somewhere else")
                folders = [self._folder(reader) for _ in range(count)]
                first = 0
                for folder in folders:
                    folder.first_packed = first
                    first += len(folder.packed)
                if reader.byte() != 0x0C:
                    raise ValueError("streams with no sizes")
                for folder in folders:
                    folder.sizes = [reader.number() for _ in range(sum(c[2] for c in folder.coders))]
                checks = [None] * count
                while (kind := reader.byte()) != 0:
                    if kind != 0x0A:
                        raise ValueError("a stream described in no known way")
                    checks = reader.checksums(count)
            elif kind == 8:
                parts = self._parts(reader, folders, checks)
            else:
                raise ValueError("a list of files in no known order")
        if parts is None:
            parts = [(n, folder.size, checks[n] if checks else None) for n, folder in enumerate(folders)]
        return packed, folders, parts

    @staticmethod
    def _folder(reader: _Header) -> _Folder:
        folder = _Folder()
        inputs = outputs = 0
        for _ in range(reader.count(_MOST_CODERS)):
            flags = reader.byte()
            if flags & 0x80:
                raise ValueError("a step written in no known way")
            method = reader.take(flags & 15)
            into, out = (reader.count(8), reader.count(8)) if flags & 0x10 else (1, 1)
            settings = reader.take(reader.count(1024)) if flags & 0x20 else b""
            folder.coders.append((method, into, out, settings))
            inputs += into
            outputs += out
        if not folder.coders or not outputs:
            raise ValueError("a stream with no steps")
        for _ in range(outputs - 1):
            into, out = reader.count(inputs), reader.count(outputs)
            folder.binds[into] = out
        many = inputs - (outputs - 1)
        if many == 1:
            folder.packed = [n for n in range(inputs) if n not in folder.binds][:1]
        else:
            folder.packed = [reader.count(inputs) for _ in range(max(0, many))]
        return folder

    @staticmethod
    def _parts(reader: _Header, folders: list[_Folder], checks: list[int | None]):
        kind = reader.byte()
        if kind == 0x0D:
            for folder in folders:
                folder.files = reader.count(_MOST_FILES)
            kind = reader.byte()
        if sum(folder.files for folder in folders) > _MOST_FILES:
            raise ValueError("more files than are read")
        sizes: list[tuple[int, int]] = []
        for n, folder in enumerate(folders):
            left = folder.size
            for part in range(folder.files):
                size = left if part == folder.files - 1 else reader.number() if kind == 9 else 0
                if size > left:
                    raise ValueError("files longer than the stream they are in")
                left -= size
                sizes.append((n, size))
        if kind == 9:
            kind = reader.byte()
        alone = {n for n, folder in enumerate(folders)
                 if folder.files == 1 and n < len(checks) and checks[n] is not None}
        found: list[int | None] = []
        while kind != 0:
            if kind == 0x0A:
                found = reader.checksums(sum(1 for n, _ in sizes if n not in alone))
            else:
                raise ValueError("files described in no known way")
            kind = reader.byte()
        given = iter(found)
        return [(n, size, checks[n] if n in alone else next(given, None)) for n, size in sizes]

    def _read(self, reader: _Header) -> None:
        kind = reader.byte()
        if kind == 2:
            while reader.number():
                reader.take(reader.number())
            kind = reader.byte()
        if kind == 3:
            self._streams(reader)
            kind = reader.byte()
        parts = []
        if kind == 4:
            self._packed, self._folders, parts = self._streams(reader)
            kind = reader.byte()
        if kind != 5:
            return
        count = reader.count(_MOST_FILES)
        names, empty, real = [f"file {n}" for n in range(1, count + 1)], [False] * count, []
        attributes: list[int] = [0] * count
        while (kind := reader.number()) != 0:
            size = reader.number()
            body = _Header(reader.take(size))
            if kind == 0x0E:
                empty = body.flags(count)
            elif kind == 0x0F:
                real = body.flags(sum(empty))
            elif kind == 0x11 and not body.byte():
                text = body.take(size - 1).decode("utf-16-le", "replace").split("\x00")
                names = [text[n] if n < len(text) else names[n] for n in range(count)]
            elif kind == 0x15:
                there = body.flags_or_all(count)
                if not body.byte():
                    attributes = [int.from_bytes(body.take(4), "little") if t else 0 for t in there]
        given, blanks = iter(parts), iter(real)
        for n in range(count):
            if empty[n]:
                self.members.append(Member(names[n], 0, None, None, False, not next(blanks, False)))
                continue
            part = next(given, None)
            if part is None:
                break
            folder = self._folders[part[0]]
            self.members.append(Member(names[n], part[1], part[0], part[2], folder.encrypted,
                                       bool(attributes[n] & 0x10)))

    # What the streams hold.

    def _unpacked(self, folder: _Folder, packed: list[tuple[int, int]]) -> Iterator[bytes]:
        if not folder.sizes:
            raise ValueError("a stream with no sizes")
        return _bounded(self._output(folder, packed, folder.main, 0), folder.size)

    def _output(self, folder: _Folder, packed, output: int, depth: int) -> Iterator[bytes]:
        if depth > _MOST_CODERS:
            raise ValueError("steps that go round in a circle")
        first_in = first_out = 0
        for method, into, out, settings in folder.coders:
            if output < first_out + out:
                break
            first_in += into
            first_out += out
        else:
            raise ValueError("a step that is not there")
        inputs = [self._input(folder, packed, first_in + n, depth) for n in range(into)]
        size = folder.sizes[output]
        if method == _BCJ2:
            if into != 4:
                raise ValueError("BCJ2 with something missing")
            return _bcj2([io.BufferedReader(Pieces(i)) for i in inputs], size)
        if into != 1 or out != 1:
            raise ValueError("a step with more than one end")
        if method == _AES:
            return self._deciphered(settings, inputs[0])
        return _step(method, settings, inputs[0], size)

    def _input(self, folder: _Folder, packed, number: int, depth: int) -> Iterator[bytes]:
        if number in folder.binds:
            return _bounded(self._output(folder, packed, folder.binds[number], depth + 1),
                            folder.sizes[folder.binds[number]])
        if number not in folder.packed:
            raise ValueError("a step with nothing to read")
        index = folder.first_packed + folder.packed.index(number)
        if index >= len(packed):
            raise ValueError("a stream that is not in the file")
        return self._raw(*packed[index])

    def _raw(self, at: int, size: int) -> Iterator[bytes]:
        while size > 0:
            self._handle.seek(at)
            piece = self._handle.read(min(size, _PIECE))
            if not piece:
                raise EOFError("the data stops before its own end")
            yield piece
            at += len(piece)
            size -= len(piece)

    def contents(self, stop: Callable[[], bool] = lambda: False
                 ) -> Iterator[tuple[Member, "Content"]]:
        """Every file that has something in it, in the order they are packed.
        Each has to be finished with before the next is asked for. `stop` is
        asked while what nobody wants is passed over."""
        stream, current, failed = None, None, None
        for member in self.members:
            if member.folder is None or member.is_directory or member.encrypted and not self.unlocked:
                continue
            if member.folder != current:
                current, failed = member.folder, None
                try:
                    stream = _Stream(self._unpacked(self._folders[current], self._packed))
                except (ValueError, IndexError) as exc:
                    stream, failed = None, zips.kept(exc)
            content = Content(stream, member, failed)
            yield member, content
            content.finish(stop)
            failed = content.failed


class _Stream:
    def __init__(self, pieces: Iterator[bytes]):
        self._pieces, self._held = pieces, b""

    def read(self, size: int) -> bytes:
        while not self._held:
            piece = next(self._pieces, None)
            if piece is None:
                raise EOFError("the data stops before its own end")
            self._held = piece
        out, self._held = self._held[:size], self._held[size:]
        return out


class Content(io.RawIOBase):
    """One file's bytes, checked against the checksum the archive gives."""

    def __init__(self, stream: _Stream | None, member: Member, failed: Exception | None):
        self._stream, self._left, self._crc = stream, member.size, 0
        self._wanted, self.failed = member.crc, failed
        self.sound: bool | None = None

    def readable(self) -> bool:
        return True

    def _next(self, size: int) -> bytes:
        if self.failed is not None:
            raise zips.kept(self.failed)
        if not self._left:
            return b""
        try:
            out = self._stream.read(min(size, self._left))
        except Exception as exc:
            self.failed = zips.kept(exc)
            raise
        self._left -= len(out)
        self._crc = zlib.crc32(out, self._crc)
        if not self._left and self._wanted is not None:
            self.sound = self._crc == self._wanted
        return out

    def readinto(self, buffer) -> int:
        out = self._next(len(buffer))
        buffer[:len(out)] = out
        return len(out)

    def finish(self, stop: Callable[[], bool]) -> None:
        """Pass over what was not read: the next file is behind it."""
        try:
            while self._left and self.failed is None:
                if stop():
                    self.failed = TimeoutError("no time left")
                    return
                self._next(_PIECE)
        except Exception:       # kept in `failed`, for the file after this one
            pass


class Pieces(io.RawIOBase):
    def __init__(self, pieces: Iterator[bytes]):
        self._pieces, self._held = pieces, b""

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        while not self._held:
            piece = next(self._pieces, None)
            if piece is None:
                return 0
            self._held = piece
        out, self._held = self._held[:len(buffer)], self._held[len(buffer):]
        buffer[:len(out)] = out
        return len(out)


def _bounded(pieces: Iterator[bytes], size: int) -> Iterator[bytes]:
    for piece in pieces:
        if len(piece) >= size:
            yield piece[:size]
            return
        size -= len(piece)
        yield piece
    if size:
        raise EOFError("the data stops before its own end")


def _through(decoder: Any, pieces: Iterator[bytes]) -> Iterator[bytes]:
    for piece in pieces:
        while True:
            out = decoder.decompress(piece, _AT_ONCE)
            piece = b""
            if out:
                yield out
            if decoder.eof:
                return
            if decoder.needs_input:
                break


def _step(method: bytes, settings: bytes, pieces: Iterator[bytes], size: int) -> Iterator[bytes]:
    if method == _COPY:
        return pieces
    if method == _LZMA:
        if len(settings) != 5 or settings[0] >= 225:
            raise ValueError("LZMA with no settings")
        first = settings[0]
        return _through(_raw_lzma({"id": lzma.FILTER_LZMA1, "lc": first % 9, "lp": first // 9 % 5,
                                   "pb": first // 45,
                                   "dict_size": _dictionary(int.from_bytes(settings[1:], "little"), size)}),
                        pieces)
    if method == _LZMA2:
        if len(settings) != 1 or settings[0] > 40:
            raise ValueError("LZMA2 with no settings")
        bits = settings[0]
        asked = 0xFFFFFFFF if bits == 40 else (2 | bits & 1) << (bits // 2 + 11)
        return _through(_raw_lzma({"id": lzma.FILTER_LZMA2, "dict_size": _dictionary(asked, size)}), pieces)
    if method == _DELTA:
        return _filtered({"id": lzma.FILTER_DELTA, "dist": (settings[0] if settings else 0) + 1}, pieces)
    if method in _BRANCH:
        return _filtered({"id": _BRANCH[method]}, pieces)
    if method == _DEFLATE:
        return _inflated(pieces)
    if method == _BZIP2:
        return _bunzipped(pieces)
    if method == _DEFLATE64:
        return _inflated64(pieces)
    if method == _PPMD:
        if len(settings) != 5:
            raise ValueError("PPMd with no settings")
        return _text(settings[0], int.from_bytes(settings[1:], "little"), pieces, size)
    raise ValueError(f"{_NAMES.get(method, 'method ' + method.hex())} is not something this reader unpacks")


def _text(order: int, memory: int, pieces: Iterator[bytes], size: int) -> Iterator[bytes]:
    def packed() -> Iterator[int]:
        for piece in pieces:
            yield from piece
        raise EOFError("the data stops before its own end")
    model = ppmd.Model()
    model.start(order, memory)
    model.begin(packed().__next__, carryless=False)
    out, symbol = bytearray(), model.symbol
    for _ in range(size):
        byte = symbol()
        if byte < 0:
            break
        out.append(byte)
        if len(out) >= 4096:
            yield bytes(out)
            out.clear()
    yield bytes(out)


def _dictionary(asked: int, size: int) -> int:
    """No more than the stream is long: nothing can be further back."""
    wanted = max(4096, min(asked, size))
    if wanted > _MOST_DICTIONARY:
        raise ValueError(f"a dictionary of {wanted} bytes")
    return wanted


def _raw_lzma(step: dict[str, int], *before: dict[str, int]):
    return lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[*before, step])


def _filtered(step: dict[str, int], pieces: Iterator[bytes]) -> Iterator[bytes]:
    """A filter by itself. `lzma` has them only in front of LZMA2, so what
    goes in is written as LZMA2 that is not compressed."""
    decoder = _raw_lzma({"id": lzma.FILTER_LZMA2, "dict_size": 65536}, step)

    def wrapped() -> Iterator[bytes]:
        first = True
        for piece in pieces:
            for at in range(0, len(piece), 65536):
                part = piece[at:at + 65536]
                yield struct.pack(">BH", 1 if first else 2, len(part) - 1) + part
                first = False
        yield b"\x00"
    return _through(decoder, wrapped())


def _inflated(pieces: Iterator[bytes]) -> Iterator[bytes]:
    decoder = zlib.decompressobj(-15)
    for piece in pieces:
        while piece:
            out = decoder.decompress(piece, _AT_ONCE)
            piece = decoder.unconsumed_tail
            if out:
                yield out
            if decoder.eof:
                return


def _bunzipped(pieces: Iterator[bytes]) -> Iterator[bytes]:
    """One stream after another: 7-Zip packs large files on several cores."""
    decoder = bz2.BZ2Decompressor()
    for piece in pieces:
        while True:
            out = decoder.decompress(piece, _AT_ONCE)
            piece = b""
            if out:
                yield out
            if decoder.eof:
                piece = decoder.unused_data
                decoder = bz2.BZ2Decompressor()
                if not piece:
                    break
            elif decoder.needs_input:
                break


def _inflated64(pieces: Iterator[bytes]) -> Iterator[bytes]:
    decoder = inflate64.Decompressor()
    for piece in pieces:
        decoder.decompress(piece, 0)
    while not decoder.eof:
        out = decoder.decompress(b"", _PIECE)
        if out:
            yield out


_JUMP = re.compile(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", re.S)


def _bcj2(streams: list[io.BufferedReader], size: int) -> Iterator[bytes]:
    """7-Zip's filter for x86 at its highest setting: the addresses of calls
    and of jumps are two streams of their own, and a fourth says, by a range
    coder, which places in the first one they belong to."""
    main, calls, jumps, coded = streams
    start = coded.read(5)
    if len(start) < 5:
        raise EOFError("the data stops before its own end")
    code, span = int.from_bytes(start[1:], "big"), 0xFFFFFFFF
    chances = [1024] * 258
    made, before, held = 0, 0, b""
    while made < size:
        if not held:
            held = main.read(_PIECE)
            if not held:
                raise EOFError("the data stops before its own end")
        out, at = bytearray(), 0
        while at < len(held) and made + len(out) < size:
            # A jump can lie across two pieces: `0F` in the last, `8x` here.
            if before == 0x0F and held[at] & 0xF0 == 0x80:
                end = at + 1
            else:
                match = _JUMP.search(held, at)
                end = match.end() if match else len(held)
            out += held[at:end]
            last = held[end - 1]
            ahead = held[end - 2] if end - at >= 2 else before
            before, at = last, end
            if not (last in (0xE8, 0xE9) or (ahead == 0x0F and last & 0xF0 == 0x80)):
                continue
            if made + len(out) >= size:
                break
            which = ahead if last == 0xE8 else 256 if last == 0xE9 else 257
            bound = (span >> 11) * chances[which]
            if code < bound:
                span = bound
                chances[which] += (2048 - chances[which]) >> 5
                taken = False
            else:
                span -= bound
                code -= bound
                chances[which] -= chances[which] >> 5
                taken = True
            if span < 1 << 24:
                more = coded.read(1)
                if not more:
                    raise EOFError("the data stops before its own end")
                span, code = span << 8 & 0xFFFFFFFF, (code << 8 | more[0]) & 0xFFFFFFFF
            if taken:
                address = (calls if last == 0xE8 else jumps).read(4)
                if len(address) < 4:
                    raise EOFError("the data stops before its own end")
                target = (int.from_bytes(address, "big") - (made + len(out) + 4)) & 0xFFFFFFFF
                out += target.to_bytes(4, "little")
                before = target >> 24
        held = held[at:]
        out = out[:size - made]
        made += len(out)
        yield bytes(out)
