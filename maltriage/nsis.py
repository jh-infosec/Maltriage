"""
What an NSIS installer installs.

NSIS is what a great many honest installers are made with, and what malware
is wrapped in most: a small program everybody has seen, and everything else
compressed behind it. Until v0.7.40 that data was known for what it was, by its
own length, and not opened, so whatever was in it was not reported.

After the program come 28 bytes that say how long the rest is, then either one
compressed stream with everything in it, each piece after its length, or each
piece compressed on its own. The first piece is the installer's script, turned
into numbered steps; the steps that write a file say where its data is and
what it is called. The rest are the files.

The three compressions are close to the ones Python has. LZMA is LZMA. Deflate
leaves out a field, and `inflate64.py` reads it when `zlib` cannot. BZip2 leaves
out every mark and checksum, and those are put back here for `bz2` to read.

Nothing the script does is worked out or run. A name is what the step gives,
without the folder; a file no step names is numbered.
"""

from __future__ import annotations

import bz2
import itertools
import lzma
import re
import struct
import zlib
from collections import Counter
from typing import Callable, Iterator

from . import inflate64

Read = Callable[[int, int], bytes]

_PIECE, _AT_ONCE = 1 << 16, 8192
_COMPRESSED = 0x80000000
#: The script, the pieces, and the dictionary a stream may ask for.
_MOST_SCRIPT, MOST_FILES, _MOST_DICTIONARY = 32 << 20, 100_000, 256 << 20
#: More than a BZip2 block of 900,000 bytes can take.
_MOST_BLOCK = 1_100_000
_WRITES_A_FILE = 20


class Unreadable(ValueError):
    pass


def _joined(read: Read, at: int, end: int) -> Iterator[bytes]:
    while at < end:
        piece = read(at, min(_PIECE, end - at))
        if not piece:
            raise EOFError("the data stops before its own end")
        yield piece
        at += len(piece)


def _lzma(read: Read, at: int, end: int) -> Iterator[bytes]:
    head = read(at, 7)
    skipped = 1 if head[:1] in (b"\x00", b"\x01") and head[1:2] == b"\x5d" else 0
    first, dictionary = struct.unpack_from("<BI", head, skipped)
    if dictionary > _MOST_DICTIONARY:
        raise Unreadable(f"a dictionary of {dictionary} bytes")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
        "id": lzma.FILTER_LZMA1, "lc": first % 9, "lp": first // 9 % 5, "pb": first // 45,
        "dict_size": max(4096, dictionary)}])
    for piece in _joined(read, at + skipped + 5, end):
        while not decoder.eof:
            out = decoder.decompress(piece, _AT_ONCE)
            piece = b""
            if out:
                yield out
            elif decoder.needs_input:
                break
        if decoder.eof:
            return


def _deflate(read: Read, at: int, end: int) -> Iterator[bytes]:
    """By `zlib` as far as that goes, and from there on in plain Python."""
    decoder, given = zlib.decompressobj(-15), 0
    try:
        for piece in _joined(read, at, end):
            while piece and not decoder.eof:
                out = decoder.decompress(piece, _AT_ONCE)
                piece = decoder.unconsumed_tail
                if out:
                    given += len(out)
                    yield out
            if decoder.eof:
                return
        return
    except zlib.error:
        pass
    slow = inflate64.Decompressor(nsis=True)
    slow.decompress(read(at, min(end - at, 2 * inflate64.MOST)), 0)
    while not slow.eof:
        out = slow.decompress(b"", _AT_ONCE)
        yield out[given:] if given < len(out) else b""
        given = max(0, given - len(out))


def _bzip2(read: Read, at: int, end: int) -> Iterator[bytes]:
    """Block after block, each made into a file `bz2` reads: the mark of a
    block, a checksum, and a bit that is always 0."""
    bit = 0
    while True:
        data = read(at, min(_MOST_BLOCK, end - at))
        rest = 8 * len(data) - bit - 8
        if rest < 0:
            raise EOFError("the data stops before its own end")
        value = int.from_bytes(data, "big") & ((1 << (rest + 8)) - 1)
        if value >> rest == 0x17:
            return
        if value >> rest != 0x31:
            raise ValueError("a BZip2 block with no mark")
        out, used = _one_block(value & ((1 << rest) - 1), rest)
        yield out
        # `used` whole bytes were asked for, and the block ends in the last of
        # them. The next mark is right behind.
        most = min(used * 8 - _BEFORE, rest)
        for passed in range(max(0, most - 7), most + 1):
            behind = value >> (rest - passed - 32) & 0xFFFFFFFF if rest - passed >= 32 else \
                value << (32 - rest + passed) & 0xFFFFFFFF
            # An end, or a block, which goes on with where its text starts.
            if behind >> 24 == 0x17 or (behind >> 24 == 0x31 and behind & 0xFFFFFF <= 900_000):
                at, bit = at + (bit + 8 + passed) // 8, (bit + 8 + passed) % 8
                break
        else:
            raise ValueError("a BZip2 block with nothing behind it that follows one")


#: Bits in front of a block's own: the mark of the file and of the block, the
#: checksum, and the bit for something nobody does.
_BEFORE = 32 + 48 + 32 + 1
_MIRRORED = bytes(int(f"{n:08b}"[::-1], 2) for n in range(256))


def _checksum(data: bytes) -> int:
    """BZip2's, which is `zlib`'s with every bit the other way round."""
    return int(f"{zlib.crc32(data.translate(_MIRRORED)):032b}"[::-1], 2)


def _whole(value: int, bits: int, checksum: int) -> bytes:
    size = bits + 81
    padding = -size % 8
    return b"BZh9" + ((0x314159265359 << 33 | checksum << 1) << bits + padding
                     | value << padding).to_bytes((size + padding) // 8, "big")


def _one_block(value: int, bits: int) -> tuple[bytes, int]:
    """What the first block in these bits holds, and how many bytes of a file
    made of them it takes. Nothing comes out before the last of those is in.

    There is no checksum in it, and with a wrong one everything is given but
    the last byte. That one is in the block all the same: the text goes round,
    so a block that starts elsewhere in it has the byte in the middle. Each
    one it could be is then tried, by the checksum it would have."""
    block = _whole(value, bits, 0)
    out, used = _but_the_last(block)
    if not out:
        candidates = list(range(256))
    else:
        start = value >> (bits - 24)
        turned = value & ((1 << (bits - 24)) - 1) | (1 if start == 0 else 0) << (bits - 24)
        other, _ = _but_the_last(_whole(turned, bits, 0))
        around = re.compile(re.escape(out[-24:]) + b"(.)" + re.escape(out[:24]), re.S)
        candidates = list(dict.fromkeys(around.findall(other)))[:16]
        # A text that repeats itself never gets there. What came next the
        # last time does, and a short one has few bytes in it.
        again = re.compile(re.escape(out[-24:]) + b"(.)", re.S)
        candidates += list(dict.fromkeys(m[1] for m in itertools.islice(again.finditer(out), 4096)))[:16]
        candidates = [found[0] for found in candidates]
        often = [byte for byte, _ in Counter(out).most_common(256 if len(out) < 1 << 16 else 12)]
        candidates = list(dict.fromkeys(candidates + [out[-1], 0] + often
                                        + (list(range(256)) if len(out) < 1 << 16 else [])))
    for byte in candidates:
        text = out + bytes([byte])
        if _comes_out(_whole(value, bits, _checksum(text))[:used], len(text)):
            return text, used
    # The byte is not known, and what comes behind it is still in its place.
    return out + bytes([candidates[0]]), used


def _comes_out(block: bytes, size: int) -> bool:
    """Whether all of it does, which it does only with its own checksum."""
    decoder = bz2.BZ2Decompressor()
    try:
        size -= len(decoder.decompress(block, _AT_ONCE))
        while size > 0:
            piece = decoder.decompress(b"", _AT_ONCE)
            if not piece:
                return False
            size -= len(piece)
    except (OSError, ValueError):
        return False
    return size == 0


def _but_the_last(block: bytes) -> tuple[bytes, int]:
    decoder, fed, first = bz2.BZ2Decompressor(), 0, b""
    try:
        while fed < len(block) and not first:
            first = decoder.decompress(block[fed:fed + 4096], 1)
            fed += 4096
    except (OSError, ValueError):
        if fed > len(block):
            raise
    decoder, at = bz2.BZ2Decompressor(), max(0, fed - 4096 if first else fed)
    try:
        first = decoder.decompress(block[:at], 1)
        while not first:
            if at >= len(block):
                raise EOFError("the data stops before its own end")
            at += 1
            first = decoder.decompress(block[at - 1:at], 1)
    except (OSError, ValueError):
        # One byte and no more: it is the last.
        return b"", at
    out, step = bytearray(first), _AT_ONCE
    while True:
        try:
            piece = decoder.decompress(b"", step)
            if not piece:
                break
            out += piece
        except (OSError, ValueError):
            if step == 1:
                break
            # What was left was in the piece asked for, and went with it.
            # Again up to there, and a byte at a time from there.
            decoder, step = bz2.BZ2Decompressor(), 1
            again = len(decoder.decompress(block[:at], len(out)))
            while again < len(out):
                again += len(decoder.decompress(b"", len(out) - again))
    return bytes(out), at


def _method(head: bytes) -> Callable[[Read, int, int], Iterator[bytes]] | None:
    """Which compression starts with these bytes."""
    lead = head[1:] if head[:1] in (b"\x00", b"\x01") else head
    if lead[:1] == b"\x5d" and lead[1:3] == b"\x00\x00" and len(lead) >= 6 and lead[5] == 0:
        return _lzma
    if head[:1] == b"\x31" and head[1] < 0x0E:
        return _bzip2
    return _deflate


class _Stream:
    """The pieces of one stream as bytes to be taken off its front."""

    def __init__(self, pieces: Iterator[bytes]):
        self._pieces, self._held, self._at = pieces, b"", 0
        self.position = 0

    def take(self, size: int) -> bytes:
        """Up to `size` bytes, and none only at the end."""
        while self._at >= len(self._held):
            piece = next(self._pieces, None)
            if piece is None:
                return b""
            self._held, self._at = piece, 0
        out = self._held[self._at:self._at + size]
        self._at += len(out)
        self.position += len(out)
        return out

    def exactly(self, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            piece = self.take(size - len(out))
            if not piece:
                raise EOFError("the data stops before its own end")
            out += piece
        return bytes(out)


class Installer:
    """The files of the installer whose first header is at `start`."""

    def __init__(self, read: Read, start: int, end: int):
        self._read, self._end = read, end
        self._script_size = struct.unpack("<I", read(start + 20, 4))[0]
        if not 0 < self._script_size <= _MOST_SCRIPT:
            raise Unreadable(f"a script of {self._script_size} bytes")
        self._at = start + 28
        head = read(self._at, 16)
        if len(head) < 16:
            raise EOFError("the data stops before its own end")
        size = struct.unpack_from("<I", head)[0]
        self.solid = not self._in_pieces()
        self._stream: _Stream | None = None
        if self.solid:
            self._stream = _Stream(_method(head)(read, self._at, end))
            if struct.unpack("<I", self._stream.exactly(4))[0] != self._script_size:
                raise Unreadable("a first piece that is not the script")
            script = self._stream.exactly(self._script_size)
        else:
            script = b"".join(_up_to(self._piece(self._at)[0], self._script_size))
            self._at += 4 + (size & ~_COMPRESSED)
        self.names, self.text = _script(script)

    def _in_pieces(self) -> bool:
        """Whether each piece is behind its own length, all the way to the
        end, but for four bytes of checksum. One stream starts with a number
        that can look like a length, and that leads nowhere."""
        at = self._at
        for _ in range(MOST_FILES + 1):
            if self._end - at in (0, 4):
                return True
            head = self._read(at, 4)
            if len(head) < 4:
                return False
            at += 4 + (struct.unpack("<I", head)[0] & ~_COMPRESSED)
            if at > self._end:
                return False
        return True

    def _piece(self, at: int) -> tuple[Iterator[bytes], int]:
        """One that is compressed on its own, and where the next one is."""
        head = self._read(at, 20)
        if len(head) < 4:
            raise EOFError("the data stops before its own end")
        size = struct.unpack_from("<I", head)[0]
        last = at + 4 + (size & ~_COMPRESSED)
        if last > self._end:
            raise ValueError("a piece longer than the file")
        if size & _COMPRESSED:
            return _method(head[4:])(self._read, at + 4, last), last
        return _joined(self._read, at + 4, last), last

    def files(self, stop: Callable[[], bool] = lambda: False
              ) -> Iterator[tuple[str, int | None, Iterator[bytes]]]:
        """(name, size where it is known, pieces) in the order they are
        stored. In one stream, what is left of a file is passed over when the
        next is asked for, until `stop` says not to."""
        if self._stream is not None:
            yield from self._from_the_stream(self._stream, stop)
            return
        start, at = self._at, self._at
        # Four bytes of checksum can come after the last.
        for number in range(1, MOST_FILES + 1):
            if self._end - at < 5:
                return
            pieces, following = self._piece(at)
            size = struct.unpack("<I", self._read(at, 4))[0]
            yield (self.names.get(at - start, f"file {number}"),
                   None if size & _COMPRESSED else size, pieces)
            at = following

    def _from_the_stream(self, stream: _Stream, stop: Callable[[], bool]
                         ) -> Iterator[tuple[str, int | None, Iterator[bytes]]]:
        start = stream.position
        for number in range(1, MOST_FILES + 1):
            offset = stream.position - start
            head = stream.take(1)
            if not head:
                return
            size = struct.unpack("<I", head + stream.exactly(3))[0] & ~_COMPRESSED
            left = [size]

            def pieces() -> Iterator[bytes]:
                while left[0]:
                    piece = stream.take(min(left[0], _PIECE))
                    if not piece:
                        raise EOFError("the data stops before its own end")
                    left[0] -= len(piece)
                    yield piece
            mine = pieces()
            yield self.names.get(offset, f"file {number}"), size, mine
            while left[0]:
                if stop():
                    return
                piece = stream.take(left[0])
                if not piece:
                    raise EOFError("the data stops before its own end")
                left[0] -= len(piece)


def _up_to(pieces: Iterator[bytes], size: int) -> Iterator[bytes]:
    for piece in pieces:
        yield piece[:size]
        size -= len(piece)
        if size <= 0:
            return


# The script.

def _script(script: bytes) -> tuple[dict[int, str], str]:
    """{where a file's data is: what it is called}, from the steps that write
    one, and every string there is, a line each: the commands it runs, the
    addresses it asks and the keys it sets. An offset in a 64-bit installer
    takes twice the room."""
    for wide in (False, True):
        step = 12 if wide else 8
        if len(script) < 4 + 8 * step:
            continue
        blocks = [struct.unpack_from("<QI" if wide else "<II", script, 4 + n * step) for n in range(8)]
        (at, count), (strings, _), (after, _) = blocks[2], blocks[3], blocks[4]
        if not (4 + 8 * step <= at <= at + 28 * count <= strings <= after <= len(script)) or not count:
            continue
        table = script[strings:after]
        wide_text = table[:2] == b"\x00\x00"
        found: dict[int, str] = {}
        for number in range(count):
            which, _, name, data = struct.unpack_from("<4I", script, at + 28 * number)
            if which == _WRITES_A_FILE and data not in found:
                text = _string(table, name, wide_text).rsplit("\\", 1)[-1].strip()
                if text:
                    found[data] = text
        return found, _text(table, wide_text)
    return {}, ""


def _text(table: bytes, wide: bool) -> str:
    lines, at, step = [], 0, 2 if wide else 1
    ends = re.compile(b"(?:..)*?\x00\x00" if wide else b"[^\x00]*\x00", re.S)
    while at < len(table) and (end := ends.match(table, at)):
        if end.end() - at > step:
            lines.append(_string(table, at // step, wide, 65536))
        at = end.end()
    return "\n".join(line for line in lines if line.strip())


_ODD = re.compile(r"[\x00-\x1f\x7f]")


def _string(table: bytes, number: int, wide: bool, most: int = 1024) -> str:
    """A string, with a mark for each variable in it. A variable is a code
    and what follows it; there have been three sets of codes, and one code in
    each says that the next letter is only a letter."""
    out: list[int] = []
    at, step = number * (2 if wide else 1), 2 if wide else 1
    while at + step <= len(table) and len(out) < most:
        code = int.from_bytes(table[at:at + step], "little")
        at += step
        if not code:
            break
        if code in ((4, 0xE000) if wide else (4, 252)):
            out.append(int.from_bytes(table[at:at + step], "little") or 32)
            at += step
        elif 1 <= code <= 3 or (0xE001 <= code <= 0xE003 if wide else code >= 253):
            out.extend(b"$?")
            at += 2
        else:
            out.append(code)
    text = (struct.pack(f"<{len(out)}H", *out).decode("utf-16-le", "replace") if wide
            else bytes(out).decode("cp1252", "replace"))
    return _ODD.sub(" ", text)
