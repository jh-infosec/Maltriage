"""
Files that Windows packed for itself, with `compact /exe` or when it was
installed: XPRESS or LZX, in chunks of 4 to 32 KiB, each for itself.

To whoever opens one it is an ordinary file. On the volume its data is a hole
and what it holds is in a stream of another name, so a reader that does not
know this sees a file of zeros.

XPRESS follows Microsoft's description of it (MS-XCA); LZX is `lzx.py`, in the
variant of image files.
"""

from __future__ import annotations

import struct

from . import lzx
from .disk import Reader

#: Which method has which size of chunk.
METHODS = {0: 4096, 1: 32768, 2: 8192, 3: 16384}
_LZX = 1


def xpress(data: bytes, size: int) -> bytes:
    """One chunk. Ends early, with what there is, where it stops making sense."""
    if len(data) < 260:
        return b""
    lengths = [nibble for byte in data[:256] for nibble in (byte & 15, byte >> 4)]
    table: list[int] = []
    for length in range(1, 16):
        for symbol, its in enumerate(lengths):
            if its == length:
                table += [symbol << 4 | length] * (1 << 15 - length)
        if len(table) > 1 << 15:
            return b""
    table += [-1] * ((1 << 15) - len(table))
    data += bytes(8)
    end = len(data) - 4
    out = bytearray()
    held = struct.unpack_from("<H", data, 256)[0] << 16 | struct.unpack_from("<H", data, 258)[0]
    at, spare = 260, 16
    while len(out) < size:
        entry = table[held >> 17]
        if entry < 0 or at > end:
            break
        length = entry & 15
        held = held << length & 0xFFFFFFFF
        spare -= length
        if spare < 0:
            held |= struct.unpack_from("<H", data, at)[0] << -spare
            at += 2
            spare += 16
        symbol = entry >> 4
        if symbol < 256:
            out.append(symbol)
            continue
        symbol -= 256
        length, far = symbol & 15, symbol >> 4
        if length == 15:
            # Longer ones go on in whole bytes, from where the next word is.
            length = data[at] + 15
            at += 1
            if length == 270:
                length = struct.unpack_from("<H", data, at)[0]
                at += 2
                if length < 15:
                    break
        length += 3
        back = (held >> 32 - far if far else 0) + (1 << far)
        held = held << far & 0xFFFFFFFF
        spare -= far
        if spare < 0:
            if at > end:
                break
            held |= struct.unpack_from("<H", data, at)[0] << -spare
            at += 2
            spare += 16
        if back > len(out):
            break
        length = min(length, size - len(out))
        piece = out[len(out) - back:len(out) - back + length]
        out += (piece * (length // back + 1))[:length]
    return bytes(out)


class File:
    """Reads one from the start. `sound` is whether every chunk was whole."""

    def __init__(self, read: Reader, extents: list[tuple[int, int]], method: int, size: int):
        self._source = _Source(read, extents)
        self._method, self._chunk, self._left = method, METHODS[method], size
        self._number, self._made = 0, b""
        self._chunks = -(-size // self._chunk)
        # Where each chunk but the first starts, behind this table itself.
        self._wide = 8 if size > 0xFFFFFFFF else 4
        self._first = (self._chunks - 1) * self._wide if self._chunks else 0
        self.sound = True

    def _start(self, number: int) -> int:
        """Where a chunk starts, from the end of the table."""
        if number == 0:
            return 0
        if number >= self._chunks:
            return self._source.size - self._first
        return int.from_bytes(self._source.at((number - 1) * self._wide, self._wide), "little")

    def _next(self) -> bytes:
        size = min(self._chunk, self._left)
        start, end = self._start(self._number), self._start(self._number + 1)
        self._number += 1
        packed = self._source.at(self._first + start, end - start) if 0 < end - start <= size else b""
        if len(packed) == size:
            made = packed
        elif self._method == _LZX:
            made = lzx.decompress(packed, size, 15, 0, size, wim=True)[0]
        else:
            made = xpress(packed, size)
        if len(made) != size:
            self.sound = False
        return made[:size].ljust(size, b"\0")

    def read(self, size: int = -1) -> bytes:
        out = bytearray()
        while size < 0 or len(out) < size:
            if not self._made:
                if self._left <= 0:
                    break
                self._made = self._next()
                self._left -= len(self._made)
            piece = self._made if size < 0 else self._made[:size - len(out)]
            self._made = self._made[len(piece):]
            out += piece
        return bytes(out)

    def close(self) -> None:
        """Nothing is held open."""

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class _Source:
    """The packed stream, read at any place."""

    def __init__(self, read: Reader, extents: list[tuple[int, int]]):
        self._read, self._extents = read, extents
        self.size = sum(length for _, length in extents)

    def at(self, place: int, size: int) -> bytes:
        out = b""
        for start, length in self._extents:
            if place >= length:
                place -= length
                continue
            take = min(size, length - place)
            out += self._read(start + place, take) if start >= 0 else bytes(take)
            size -= take
            place = 0
            if not size:
                break
        return out
