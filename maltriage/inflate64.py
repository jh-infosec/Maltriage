"""
Deflate the way `zlib` does not read it.

Deflate64 is what Windows opens in a ZIP. NSIS installers have plain Deflate
with one field left out of the blocks that are only stored, which is how data
that does not compress goes through it: an encrypted payload, for one.

Deflate with a window of 64 KiB, two more distances and one length that
means something else. A ZIP written with it opens by double-clicking and, until
v0.7.39, not here. In plain Python, so a member is read up to `MOST` bytes.
"""

from __future__ import annotations

MOST = 16 << 20

_LENGTHS = [(3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 1), (13, 1), (15, 1),
            (17, 1), (19, 2), (23, 2), (27, 2), (31, 2), (35, 3), (43, 3), (51, 3), (59, 3), (67, 4),
            (83, 4), (99, 4), (115, 4), (131, 5), (163, 5), (195, 5), (227, 5), (3, 16)]
_DISTANCES = [(1, 0), (2, 0), (3, 0), (4, 0)] + [
    ((2 + (n & 1) << (n // 2 - 1)) + 1, n // 2 - 1) for n in range(4, 32)]
_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)


def _table(lengths: list[int]) -> tuple[list[int], int]:
    """For the next `most` bits, whatever follows a code: symbol << 4 | length."""
    most = max(lengths, default=0)
    if not most:
        return [0], 0
    count = [0] * (most + 1)
    for length in lengths:
        count[length] += 1
    count[0] = 0
    code, following = 0, [0] * (most + 2)
    for bits in range(1, most + 1):
        code = (code + count[bits - 1]) << 1
        following[bits] = code
        if code + count[bits] > 1 << bits:
            raise ValueError("a Deflate64 code that cannot be")
    table = [0] * (1 << most)
    for symbol, length in enumerate(lengths):
        if length:
            code = int(f"{following[length]:0{length}b}"[::-1], 2)
            following[length] += 1
            table[code::1 << length] = [symbol << 4 | length] * (1 << (most - length))
    return table, most


_FIXED = None


class Decompressor:
    """With the interface `bz2`'s and `lzma`'s have. Everything is taken in
    before anything is given out: the input is a member already bounded."""

    def __init__(self, nsis: bool = False):
        self._nsis = nsis
        self._input, self._held, self._output = bytearray(), bytearray(), None
        self._over, self.unused_data, self.needs_input = False, b"", True

    @property
    def eof(self) -> bool:
        return self._over and not self._held

    def decompress(self, data: bytes, most: int) -> bytes:
        if data:
            self._input += data
            return b""
        if self._output is None:
            self._output, self.needs_input = _pieces(bytes(self._input), self._nsis), False
        while len(self._held) < most and not self._over:
            piece = next(self._output, None)
            self._over = piece is None
            self._held += piece or b""
        out = bytes(self._held[:most])
        del self._held[:most]
        return out


def _pieces(data: bytes, nsis: bool = False):
    """What `data` stands for, 64 KiB or so at a time."""
    global _FIXED
    out = bytearray()
    given = made = 0
    hold = bits = at = 0
    size = len(data)

    def fill(need: int) -> None:
        nonlocal hold, bits, at
        while bits < need:
            if at >= size + 8:
                raise EOFError("the data stops before its own end")
            chunk = data[at:at + 8]
            hold |= int.from_bytes(chunk, "little") << bits
            bits += 64
            at += 8

    def take(count: int) -> int:
        nonlocal hold, bits
        if bits < count:
            fill(count)
        value = hold & ((1 << count) - 1)
        hold >>= count
        bits -= count
        return value

    def symbol(table: list[int], most: int) -> int:
        nonlocal hold, bits
        if bits < most:
            fill(most)
        entry = table[hold & ((1 << most) - 1)]
        length = entry & 15
        if not length:
            raise ValueError("a Deflate64 code that is not in the table")
        hold >>= length
        bits -= length
        return entry >> 4

    last = False
    while not last:
        last = bool(take(1))
        kind = take(2)
        if kind == 0:
            take(bits & 7)
            length = take(16)
            if not nsis and take(16) != length ^ 0xFFFF:
                raise ValueError("a Deflate64 stored block that does not agree with itself")
            at -= bits // 8
            hold = bits = 0
            if at + length > size:
                out += data[at:size]
                yield bytes(out[given:])
                raise EOFError("the data stops before its own end")
            out += data[at:at + length]
            at += length
        elif kind == 3:
            raise ValueError("a Deflate64 block of no kind")
        else:
            if kind == 1:
                if _FIXED is None:
                    _FIXED = (_table([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8), _table([5] * 32))
                literals, distances = _FIXED
            else:
                many, far, codes = take(5) + 257, take(5) + 1, take(4) + 4
                lengths = [0] * 19
                for n in range(codes):
                    lengths[_ORDER[n]] = take(3)
                table = _table(lengths)
                lengths = []
                while len(lengths) < many + far:
                    code = symbol(*table)
                    if code < 16:
                        lengths.append(code)
                    elif code == 16:
                        if not lengths:
                            raise ValueError("a Deflate64 length repeated before there is one")
                        lengths += [lengths[-1]] * (3 + take(2))
                    else:
                        lengths += [0] * (3 + take(3) if code == 17 else 11 + take(7))
                literals, distances = _table(lengths[:many]), _table(lengths[many:many + far])
            table, most = literals
            while True:
                code = symbol(table, most)
                if code < 256:
                    out.append(code)
                elif code == 256:
                    break
                else:
                    if code > 285:
                        raise ValueError("a Deflate64 length that is none")
                    base, extra = (258, 0) if nsis and code == 285 else _LENGTHS[code - 257]
                    length = base + (take(extra) if extra else 0)
                    base, extra = _DISTANCES[symbol(*distances)]
                    distance = base + (take(extra) if extra else 0)
                    if distance > len(out):
                        raise ValueError("a Deflate64 distance before the start")
                    start = len(out) - distance
                    if distance >= length:
                        out += out[start:start + length]
                    else:
                        out += (out[start:] * (length // distance + 1))[:length]
                if len(out) - given >= 1 << 18:
                    made += len(out) - given
                    yield bytes(out[given:])
                    del out[:-65536]
                    given = len(out)
                    if made > MOST:
                        raise ValueError(f"Deflate64 is read only up to {MOST} bytes")
        if len(out) - given >= 1 << 18:
            made += len(out) - given
            yield bytes(out[given:])
            del out[:-65536]
            given = len(out)
            if made > MOST:
                raise ValueError(f"Deflate64 is read only up to {MOST} bytes")
        if at - bits // 8 > size:
            raise EOFError("the data stops before its own end")
    yield bytes(out[given:])
