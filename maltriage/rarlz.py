"""
What RAR packs its files with: the methods of RAR 5 and of RAR 3 and 4.

Both say "this byte" or "these bytes again, from so far back", in codes whose
lengths change every block. RAR 3 and 4 can switch to PPMd (`ppmd.py`) for a
block of text. Both can also change a stretch of the output after unpacking
it: programs have the targets of their calls rewritten so that they pack
better, and pictures and sound are kept as differences. RAR 3 and 4 say how as
a small program for a machine of their own. RAR itself only ever wrote six of
them, and newer versions of it run no others, so those six are known by their
checksum here, and nothing is run.

RAR 7 added larger windows to the method of RAR 5, which is read too. RAR 2 had
one much like that of RAR 3, and another for sound. RAR 1.5 packed differently,
and what it made is said not to be read.

A decoder yields the output piece by piece and keeps the window between files,
because in a solid archive every file goes on from the one before. Written
from the public descriptions of the format, not from RAR's own source.
"""

from __future__ import annotations

import struct
import zlib
from typing import Callable, Iterator

from . import ppmd

#: How much is unpacked before it is handed on.
_PIECE = 1 << 18
#: The window kept, whatever the archive asks for, which can be 64 GiB. One
#: that does reach further back is said not to read.
_WINDOW = 128 << 20
#: How much more is held before what is not needed is let go of.
_SLACK = 1 << 20
#: A filter works on this much at most, by each format.
_FILTER_5 = 4 << 20
_FILTER_3 = 0x3C000
_MOST_FILTERS = 8192
#: And so many at most work on the same bytes. RAR never writes more than two.
_MOST_ON_EACH_OTHER = 8

Take = Callable[[], bytes]


class Broken(ValueError):
    """The packed data cannot be what the archive says it is."""


class Unknown(ValueError):
    """Packed by a method, or for a filter, that is not read here."""


# ------------------------------------------------------------------ the bits


class _Bits:
    """The packed data as numbers of bits, first bit highest.

    `held` has `count` bits that were read and not used. Past the end there
    are zeros, and `spare` says how many of the bits held are those.
    """

    def __init__(self, take: Take, out: "_Output | None" = None):
        self._take, self._out = take, out
        self._data, self._at = b"", 0
        self.words: Iterator[int] = iter(())
        self.held = self.count = self.spare = 0

    def more(self) -> None:
        """Another chunk for `words`, which ran out."""
        data = self._data[self._at:]
        while len(data) < 4:
            piece = self._take()
            if not piece:
                break
            data += piece
        whole = min(len(data) >> 2, 4096)
        if whole:
            self.words = iter(struct.unpack_from(f">{whole}I", data))
            self._data, self._at = data, whole * 4
        else:
            if self.spare >= 32:
                # Asked for with less than 32 bits left, so those were zeros.
                raise EOFError("the data stops before its own end")
            short = 4 - len(data)
            self.words = iter((int.from_bytes(data + bytes(short), "big"),))
            self._data, self._at = b"", 0
            if self._out and not self.spare:
                self._out.sure = len(self._out.window)
            self.spare += short * 8

    def fill(self) -> None:
        word = next(self.words, None)
        while word is None:
            self.more()
            word = next(self.words, None)
        self.held = (self.held & (1 << self.count) - 1) << 32 | word
        self.count += 32

    def get(self, size: int) -> int:
        """`size` bits, 32 at most."""
        if self.count < size:
            self.fill()
        self.count -= size
        return self.held >> self.count & (1 << size) - 1

    def over(self) -> bool:
        """Whether more was read than there is."""
        return self.count < self.spare

    def ended(self) -> bool:
        """Whether too little is left for new codes: what fills up the last
        byte, or the data to sixteen."""
        while self.count < 40 and not self.spare:
            self.fill()
        return self.count - self.spare < 40

    def symbol(self, table: list[int]) -> int:
        if self.count < 15:
            self.fill()
        code = table[self.held >> self.count - 15 & 32767]
        self.count -= code & 15
        return code >> 4

    def align(self) -> None:
        self.count &= ~7

    def byte(self) -> int:
        if self.count < 8:
            self.fill()
        self.count -= 8
        return self.held >> self.count & 255


#: A number no table of lengths or distances has, so using it is an IndexError.
_NONE = 1 << 30 | 15


def _table(lengths: list[int]) -> list[int]:
    """For the next 15 bits, which code they begin with: its number << 4 and
    its length. `_NONE` where no code begins like that."""
    out: list[int] = []
    by_length: list[list[int]] = [[] for _ in range(16)]
    for number, length in enumerate(lengths):
        by_length[length].append(number)
    for length in range(1, 16):
        same = 1 << 15 - length
        for number in by_length[length]:
            out += [number << 4 | length] * same
        if len(out) > 32768:
            raise Broken("codes that cannot be")
    out += [_NONE] * (32768 - len(out))
    return out


def _lengths(bits: _Bits, before: list[int] | None, count: int) -> list[int]:
    """The code lengths of a block, themselves packed. RAR 3 gives each as a
    difference from the block before."""
    small: list[int] = []
    while len(small) < 20:
        length = bits.get(4)
        if length == 15:
            zeros = bits.get(4)
            if zeros:
                small += [0] * (zeros + 2)
                continue
        small.append(length)
    table = _table(small[:20])
    out: list[int] = []
    while len(out) < count:
        if bits.count < 32:
            bits.fill()
        code = table[bits.held >> bits.count - 15 & 32767]
        bits.count -= code & 15
        code >>= 4
        if code > 19:
            raise Broken("codes that cannot be")
        if code < 16:
            out.append(code if before is None else code + before[len(out)] & 15)
            continue
        many = bits.get(7) + 11 if code & 1 else bits.get(3) + 3
        if code >= 18:
            out += [0] * many
        elif out:
            out += out[-1:] * many
        else:
            raise Broken("codes that cannot be")
        if bits.over():
            raise EOFError("the data stops before its own end")
    return out[:count]


# --------------------------------------------------------------- the filters


def _calls(data: bytearray, at: int, jumps: bool, wraps: bool) -> bytearray:
    """Targets of calls (and jumps), kept from the start of the file, put back
    as x86 has them: from the call."""
    size = 0x1000000
    i, last = 0, len(data) - 4
    find = data.find
    while i < last:
        first = find(0xE8, i, last)
        if jumps:
            other = find(0xE9, i, last if first < 0 else first)
            first = first if other < 0 else other
        if first < 0:
            break
        i = first + 1
        place = i + at
        if wraps:
            place %= size
        value = int.from_bytes(data[i:i + 4], "little")
        if value & 0x80000000:
            if not (value + place) & 0x80000000:
                data[i:i + 4] = (value + size & 0xFFFFFFFF).to_bytes(4, "little")
        elif value < size:
            data[i:i + 4] = (value - place & 0xFFFFFFFF).to_bytes(4, "little")
        i += 4
    return data


def _arm(data: bytearray, at: int) -> bytearray:
    for i in range(0, len(data) - 3, 4):
        if data[i + 3] == 0xEB:
            value = int.from_bytes(data[i:i + 3], "little") - (at + i) // 4
            data[i:i + 3] = (value & 0xFFFFFF).to_bytes(3, "little")
    return data


def _differences(data: bytearray, channels: int) -> bytearray:
    out = bytearray(len(data))
    start = 0
    for channel in range(channels):
        size = len(range(channel, len(data), channels))
        value, line = 0, bytearray(size)
        for i, step in enumerate(data[start:start + size]):
            value = value - step & 255
            line[i] = value
        out[channel::channels] = line
        start += size
    return out


def _itanium(data: bytearray, at: int) -> bytearray:
    slots = (4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0)
    at >>= 4
    for i in range(0, len(data) - 21, 16):
        kind = (data[i] & 31) - 16
        if kind >= 0 and slots[kind]:
            bundle = int.from_bytes(data[i:i + 16], "little")
            for slot in range(3):
                if slots[kind] >> slot & 1:
                    first = slot * 41 + 5
                    if bundle >> first + 37 & 15 == 5:
                        value = (bundle >> first + 13) - at & 0xFFFFF
                        bundle = bundle & ~(0xFFFFF << first + 13) | value << first + 13
            data[i:i + 16] = bundle.to_bytes(16, "little")
        at += 1
    return data


def _picture(data: bytearray, width: int, red: int) -> bytearray:
    """Each colour as its difference from what the pixels to the left and
    above would suggest, and red and blue as differences from green."""
    size = len(data)
    width -= 3
    if size < 3 or not 0 <= width <= size or red > 2:
        raise Broken("a filter with settings that cannot be")
    out = bytearray(size)
    source = iter(data)
    for channel in range(3):
        value = 0
        for i in range(channel, size, 3):
            guess = value
            if i >= width + 3:
                up, corner = out[i - width], out[i - width - 3]
                guess = value + up - corner
                left, above, across = abs(guess - value), abs(guess - up), abs(guess - corner)
                if left <= above and left <= across:
                    guess = value
                elif above <= across:
                    guess = up
                else:
                    guess = corner
            out[i] = value = guess - next(source) & 255
    for i in range(red, size - 2, 3):
        green = out[i + 1]
        out[i] = out[i] + green & 255
        out[i + 2] = out[i + 2] + green & 255
    return out


def _sound(data: bytearray, channels: int) -> bytearray:
    """Each sample as its difference from a guess that adapts."""
    size = len(data)
    out = bytearray(size)
    source = iter(data)
    for channel in range(channels):
        value = step = d1 = d2 = d3 = k1 = k2 = k3 = 0
        costs = [0] * 7
        for count, i in enumerate(range(channel, size, channels)):
            d3, d2, d1 = d2, step - d1, step
            packed = next(source)
            now = (8 * value + k1 * d1 + k2 * d2 + k3 * d3 >> 3 & 255) - packed & 255
            out[i] = now
            step = (now - value + 128 & 255) - 128
            value = now
            d = (packed - 256 if packed > 127 else packed) * 8
            costs[0] += abs(d)
            costs[1] += abs(d - d1)
            costs[2] += abs(d + d1)
            costs[3] += abs(d - d2)
            costs[4] += abs(d + d2)
            costs[5] += abs(d - d3)
            costs[6] += abs(d + d3)
            if not count & 31:
                best = costs.index(min(costs))
                costs = [0] * 7
                if best == 1:
                    k1 -= k1 >= -16
                elif best == 2:
                    k1 += k1 < 16
                elif best == 3:
                    k2 -= k2 >= -16
                elif best == 4:
                    k2 += k2 < 16
                elif best == 5:
                    k3 -= k3 >= -16
                elif best == 6:
                    k3 += k3 < 16
    return out


Filter = Callable[[bytearray, int], bytearray]


def _filter_5(kind: int, channels: int) -> Filter:
    if kind == 0:
        return lambda data, at: _differences(data, channels)
    if kind in (1, 2):
        return lambda data, at: _calls(data, at, kind == 2, True)
    if kind == 3:
        return _arm
    raise Unknown("a filter RAR 5 does not have")


#: RAR's own filter programs, by length and CRC-32.
_PROGRAMS = {(53, 0xAD576887): "calls", (57, 0x3CD7E57E): "jumps", (120, 0x3769893F): "itanium",
             (29, 0x0E06077D): "differences", (149, 0x1C2C5DC8): "picture",
             (216, 0xBC85E701): "sound"}


def _filter_3(name: str, registers: list[int]) -> Filter:
    first, second = registers[0], registers[1]
    if name in ("calls", "jumps"):
        return lambda data, at: _calls(data, at, name == "jumps", False)
    if name == "itanium":
        return _itanium
    if name == "picture":
        return lambda data, at: _picture(data, first, second)
    if not 0 < first <= 1024:
        raise Broken("a filter with settings that cannot be")
    if name == "sound":
        return lambda data, at: _sound(data, first)
    return lambda data, at: _differences(data, first)


# ---------------------------------------------------------------- the output


class _Output:
    """The window, and what of it still has to be handed on."""

    def __init__(self) -> None:
        self.window = bytearray()
        self.keep = 0           # how much of what was handed on is held
        self.gone = 0           # how much was let go
        self.sent = 0           # where in `window` what is not handed on begins
        self.began = 0          # where this file began, `gone` included
        self.filters: list[tuple[int, int, Filter]] = []
        #: How long `window` was when the packed data ran out, if it did: what
        #: came after may be made of the zeros behind it.
        self.sure: int | None = None

    def file(self, keep: int, goes_on: bool) -> None:
        if not goes_on:
            self.window = bytearray()
            self.gone = 0
            self.keep = 0
        self.keep = max(self.keep, min(keep, _WINDOW))
        self.filters, self.sure = [], None
        self.sent = len(self.window)
        self.began = self.gone + self.sent

    def add(self, back: int, size: int, work: Filter) -> None:
        """A filter for `size` bytes, from `back` bytes after what there is."""
        if len(self.filters) >= _MOST_FILTERS:
            raise Broken("more filters than there can be")
        self.filters.append((self.gone + len(self.window) + back, size, work))

    def ready(self, final: bool = False) -> bytes:
        """What can be handed on: up to a filter whose bytes are not all
        there yet. Those that lie on each other work on what the last left."""
        window, filters = self.window, self.filters
        # What was made after the data ran out waits until it is known that it
        # ended there, and did not break off.
        top = len(window) if final or self.sure is None else max(self.sent, self.sure)
        out: list[bytes | bytearray] = []
        done = 0
        while done < len(filters):
            start, size, work = filters[done]
            start -= self.gone
            if start < self.sent:
                raise Broken("filters that lie across each other")
            if start + size > top:
                break
            out.append(window[self.sent:start])
            data = window[start:start + size]
            at = start + self.gone - self.began
            first = done
            while True:
                if data:
                    if done - first >= _MOST_ON_EACH_OTHER:
                        raise Broken("more filters than there can be")
                    data = work(data, at)
                done += 1
                if done == len(filters) or filters[done][0] - self.gone != start or \
                        filters[done][1] != size:
                    break
                work = filters[done][2]
            out.append(data)
            self.sent = start + size
        del filters[:done]
        if final and filters:
            raise Broken("a filter for more than there is")
        end = top
        if filters:
            end = min(end, filters[0][0] - self.gone)
        if end > self.sent:
            out.append(window[self.sent:end])
            self.sent = end
        extra = self.sent - self.keep
        if extra > max(self.keep >> 3, _SLACK):
            del window[:extra]
            self.gone += extra
            self.sent -= extra
            if self.sure is not None:
                self.sure -= extra
        return b"".join(out)

    def copy(self, back: int, size: int) -> None:
        """The copies the loops leave: from before the first byte there was,
        which RAR has as zeros, and from what was let go."""
        window = self.window
        start = len(window) - back
        if start < 0:
            if self.gone:
                raise Broken("bytes from further back than the window")
            zeros = min(size, -start)
            window += bytes(zeros)
            size -= zeros
            if not size:
                return
        start = len(window) - back
        piece = window[start:start + size]
        window += (piece * (size // len(piece) + 1))[:size]


def _with_rest(pieces: Iterator[bytes], out: _Output) -> Iterator[bytes]:
    """`pieces`, and when the data breaks off what was unpacked up to there."""
    try:
        yield from pieces
    except (ValueError, IndexError, EOFError):
        if out.sure is not None:
            del out.window[max(out.sure, out.sent):]
        try:
            rest = out.ready()
        except ValueError:
            rest = b""
        if rest:
            yield rest
        raise


# --------------------------------------------------------------------- RAR 5

# Lengths and distances: the smallest of each number, and how many bits more.
_LENGTH_5 = [(n + 2, 0) for n in range(8)]
for _n in range(8, 44):
    _LENGTH_5.append((2 + ((4 | _n & 3) << (_n // 4 - 1)), _n // 4 - 1))
_DISTANCE_5 = [(n + 1, 0) for n in range(4)]
for _n in range(4, 80):
    _DISTANCE_5.append((1 + ((2 | _n & 1) << (_n // 2 - 1)), _n // 2 - 1))


class Rar5:
    """The method of RAR 5, and of RAR 7 with `wide`."""

    def __init__(self) -> None:
        self._out = _Output()
        self._forget()

    def _forget(self) -> None:
        self._before = [0, 0, 0, 0]
        self._size = 0
        self._tables: tuple[list[int], ...] | None = None

    def file(self, take: Take, keep: int, goes_on: bool, wide: bool = False) -> Iterator[bytes]:
        """One file's output. An empty piece is only a place to stop."""
        if not goes_on:
            self._forget()
        self._out.file(keep, goes_on)
        return _with_rest(self._blocks(_Packed(take), wide), self._out)

    def _blocks(self, packed: "_Packed", wide: bool) -> Iterator[bytes]:
        last = False
        while not last:
            flags = packed.byte()
            check = packed.byte()
            count = (flags >> 3 & 3) + 1
            if count == 4:
                raise Broken("a block that cannot be")
            size = 0
            for i in range(count):
                byte = packed.byte()
                check ^= byte
                size |= byte << 8 * i
            if check ^ flags != 0x5A:
                raise Broken("a block whose check does not hold")
            last = bool(flags & 0x40)
            if not size:
                yield b""
                continue
            bits = _Bits(packed.block(size))
            unused = 7 - (flags & 7)
            if flags & 0x80:
                distances = 80 if wide else 64
                lengths = _lengths(bits, None, 306 + distances + 16 + 44)
                self._tables = (_table(lengths[:306]), _table(lengths[306:306 + distances]),
                                _table(lengths[306 + distances:322 + distances]),
                                _table(lengths[322 + distances:]))
            if self._tables is None:
                raise Broken("a block before any codes")
            yield from self._block(bits, unused)
        yield self._out.ready(final=True)

    def _block(self, bits: _Bits, unused: int) -> Iterator[bytes]:
        codes, distances, lows, again = self._tables or ([], [], [], [])
        out = self._out
        window = out.window
        length_of, distance_of = _LENGTH_5, _DISTANCE_5
        first, second, third, fourth = self._before
        last_size = self._size
        held, count, words = bits.held, bits.count, bits.words
        limit = len(window) + _PIECE
        append = window.append
        # Not reached while there are words: `count` is 32 or more then.
        end = unused + bits.spare
        while True:
            if count < 32:
                word = next(words, None)
                if word is None:
                    bits.more()
                    words = bits.words
                    word = next(words)
                    end = unused + bits.spare
                held = (held & (1 << count) - 1) << 32 | word
                count += 32
                if len(window) > limit:
                    yield out.ready()
                    limit = len(window) + _PIECE
            if count <= end:
                break
            code = codes[held >> count - 15 & 32767]
            count -= code & 15
            code >>= 4
            if code < 256:
                append(code)
                continue
            if code >= 262:
                size, more = length_of[code - 262]
                if more:
                    count -= more
                    size += held >> count & (1 << more) - 1
                if count < 32:
                    word = next(words, None)
                    if word is None:
                        bits.more()
                        words = bits.words
                        word = next(words)
                        end = unused + bits.spare
                    held = (held & (1 << count) - 1) << 32 | word
                    count += 32
                code = distances[held >> count - 15 & 32767]
                count -= code & 15
                back, more = distance_of[code >> 4]
                if more >= 4:
                    if more > 4:
                        more -= 4
                        while count < more + 15:
                            word = next(words, None)
                            if word is None:
                                bits.more()
                                words = bits.words
                                word = next(words)
                                end = unused + bits.spare
                            held = (held & (1 << count) - 1) << 32 | word
                            count += 32
                        count -= more
                        back += (held >> count & (1 << more) - 1) << 4
                    code = lows[held >> count - 15 & 32767]
                    count -= code & 15
                    back += code >> 4
                elif more:
                    count -= more
                    back += held >> count & (1 << more) - 1
                if back > 0x100:
                    size += 1 + (back > 0x2000) + (back > 0x40000)
                fourth, third, second, first = third, second, first, back
                last_size = size
            elif code >= 258:
                if code == 258:
                    back = first
                elif code == 259:
                    back, second, first = second, first, second
                elif code == 260:
                    back, third, second, first = third, second, first, third
                else:
                    back, fourth, third, second, first = fourth, third, second, first, fourth
                if count < 32:
                    word = next(words, None)
                    if word is None:
                        bits.more()
                        words = bits.words
                        word = next(words)
                        end = unused + bits.spare
                    held = (held & (1 << count) - 1) << 32 | word
                    count += 32
                code = again[held >> count - 15 & 32767]
                count -= code & 15
                size, more = length_of[code >> 4]
                if more:
                    count -= more
                    size += held >> count & (1 << more) - 1
                last_size = size
            elif code == 257:
                if not last_size:
                    continue
                size, back = last_size, first
            else:
                bits.held, bits.count = held, count
                self._filter(bits)
                held, count, words = bits.held, bits.count, bits.words
                end = unused + bits.spare
                continue
            start = len(window) - back
            if start >= 0 and size <= back and back:
                window += window[start:start + size]
            elif back:
                out.copy(back, size)
            else:
                raise Broken("a distance of nothing")
        if count < end:
            raise Broken("a block that is longer than it says")
        self._before = [first, second, third, fourth]
        self._size = last_size
        yield out.ready()

    def _filter(self, bits: _Bits) -> None:
        def number() -> int:
            size = bits.get(2) + 1
            return int.from_bytes(bytes(bits.byte() for _ in range(size)), "little")
        back, size = number(), number()
        kind = bits.get(3)
        channels = bits.get(5) + 1 if kind == 0 else 0
        if size > _FILTER_5 or back > _WINDOW:
            raise Broken("a filter for more than there can be")
        self._out.add(back, size, _filter_5(kind, channels))


class _Packed:
    """The packed data by the byte, for what lies between the blocks."""

    def __init__(self, take: Take):
        self._take, self._data, self._at = take, b"", 0

    def _some(self) -> bool:
        if self._at >= len(self._data):
            self._data, self._at = self._take(), 0
        return bool(self._data)

    def byte(self) -> int:
        if not self._some():
            raise EOFError("the data stops before its own end")
        self._at += 1
        return self._data[self._at - 1]

    def block(self, size: int) -> Take:
        def take() -> bytes:
            nonlocal size
            if not size:
                return b""
            if not self._some():
                raise EOFError("the data stops before its own end")
            piece = self._data[self._at:self._at + size]
            self._at += len(piece)
            size -= len(piece)
            return piece
        return take


# --------------------------------------------------------------- RAR 3 and 4

_LENGTH_3 = [(n, 0) for n in range(8)]
for _bits in range(1, 6):
    for _ in range(4):
        _LENGTH_3.append((_LENGTH_3[-1][0] + (1 << _LENGTH_3[-1][1]), _bits))
_DISTANCE_3 = [(1, 0)]
for _bits, _many in [(0, 3)] + [(n, 2) for n in range(1, 16)] + [(16, 14), (18, 12)]:
    for _ in range(_many):
        _DISTANCE_3.append((_DISTANCE_3[-1][0] + (1 << _DISTANCE_3[-1][1]), _bits))
_SHORT_3 = [(1, 2), (5, 2), (9, 3), (17, 4), (33, 5), (65, 6), (129, 6), (193, 6)]


class Rar3:
    """The method of RAR 2.9 to 4."""

    def __init__(self) -> None:
        self._out = _Output()
        self._model = ppmd.Model()
        self._forget()

    def _forget(self) -> None:
        self._before = [0, 0, 0, 0]
        self._size = 0
        self._tables: tuple[list[int], ...] | None = None
        self._ready = False
        self._lengths = [0] * 404
        self._text = False
        self._escape = 2
        self._programs: list[str] = []
        self._program_sizes: list[int] = []
        self._program = 0

    def file(self, take: Take, keep: int, goes_on: bool) -> Iterator[bytes]:
        if not goes_on:
            self._forget()
        self._out.file(keep, goes_on)
        return _with_rest(self._blocks(_Bits(take, self._out)), self._out)

    def _blocks(self, bits: _Bits) -> Iterator[bytes]:
        self._low = self._low_again = 0
        if not self._ready:
            self._codes(bits)
        more = True
        while more:
            more = yield from (self._words(bits) if self._text else self._block(bits))
            if bits.over():
                raise EOFError("the data stops before its own end")
        yield self._out.ready(final=True)

    def _codes(self, bits: _Bits) -> None:
        bits.align()
        self._ready = False     # until all of it is read
        self._text = bool(bits.get(1))
        if self._text:
            flags = bits.get(7)
            memory = bits.byte() + 1 << 20 if flags & 0x20 else 0
            if flags & 0x40:
                self._escape = bits.byte()
            if memory:
                order = (flags & 31) + 1
                self._model.start(16 + (order - 16) * 3 if order > 16 else order, memory)
            elif not self._model.ready():
                raise Broken("text packed with a model that never began")
            self._model.begin(bits.byte, carryless=True)
            self._ready = True
            return
        if not bits.get(1):
            self._lengths = [0] * 404
        self._low = self._low_again = 0
        self._lengths = lengths = _lengths(bits, self._lengths, 404)
        self._tables = (_table(lengths[:299]), _table(lengths[299:359]),
                        _table(lengths[359:376]), _table(lengths[376:]))
        self._ready = True

    def _block(self, bits: _Bits) -> Iterator[bytes]:
        """Returns whether there is another block in this file."""
        if self._tables is None:
            raise Broken("a block before any codes")
        codes, distances, lows, again = self._tables
        out = self._out
        window = out.window
        length_of, distance_of = _LENGTH_3, _DISTANCE_3
        first, second, third, fourth = self._before
        last_size = self._size
        low, low_again = self._low, self._low_again
        held, count, words = bits.held, bits.count, bits.words
        limit = len(window) + _PIECE
        append = window.append
        here = False
        while True:
            if count < 32:
                word = next(words, None)
                if word is None:
                    bits.more()
                    words = bits.words
                    word = next(words)
                held = (held & (1 << count) - 1) << 32 | word
                count += 32
                if len(window) > limit:
                    yield out.ready()
                    limit = len(window) + _PIECE
            code = codes[held >> count - 15 & 32767]
            count -= code & 15
            code >>= 4
            if code < 256:
                append(code)
                continue
            if code >= 271:
                size, more = length_of[code - 271]
                size += 3
                if more:
                    count -= more
                    size += held >> count & (1 << more) - 1
                if count < 32:
                    word = next(words, None)
                    if word is None:
                        bits.more()
                        words = bits.words
                        word = next(words)
                    held = (held & (1 << count) - 1) << 32 | word
                    count += 32
                code = distances[held >> count - 15 & 32767]
                count -= code & 15
                code >>= 4
                back, more = distance_of[code]
                if code > 9:
                    if more > 4:
                        more -= 4
                        count -= more
                        back += (held >> count & (1 << more) - 1) << 4
                    if low_again:
                        low_again -= 1
                        back += low
                    else:
                        if count < 15:
                            word = next(words, None)
                            if word is None:
                                bits.more()
                                words = bits.words
                                word = next(words)
                            held = (held & (1 << count) - 1) << 32 | word
                            count += 32
                        code = lows[held >> count - 15 & 32767]
                        count -= code & 15
                        code >>= 4
                        if code == 16:
                            low_again = 15
                            back += low
                        else:
                            back += code
                            low = code
                elif more:
                    count -= more
                    back += held >> count & (1 << more) - 1
                if back >= 0x2000:
                    size += 1 + (back >= 0x40000)
                fourth, third, second, first = third, second, first, back
                last_size = size
            elif code >= 263:
                back, more = _SHORT_3[code - 263]
                count -= more
                back += held >> count & (1 << more) - 1
                fourth, third, second, first = third, second, first, back
                size = last_size = 2
            elif code >= 259:
                if code == 259:
                    back = first
                elif code == 260:
                    back, second, first = second, first, second
                elif code == 261:
                    back, third, second, first = third, second, first, third
                else:
                    back, fourth, third, second, first = fourth, third, second, first, fourth
                if count < 32:
                    word = next(words, None)
                    if word is None:
                        bits.more()
                        words = bits.words
                        word = next(words)
                    held = (held & (1 << count) - 1) << 32 | word
                    count += 32
                code = again[held >> count - 15 & 32767]
                count -= code & 15
                size, more = length_of[code >> 4]
                size += 2
                if more:
                    count -= more
                    size += held >> count & (1 << more) - 1
                last_size = size
            elif code == 258:
                if not last_size:
                    continue
                size, back = last_size, first
            else:
                bits.held, bits.count = held, count
                if code == 256:
                    # The end of the file, or of the codes, or of both.
                    here = bool(bits.get(1))
                    new = here or bool(bits.get(1))
                    self._ready = not new
                    break
                self._program_of(bits, bits.get)
                held, count, words = bits.held, bits.count, bits.words
                continue
            start = len(window) - back
            if start >= 0 and size <= back and back:
                window += window[start:start + size]
            elif back:
                out.copy(back, size)
            else:
                raise Broken("a distance of nothing")
        self._before = [first, second, third, fourth]
        self._size = last_size
        self._low, self._low_again = low, low_again
        yield out.ready()
        if here:
            self._codes(bits)
        return here

    def _words(self, bits: _Bits) -> Iterator[bytes]:
        """A block of text, packed with PPMd."""
        symbol, escape = self._model.symbol, self._escape
        out = self._out
        window = out.window
        append = window.append
        limit = len(window) + _PIECE
        steps = 0
        while True:
            byte = symbol()
            steps += 1
            if not steps & 4095:        # for whoever counts the time
                if len(window) > limit:
                    yield out.ready()
                    limit = len(window) + _PIECE
                else:
                    yield b""
            if byte != escape:
                if byte < 0:
                    raise Broken("text that ends without saying so")
                append(byte)
                continue
            what = symbol()
            if what == 0:
                yield out.ready()
                self._codes(bits)
                return True
            if what == 2:
                # The next file of a solid archive says again how it is packed.
                self._ready = False
                yield out.ready()
                return False
            if what < 0:
                raise Broken("text that ends without saying so")
            if what == 3:
                self._program_of(bits, self._from_text)
                yield b""
            elif what in (4, 5):
                back = 1
                if what == 4:
                    back = (symbol() << 16 | symbol() << 8 | symbol()) + 2
                size = symbol() + (32 if what == 4 else 4)
                if back < 1 or size < 4:
                    raise Broken("text that ends without saying so")
                out.copy(back, size)
                if len(window) > limit:
                    yield out.ready()
                    limit = len(window) + _PIECE
            else:
                append(escape)

    def _from_text(self, size: int) -> int:
        value = 0
        for _ in range(size // 8):
            byte = self._model.symbol()
            if byte < 0:
                raise Broken("text that ends without saying so")
            value = value << 8 | byte
        return value

    def _program_of(self, bits: _Bits, get: Callable[[int], int]) -> None:
        """A filter: which program, for what of the output, with what
        settings."""
        flags = get(8)
        size = (flags & 7) + 1
        if size == 7:
            size = get(8) + 7
        elif size == 8:
            size = get(16)
        code = bytes(get(8) for _ in range(size))
        if bits.over():
            raise EOFError("the data stops before its own end")
        rest = iter((code, b""))
        about = _Bits(lambda: next(rest, b""))
        if flags & 0x80:
            number = _number(about)
            if not number:
                self._programs, self._program_sizes = [], []
                self._out.filters = []
            else:
                number -= 1
        else:
            number = self._program
        if number > len(self._programs) or number >= 1024:
            raise Broken("a filter that was never given")
        self._program = number
        back = _number(about) + (258 if flags & 0x40 else 0)
        new = number == len(self._programs)
        if flags & 0x20:
            size = _number(about)
        else:
            size = 0 if new else self._program_sizes[number]
        registers = [0] * 7
        if flags & 0x10:
            mask = about.get(7)
            for i in range(7):
                if mask >> i & 1:
                    registers[i] = _number(about)
        if new:
            length = _number(about)
            if not 0 < length < 0x10000 or length > len(code):
                raise Broken("a filter that cannot be")
            program = bytes(about.byte() for _ in range(length))
            self._programs.append(_PROGRAMS.get((length, zlib.crc32(program)), ""))
            self._program_sizes.append(size)
        else:
            self._program_sizes[number] = size
        if about.over():
            raise Broken("a filter that cannot be")
        name = self._programs[number]
        if not name:
            raise Unknown("a filter that is not one of RAR's own, which nothing runs any more")
        if size > _FILTER_3 or back > _WINDOW:
            raise Broken("a filter for more than there can be")
        self._out.add(back, size, _filter_3(name, registers))


def _number(bits: _Bits) -> int:
    """A number in RAR 3's filters: 4, 8, 16 or 32 bits."""
    kind = bits.get(2)
    if kind == 0:
        return bits.get(4)
    if kind == 1:
        value = bits.get(8)
        return value if value >= 16 else 0xFFFFFF00 | value << 4 | bits.get(4)
    return bits.get(16) if kind == 2 else bits.get(32)


# --------------------------------------------------------------------- RAR 2

#: How many codes for literals and lengths, distances, and repeated distances;
#: and for one channel of sound.
_CODES_2 = (298, 48, 28)
_SOUND_2 = 257


class _Channel:
    """One channel of sound: each byte is its difference from a guess, which
    adapts to what the sound has been like."""

    def __init__(self) -> None:
        self.weights, self.steps = [0] * 5, [0] * 4
        self.costs = [0] * 11
        self.last = self.change = self.count = 0

    def byte(self, packed: int, beside: int) -> int:
        """The next one. `beside` is how much the channel before it changed."""
        first, second, third, _ = self.steps
        self.steps = steps = [self.change, self.change - first, second, third]
        w1, w2, w3, w4, w5 = self.weights
        guess = (8 * self.last + w1 * steps[0] + w2 * steps[1] + w3 * steps[2]
                 + w4 * steps[3] + w5 * beside) >> 3
        byte = guess - packed & 255
        off = (packed - 256 if packed > 127 else packed) * 8
        costs = self.costs
        costs[0] += abs(off)
        for i, step in enumerate((*steps, beside)):
            costs[2 * i + 1] += abs(off - step)
            costs[2 * i + 2] += abs(off + step)
        self.change = (byte - self.last + 128 & 255) - 128
        self.last = byte
        self.count += 1
        if not self.count & 31:
            best = costs.index(min(costs))
            self.costs = [0] * 11
            if best:
                which = best - 1 >> 1
                if best & 1:
                    self.weights[which] -= self.weights[which] >= -16
                else:
                    self.weights[which] += self.weights[which] < 16
        return byte


class Rar2:
    """The method of RAR 2.0 to 2.8. It does not say where a file ends, so
    how long the file is has to be known."""

    def __init__(self) -> None:
        self._out = _Output()
        self._forget()

    def _forget(self) -> None:
        self._before = [0, 0, 0, 0]
        self._size = 0
        self._tables: list[list[int]] = []
        self._lengths: list[int] = [0] * (4 * _SOUND_2)
        self._sound = False
        self._channel = 0
        self._channels = [_Channel() for _ in range(4)]
        self._count = 1
        self._change = 0

    def file(self, take: Take, keep: int, goes_on: bool, size: int) -> Iterator[bytes]:
        if not goes_on:
            self._forget()
        self._out.file(keep, goes_on)
        bits = _Bits(take, self._out)
        return _with_rest(self._blocks(bits, size), self._out)

    def _blocks(self, bits: _Bits, size: int) -> Iterator[bytes]:
        out = self._out
        end = out.gone + len(out.window) + size
        if not self._tables:
            self._codes(bits)
        while out.gone + len(out.window) < end:
            yield from (self._samples(bits, end) if self._sound else self._block(bits, end))
            if bits.over():
                raise EOFError("the data stops before its own end")
        yield out.ready(final=True)
        # New codes for the file after this one can be the last thing in it.
        if not bits.ended():
            table = self._tables[self._channel if self._sound else 0]
            if bits.symbol(table) == (256 if self._sound else 269):
                self._codes(bits)

    def _codes(self, bits: _Bits) -> None:
        sound = bool(bits.get(1))
        if not bits.get(1):
            self._lengths = [0] * (4 * _SOUND_2)
        counts = [_SOUND_2] * (bits.get(2) + 1) if sound else list(_CODES_2)
        lengths = self._packed_lengths(bits, sum(counts))
        self._lengths[:len(lengths)] = lengths
        tables, at = [], 0
        for count in counts:
            tables.append(_table(lengths[at:at + count]))
            at += count
        # Only now, all of it at once: the next file may go on from here.
        self._tables, self._sound = tables, sound
        if sound:
            self._count = len(counts)
            if self._channel >= self._count:
                self._channel = 0

    def _packed_lengths(self, bits: _Bits, count: int) -> list[int]:
        table = _table([bits.get(4) for _ in range(19)])
        out: list[int] = []
        while len(out) < count:
            code = bits.symbol(table)
            if code < 16:
                out.append(code + self._lengths[len(out)] & 15)
            elif code == 16:
                if not out:
                    raise Broken("codes that cannot be")
                out += out[-1:] * (bits.get(2) + 3)
            elif code < 19:
                out += [0] * (bits.get(3) + 3 if code == 17 else bits.get(7) + 11)
            else:
                raise Broken("codes that cannot be")
            if bits.over():
                raise EOFError("the data stops before its own end")
        return out[:count]

    def _samples(self, bits: _Bits, end: int) -> Iterator[bytes]:
        out = self._out
        window = out.window
        end -= out.gone
        limit = len(window) + _PIECE
        while len(window) < end:
            code = bits.symbol(self._tables[self._channel])
            if code == 256:
                yield out.ready()
                self._codes(bits)
                return
            if code > 256:
                raise Broken("codes that cannot be")
            channel = self._channels[self._channel]
            window.append(channel.byte(code, self._change))
            self._change = channel.change
            self._channel = (self._channel + 1) % self._count
            if len(window) > limit:
                before = out.gone
                yield out.ready()
                end -= out.gone - before
                limit = len(window) + _PIECE
        yield out.ready()

    def _block(self, bits: _Bits, end: int) -> Iterator[bytes]:
        codes, distances, again = self._tables
        out = self._out
        window = out.window
        end -= out.gone
        length_of, distance_of = _LENGTH_3, _DISTANCE_3
        first, second, third, fourth = self._before
        last_size = self._size
        held, count, words = bits.held, bits.count, bits.words
        limit = len(window) + _PIECE
        append = window.append
        new = False
        while len(window) < end:
            if count < 32:
                word = next(words, None)
                if word is None:
                    bits.more()
                    words = bits.words
                    word = next(words)
                held = (held & (1 << count) - 1) << 32 | word
                count += 32
                if len(window) > limit:
                    before = out.gone
                    yield out.ready()
                    end -= out.gone - before
                    limit = len(window) + _PIECE
            code = codes[held >> count - 15 & 32767]
            count -= code & 15
            code >>= 4
            if code < 256:
                append(code)
                continue
            if code >= 270:
                size, more = length_of[code - 270]
                size += 3
                if more:
                    count -= more
                    size += held >> count & (1 << more) - 1
                if count < 32:
                    word = next(words, None)
                    if word is None:
                        bits.more()
                        words = bits.words
                        word = next(words)
                    held = (held & (1 << count) - 1) << 32 | word
                    count += 32
                code = distances[held >> count - 15 & 32767]
                count -= code & 15
                back, more = distance_of[code >> 4]
                if more:
                    count -= more
                    back += held >> count & (1 << more) - 1
                if back >= 0x2000:
                    size += 1 + (back >= 0x40000)
            elif code == 269:
                new = True
                break
            elif code >= 261:
                back, more = _SHORT_3[code - 261]
                count -= more
                back += held >> count & (1 << more) - 1
                size = 2
            elif code == 256:
                size, back = last_size, first
            else:
                back = (first, second, third, fourth)[code - 257]
                if count < 32:
                    word = next(words, None)
                    if word is None:
                        bits.more()
                        words = bits.words
                        word = next(words)
                    held = (held & (1 << count) - 1) << 32 | word
                    count += 32
                code = again[held >> count - 15 & 32767]
                count -= code & 15
                size, more = length_of[code >> 4]
                size += 2
                if more:
                    count -= more
                    size += held >> count & (1 << more) - 1
                if back >= 0x101:
                    size += 1 + (back >= 0x2000) + (back >= 0x40000)
            # Unlike in RAR 3, one used again is put in front and also stays.
            fourth, third, second, first = third, second, first, back
            last_size = size
            start = len(window) - back
            if start >= 0 and size <= back and back:
                window += window[start:start + size]
            elif back and size:
                out.copy(back, size)
            else:
                raise Broken("a distance of nothing")
        bits.held, bits.count = held, count
        self._before = [first, second, third, fourth]
        self._size = last_size
        yield out.ready()
        if new:
            self._codes(bits)
