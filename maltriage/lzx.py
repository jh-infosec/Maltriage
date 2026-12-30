"""
LZX decompression, as Compiled HTML Help uses it.

LZX is Microsoft's LZ77 and Huffman format from CAB files, and a `.chm`
keeps its pages in one LZX stream (MS-CHM's "MSCompressed" section). This
is a decoder for that stream and nothing else: no encoder, and no LZX
DELTA. It follows the format as libmspack's `lzxd.c` implements it, and is
checked against chmlib's extractor on files compiled by `chmcmd`.

The stream is read in 32 KiB frames. Every `reset_interval` frames the
decoder forgets its trees and repeat offsets, and at the end of every frame
the bit stream realigns to 16 bits. Output is kept whole rather than in a
circular window, because the caller caps it: a match may reach back at most
the window size, and never before the start.

Everything here is hostile input. Every table is checked before it is used,
a code that decodes to nothing is an error, and the output never grows past
`limit`; a stream that ends early is padded with zero bits and said to be
truncated rather than read past its end.
"""

from __future__ import annotations

import struct
import sys
from array import array

FRAME = 32768
#: The size of a file that calls are translated for in an image file.
_WIM_SIZE = 12_000_000
_NUM_CHARS = 256
_PRETREE_SIZE = 20
_LENGTH_SIZE = 249
_ALIGNED_SIZE = 8
_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

#: Bytes of nothing kept behind the data, more than the decoder looks ahead.
_PADDING = 48
#: What a table has where no code begins like that: larger than any code.
_NONE = 1 << 30
#: The lowest bits of a number, by how many of them.
_MASKS = tuple((1 << n) - 1 for n in range(64))

_EXTRA: list[int] = []
_BASE: list[int] = []


def _tables() -> None:
    step = 0
    for i in range(0, 51, 2):
        _EXTRA.extend((step, step))
        if i and step < 17:
            step += 1
    total = 0
    for i in range(51):
        _BASE.append(total)
        total += 1 << _EXTRA[i]


_tables()


class LzxError(ValueError):
    """The stream is not LZX this decoder can read."""


class _Bits:
    """16-bit little-endian words, read most significant bit first.

    They are taken two at a time, turned into the order their bits are read
    in: `words[at]` is the next pair, and `held` has `count` bits that were
    taken and not used yet. The loop that decodes has all three to itself
    while it runs (v0.7.51).
    """

    __slots__ = ("data", "words", "at", "held", "count", "end")

    def __init__(self, data: bytes):
        self.data = data
        whole = len(data) // 2
        #: A stream that ends early decodes to a bounded amount of nothing.
        self.end = (whole + 16) * 16
        halves = array("H")
        halves.frombytes(memoryview(data)[:whole * 2])
        halves.frombytes(bytes(_PADDING + whole % 2 * 2))
        if sys.byteorder == "little":
            halves[0::2], halves[1::2] = halves[1::2], halves[0::2]
        else:
            halves.byteswap()
        self.words = memoryview(halves).cast("B").cast("I")
        self.at = self.held = self.count = 0

    def used(self) -> int:
        """How many bits were read."""
        return self.at * 32 - self.count

    def _fill(self) -> None:
        if self.at * 32 >= self.end:
            raise LzxError("the compressed stream ended early")
        self.held = (self.held & _MASKS[self.count]) << 32 | self.words[self.at]
        self.at += 1
        self.count += 32

    def read(self, n: int) -> int:
        if self.count < n:
            self._fill()
        self.count -= n
        return self.held >> self.count & _MASKS[n]

    def symbol(self, tree: Tree) -> int:
        table, width = tree
        if self.count < width:
            self._fill()
        entry = table[self.held >> self.count - width & _MASKS[width]]
        if entry >= _NONE:
            raise LzxError("a code matched no symbol")
        self.count -= entry & 31
        return entry >> 5

    def align(self) -> None:
        """Drop what is left of the current 16-bit word."""
        self.count -= self.count % 16

    def go_to(self, byte: int) -> None:
        """An even number of bytes into the data."""
        self.at, half = divmod(byte, 4)
        self.held = self.count = 0
        if half:
            self._fill()
            self.count = 16


#: What each number of `width` bits begins with, a symbol << 5 and the length
#: of its code, and the width.
Tree = tuple[list[int], int]


def _tree(lengths: list[int], name: str) -> Tree:
    """A canonical Huffman code as one table, as wide as its longest code."""
    width = max(lengths)
    by_length: list[list[int]] = [[] for _ in range(17)]
    for symbol, length in enumerate(lengths):
        by_length[length].append(symbol)
    table: list[int] = []
    for length in range(1, width + 1):
        same = 1 << width - length
        if len(table) + len(by_length[length]) * same > 1 << width:
            raise LzxError(f"the {name} tree is over-subscribed")
        for symbol in by_length[length]:
            table += [symbol << 5 | length] * same
    table += [_NONE] * ((1 << width) - len(table))
    return table, width


def _read_lengths(bits: _Bits, lengths: list[int], first: int, last: int) -> None:
    """Code lengths from `first` to `last`, as deltas through a pretree."""
    pretree = _tree([bits.read(4) for _ in range(_PRETREE_SIZE)], "pretree")
    x = first
    while x < last:
        z = bits.symbol(pretree)
        if z == 17:
            run = bits.read(4) + 4
            if x + run > last:
                raise LzxError("a run of code lengths overruns its tree")
            lengths[x:x + run] = [0] * run
            x += run
        elif z == 18:
            run = bits.read(5) + 20
            if x + run > last:
                raise LzxError("a run of code lengths overruns its tree")
            lengths[x:x + run] = [0] * run
            x += run
        elif z == 19:
            run = bits.read(1) + 4
            if x + run > last:
                raise LzxError("a run of code lengths overruns its tree")
            z = bits.symbol(pretree)
            if z > 16:
                raise LzxError("a repeated code length is itself a run")
            value = (lengths[x] - z) % 17
            lengths[x:x + run] = [value] * run
            x += run
        else:
            lengths[x] = (lengths[x] - z) % 17
            x += 1


def _matches(bits: _Bits, out: bytearray, end: int, window: int, main: Tree, long: Tree,
             aligned: Tree | None, last: list[int]) -> None:
    """Decodes until `out` has `end` bytes, or more where the last match goes
    on. `last` are the three distances used last."""
    words, at, held, count = bits.words, bits.at, bits.held, bits.count
    masks, extras, bases, append = _MASKS, _EXTRA, _BASE, out.append
    main_table, main_width = main
    long_table, long_width = long
    main_mask, long_mask = masks[main_width], masks[long_width]
    aligned_table, aligned_width = aligned or ([], 0)
    aligned_mask = masks[aligned_width]
    r0, r1, r2 = last
    size, stop = len(out), len(words)
    try:
        while size < end:
            if count < 32:              # a code for each of a match's halves
                if at == stop:
                    raise LzxError("the compressed stream ended early")
                held = (held & masks[count]) << 32 | words[at]
                at += 1
                count += 32
            entry = main_table[held >> count - main_width & main_mask]
            count -= entry & 31
            if entry < 8192:            # 256 << 5: a byte as it is
                append(entry >> 5)
                size += 1
                continue
            if entry >= _NONE:
                raise LzxError("a code matched no symbol")
            entry >>= 5
            length = (entry & 7) + 2
            if length == 9:
                more = long_table[held >> count - long_width & long_mask]
                if more >= _NONE:
                    raise LzxError("a code matched no symbol")
                count -= more & 31
                length += more >> 5
            slot = (entry >> 3) - 32
            if slot > 2:
                extra = extras[slot]
                offset = bases[slot] - 2
                if extra:
                    if count < 24:
                        if at == stop:
                            raise LzxError("the compressed stream ended early")
                        held = (held & masks[count]) << 32 | words[at]
                        at += 1
                        count += 32
                    if aligned and extra > 2:
                        extra -= 3
                        count -= extra
                        offset += (held >> count & masks[extra]) << 3
                        low = aligned_table[held >> count - aligned_width & aligned_mask]
                        if low >= _NONE:
                            raise LzxError("a code matched no symbol")
                        count -= low & 31
                        offset += low >> 5
                    else:
                        count -= extra
                        offset += held >> count & masks[extra]
                r2, r1, r0 = r1, r0, offset
            elif slot == 0:
                offset = r0
            elif slot == 1:
                offset, r1 = r1, r0
                r0 = offset
            else:
                offset, r2 = r2, r0
                r0 = offset
            if offset > size or offset > window or not offset:
                raise LzxError("a match reaches before the start of the output")
            if length <= offset:
                out += out[size - offset:size - offset + length]
            else:
                out += (out[size - offset:] * (length // offset + 1))[:length]
            size += length
    finally:
        bits.at, bits.held, bits.count = at, held, count
        last[:] = r0, r1, r2


def decompress(data: bytes, length: int, window_bits: int, reset_frames: int,
               limit: int, wim: bool = False) -> tuple[bytes, list[str]]:
    """The first `min(length, limit)` bytes of an LZX stream, and problems.

    `window_bits` is 15 to 21; `reset_frames` is how many 32 KiB frames pass
    between resets, 0 for none. Raises `LzxError` only for parameters that
    cannot describe a stream; a stream that goes wrong part way returns what
    was decoded before it did, with the reason.

    `wim` is for the variant of image files and of `compact /exe:lzx`: a block
    says its size in fewer bits, and calls are always translated.
    """
    if window_bits not in _SLOTS:
        raise LzxError(f"window of 2^{window_bits} bytes is not an LZX window")
    window = 1 << window_bits
    main_size = _NUM_CHARS + _SLOTS[window_bits] * 8
    target = min(length, limit)
    problems: list[str] = []
    out = bytearray()
    bits = _Bits(data)

    main_lengths = [0] * main_size
    long_lengths = [0] * _LENGTH_SIZE
    last = [1, 1, 1]
    main = long = ([_NONE], 0)
    aligned: Tree | None = None
    block_left = 0
    #: Where the bytes of an uncompressed block go on, while in one.
    raw = -1
    header_read = False
    intel_size = 0
    frame = 0
    finished: list[bytes] = []
    produced = 0

    try:
        while produced < target:
            if reset_frames and frame % reset_frames == 0:
                if block_left:
                    raise LzxError("a block runs across a reset point")
                main_lengths = [0] * main_size
                long_lengths = [0] * _LENGTH_SIZE
                last = [1, 1, 1]
                header_read = False
            if not header_read:
                intel_size = _WIM_SIZE if wim else bits.read(16) << 16 | bits.read(16) if bits.read(1) else 0
                header_read = True

            frame_start = frame * FRAME
            frame_end = min(frame_start + FRAME, target)
            while len(out) < frame_end:
                if block_left == 0:
                    kind = bits.read(3)
                    if wim:
                        block_left = FRAME if bits.read(1) else bits.read(16)
                    else:
                        block_left = bits.read(16) << 8 | bits.read(8)
                    aligned = None
                    if kind == 2:
                        aligned = _tree([bits.read(3) for _ in range(_ALIGNED_SIZE)], "aligned")
                    if kind in (1, 2):
                        _read_lengths(bits, main_lengths, 0, _NUM_CHARS)
                        _read_lengths(bits, main_lengths, _NUM_CHARS, main_size)
                        main = _tree(main_lengths, "main")
                        _read_lengths(bits, long_lengths, 0, _LENGTH_SIZE)
                        long = _tree(long_lengths, "length")
                    elif kind == 3:
                        # From the next word on. One to sixteen bits are left
                        # out to reach it, never none.
                        raw = (bits.used() // 16 + 1) * 2 + 12
                        if raw > len(data):
                            raise LzxError("an uncompressed block runs past the end of the stream")
                        last = list(struct.unpack_from("<3I", data, raw - 12))
                    else:
                        raise LzxError(f"block type {kind} is not an LZX block")
                    if block_left == 0:
                        raise LzxError("an empty block")

                run = min(block_left, frame_end - len(out))
                start = len(out)
                if raw >= 0:
                    if raw + run > len(data):
                        raise LzxError("an uncompressed block runs past the end of the stream")
                    out += data[raw:raw + run]
                    raw += run
                else:
                    _matches(bits, out, start + run, window, main, long, aligned, last)
                    if bits.used() > bits.end:
                        raise LzxError("the compressed stream ended early")
                taken = len(out) - start
                if taken > block_left:
                    raise LzxError("a match runs past the end of its block")
                block_left -= taken
                if raw >= 0 and not block_left:
                    # An odd number of bytes has one more behind it.
                    bits.go_to(raw + raw % 2)
                    raw = -1

            frame_bytes = bytes(out[frame_start:frame_end])
            if intel_size and frame < 32768 and len(frame_bytes) > 10:
                frame_bytes = _e8(frame_bytes, frame_start, intel_size)
            finished.append(frame_bytes)
            produced = frame_end
            bits.align()
            frame += 1
    except LzxError as exc:
        problems.append(f"lzx: {exc}, after {produced} of {target} bytes")

    # Looking ahead past the end is how a Huffman decoder reads its last
    # symbol; only bits actually used from beyond the end mean the stream
    # was cut short.
    if raw < 0 and bits.used() > len(data) // 2 * 16:
        problems.append("lzx: the compressed stream is shorter than its stated length")
    if length > limit and produced >= target:
        problems.append(f"lzx: decompressed the first {limit} of {length} bytes")
    return b"".join(finished), problems


def _e8(frame: bytes, frame_start: int, size: int) -> bytes:
    """Undo the encoder's x86 CALL translation in one output frame."""
    data = bytearray(frame)
    end = len(data) - 10
    i = data.find(0xE8, 0, end)
    while i >= 0:
        position = frame_start + i
        value = int.from_bytes(data[i + 1:i + 5], "little", signed=True)
        if -position <= value < size:
            value = value - position if value >= 0 else value + size
            data[i + 1:i + 5] = (value & 0xFFFFFFFF).to_bytes(4, "little")
        i = data.find(0xE8, i + 5, end)
    return bytes(data)
