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

FRAME = 32768
_NUM_CHARS = 256
_PRETREE_SIZE = 20
_LENGTH_SIZE = 249
_ALIGNED_SIZE = 8
_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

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
    """16-bit little-endian words, read most significant bit first."""

    __slots__ = ("data", "pos", "buf", "count", "overrun")

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.buf = 0
        self.count = 0
        self.overrun = 0

    def _fill(self, n: int) -> None:
        while self.count < n:
            if self.pos + 2 <= len(self.data):
                word = self.data[self.pos] | (self.data[self.pos + 1] << 8)
                self.pos += 2
            else:
                # Past the end: zeros, counted, so a stream that ends early
                # decodes to a bounded amount of nothing and then stops.
                word = 0
                self.pos = len(self.data)
                self.overrun += 1
                if self.overrun > 16:
                    raise LzxError("the compressed stream ended early")
            self.buf = ((self.buf << 16) | word) & 0xFFFFFFFFFFFF
            self.count += 16

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        self._fill(n)
        self.count -= n
        value = (self.buf >> self.count) & ((1 << n) - 1)
        return value

    def peek(self, n: int) -> int:
        self._fill(n)
        return (self.buf >> (self.count - n)) & ((1 << n) - 1)

    def skip(self, n: int) -> None:
        self.count -= n

    def align(self) -> None:
        """Drop what is left of the current 16-bit word."""
        self.count -= self.count % 16

    def raw_start(self) -> None:
        """Leave bit mode for raw bytes: an uncompressed block's header.

        The format reads one to sixteen bits to reach a word boundary, never
        none, so an empty buffer still costs a word.
        """
        if self.count == 0:
            self._fill(16)
        self.count = 0
        self.buf = 0

    def raw(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise LzxError("an uncompressed block runs past the end of the stream")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out


class _Tree:
    """A canonical Huffman code as one lookup table of its longest code."""

    __slots__ = ("bits", "table")

    def __init__(self, lengths: list[int], name: str):
        self.bits = max(lengths) if lengths else 0
        self.table: list[int] | None = None
        if not self.bits:
            return
        if self.bits > 16:
            raise LzxError(f"the {name} tree has a code longer than 16 bits")
        size = 1 << self.bits
        table = [-1] * size
        code = 0
        for length in range(1, self.bits + 1):
            for symbol, symbol_length in enumerate(lengths):
                if symbol_length != length:
                    continue
                span = 1 << (self.bits - length)
                start = code << (self.bits - length)
                if start + span > size:
                    raise LzxError(f"the {name} tree is over-subscribed")
                entry = (symbol << 5) | length
                table[start:start + span] = [entry] * span
                code += 1
            code <<= 1
        self.table = table

    def decode(self, bits: _Bits) -> int:
        if self.table is None:
            raise LzxError("a symbol was read from an empty tree")
        entry = self.table[bits.peek(self.bits)]
        if entry < 0:
            raise LzxError("a code matched no symbol")
        bits.skip(entry & 31)
        return entry >> 5


def _read_lengths(bits: _Bits, lengths: list[int], first: int, last: int) -> None:
    """Code lengths from `first` to `last`, as deltas through a pretree."""
    pretree = _Tree([bits.read(4) for _ in range(_PRETREE_SIZE)], "pretree")
    x = first
    while x < last:
        z = pretree.decode(bits)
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
            z = pretree.decode(bits)
            if z > 16:
                raise LzxError("a repeated code length is itself a run")
            value = (lengths[x] - z) % 17
            lengths[x:x + run] = [value] * run
            x += run
        else:
            lengths[x] = (lengths[x] - z) % 17
            x += 1


def decompress(data: bytes, length: int, window_bits: int, reset_frames: int,
               limit: int) -> tuple[bytes, list[str]]:
    """The first `min(length, limit)` bytes of an LZX stream, and problems.

    `window_bits` is 15 to 21; `reset_frames` is how many 32 KiB frames pass
    between resets, 0 for none. Raises `LzxError` only for parameters that
    cannot describe a stream; a stream that goes wrong part way returns what
    was decoded before it did, with the reason.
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
    length_lengths = [0] * _LENGTH_SIZE
    r0 = r1 = r2 = 1
    block_type = 0
    block_remaining = 0
    block_odd = False
    header_read = False
    intel_size = 0
    main = length_tree = aligned = None
    frame = 0
    finished: list[bytes] = []
    produced = 0

    try:
        while produced < target:
            if reset_frames and frame % reset_frames == 0:
                if block_remaining:
                    raise LzxError("a block runs across a reset point")
                main_lengths = [0] * main_size
                length_lengths = [0] * _LENGTH_SIZE
                r0 = r1 = r2 = 1
                header_read = False
                block_type = 0
            if not header_read:
                if bits.read(1):
                    intel_size = (bits.read(16) << 16) | bits.read(16)
                else:
                    intel_size = 0
                header_read = True

            frame_start = frame * FRAME
            frame_end = min(frame_start + FRAME, target)
            while len(out) < frame_end:
                if block_remaining == 0:
                    if block_type == 3 and block_odd:
                        bits.raw(1)
                    block_type = bits.read(3)
                    block_remaining = (bits.read(16) << 8) | bits.read(8)
                    block_odd = bool(block_remaining & 1)
                    if block_type == 2:
                        aligned = _Tree([bits.read(3) for _ in range(_ALIGNED_SIZE)], "aligned")
                    if block_type in (1, 2):
                        _read_lengths(bits, main_lengths, 0, _NUM_CHARS)
                        _read_lengths(bits, main_lengths, _NUM_CHARS, main_size)
                        main = _Tree(main_lengths, "main")
                        _read_lengths(bits, length_lengths, 0, _LENGTH_SIZE)
                        length_tree = _Tree(length_lengths, "length")
                    elif block_type == 3:
                        bits.raw_start()
                        stored = bits.raw(12)
                        r0 = int.from_bytes(stored[0:4], "little")
                        r1 = int.from_bytes(stored[4:8], "little")
                        r2 = int.from_bytes(stored[8:12], "little")
                    else:
                        raise LzxError(f"block type {block_type} is not an LZX block")
                    if block_remaining == 0:
                        raise LzxError("an empty block")

                run = min(block_remaining, frame_end - len(out))
                start = len(out)
                if block_type == 3:
                    out += bits.raw(run)
                else:
                    end = start + run
                    while len(out) < end:
                        symbol = main.decode(bits)
                        if symbol < _NUM_CHARS:
                            out.append(symbol)
                            continue
                        symbol -= _NUM_CHARS
                        match_length = symbol & 7
                        if match_length == 7:
                            match_length += length_tree.decode(bits)
                        match_length += 2
                        slot = symbol >> 3
                        if slot == 0:
                            offset = r0
                        elif slot == 1:
                            offset = r1
                            r1 = r0
                            r0 = offset
                        elif slot == 2:
                            offset = r2
                            r2 = r0
                            r0 = offset
                        else:
                            extra = _EXTRA[slot] if slot < 36 else 17
                            offset = _BASE[slot] - 2
                            if block_type == 2 and extra >= 3:
                                if extra > 3:
                                    offset += bits.read(extra - 3) << 3
                                offset += aligned.decode(bits)
                            else:
                                offset += bits.read(extra)
                            r2 = r1
                            r1 = r0
                            r0 = offset
                        if offset <= 0 or offset > len(out) or offset > window:
                            raise LzxError("a match reaches before the start of the output")
                        copy_from = len(out) - offset
                        if match_length <= offset:
                            out += out[copy_from:copy_from + match_length]
                        else:
                            for i in range(match_length):
                                out.append(out[copy_from + i])
                taken = len(out) - start
                if taken > block_remaining:
                    raise LzxError("a match runs past the end of its block")
                block_remaining -= taken

            frame_bytes = bytes(out[frame_start:frame_end])
            if intel_size and frame < 32768 and len(frame_bytes) > 10:
                frame_bytes = _e8(frame_bytes, frame_start, intel_size)
            finished.append(frame_bytes)
            produced = frame_end
            bits.align()
            frame += 1
    except LzxError as exc:
        problems.append(f"lzx: {exc}, after {produced} of {target} bytes")
    except IndexError:
        problems.append(f"lzx: a table lookup failed, after {produced} of {target} bytes")

    # Looking ahead past the end is how a Huffman decoder reads its last
    # symbol; only bits actually used from beyond the end mean the stream
    # was cut short.
    if bits.pos * 8 + bits.overrun * 16 - bits.count > len(data) * 8:
        problems.append("lzx: the compressed stream is shorter than its stated length")
    if length > limit and produced >= target:
        problems.append(f"lzx: decompressed the first {limit} of {length} bytes")
    return b"".join(finished), problems


def _e8(frame: bytes, frame_start: int, size: int) -> bytes:
    """Undo the encoder's x86 CALL translation in one output frame."""
    data = bytearray(frame)
    i = 0
    end = len(data) - 10
    while i < end:
        if data[i] != 0xE8:
            i += 1
            continue
        position = frame_start + i
        value = int.from_bytes(data[i + 1:i + 5], "little", signed=True)
        if -position <= value < size:
            value = value - position if value >= 0 else value + size
            data[i + 1:i + 5] = (value & 0xFFFFFFFF).to_bytes(4, "little")
        i += 5
    return bytes(data)
