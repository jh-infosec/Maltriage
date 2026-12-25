"""
A payload written as text, or spread out, so that it is not random-looking.

Text is how a loader keeps a payload quiet. Base64 of encrypted bytes is only
three quarters as random as the bytes, so the entropy pass, which would hold
the bytes, says nothing about the text; and until v0.7.34 the most this tool
said was `secret_candidate`, at `low`.

Read back, the text is judged as the bytes it stands for. A long run of
base64 is, from v0.7.34. From v0.7.36 so are hexadecimal, the URL-safe
alphabet, strings that are pieces of one text, lists of numbers (which is
also what UUIDs, IP and MAC addresses are), bytes with zeros between them and
bytes written as two halves; and base85, which is judged as it stands,
because every program has its own alphabet for it. All of it in ASCII or
UTF-16.

Measured on 4,604 ordinary Windows programs from 416 packages: 4 carry base64
that is held, one of them hexadecimal too, and nothing else here holds any.
What ordinary programs do carry, and what tells it from a payload:

  tables of numbers, lists of hashes   small, or less even than encrypted data
  pictures, and archives of scripts    read to their end by their structure
  character set tables                 every other letter hardly changes

A program in base64 is not hot, and is the `base64_encoded_pe_header` rule's
business. Not found here: a payload written as words, one with something
other than zeros between its bytes, pieces shorter than 48 letters, and one
that is not hot once read.
"""

from __future__ import annotations

import base64
import bisect
import io
import re
import struct
import zlib
from itertools import chain
from pathlib import Path
from typing import Any

from . import icon, images, zips
from .base import StreamExtractor
from .embedded import EmbeddedProgramExtractor
from .config import config_int, config_list, config_ratio
from .entropy import ratio, shannon
from .models import mk_finding

_UPPER, _LOWER, _DIGITS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", b"abcdefghijklmnopqrstuvwxyz", b"0123456789"
_LETTERS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_TEXT = _LETTERS + b"\r\n"
_BLOCK = 1 << 20
#: The longest run waited for whole. A longer one is judged in pieces.
_MAX_RUN = 8 << 20
#: A look this wide, this often, finds any run worth reading: the shortest is
#: longer than two steps.
_STEP, _LOOK = 1024, 32

#: What strings that are pieces of one text are made of: base64 in either of
#: its two alphabets, hexadecimal and base32.
_PIECE = _LETTERS + b"-_"
#: What a list of numbers is made of: digits, the marks for hexadecimal, and
#: whatever stands between two of them, which is how UUIDs and addresses are
#: written too.
_HEX = b"0123456789abcdefABCDEF"
_BETWEEN = b" \t\r\n\x00,;:.-_/|'\"(){}[]"
_NUMBER = _HEX + _BETWEEN + b"xXhH&\\"
_STANDARD = bytes.maketrans(b"-_", b"+/")
_NOT_HEX = bytes(set(range(256)) - set(_HEX))
#: Everything but the digits of a number as a space.
_SPACED = bytes(b if b in _HEX else 32 for b in range(256))
_NIBBLES = bytes(range(16))
_PRINTED = bytes(range(33, 127)) + b"\r\n"
#: Strings further apart than this are not pieces of one text.
_APART = 16
_TOKEN = re.compile(rb"[A-Za-z0-9+/_-]{48,}")
#: This one and the long ones below start only where a run starts. Tried again
#: at every byte of a run that is a little too short, they take minutes.
#: A `+` or `_` joins two strings only between spaces: beside a letter it is
#: one of the text's own.
_LAST = re.compile(rb"[\x00\s\"'`,;&#]{1,12}(?:[+_][\s\"'`]{1,12})?([A-Za-z0-9+/_-]{1,47})(?![A-Za-z0-9+/_-])")
_NUMBERS = re.compile(rb"(?<![%s])[%s]{4096,}" % ((re.escape(_NUMBER),) * 2))
_GAP = re.compile(rb"[ \t\r\n\x00,;:.\-_/|'\"(){}\[\]]{%d,}" % (_APART + 1))
_WIDE = re.compile(rb"(?:[\t\r\n -~]\x00){4,}")
_NIBBLED = re.compile(rb"(?<![\x00-\x0f])[\x00-\x0f]{8192,}")
#: The same byte of every 2, 4 or 8 is zero, for 8 KiB: {step: pattern}.
_LANES = {step: re.compile(rb"\x00{%d,}" % (8192 // step)) for step in (2, 4, 8)}
#: As random as this, a payload written some other way than base64 is held.
#: Encrypted data scores 0.99 and compressed data 0.98; tables of small
#: numbers reach 0.96.
_HOT = 0.97
_STRETCH = 32 << 10
#: Tables of numbers and lists of hashes are as random as a payload, and are
#: small: how many times the least a payload is, before one of these is one.
_LIST, _ZEROS = "a list of numbers", "bytes with zeros between"
_TIMES = {_LIST: 2, "hexadecimal in pieces": 2, _ZEROS: 4}
#: Base85 and its like: no gaps, and nearly every letter as common as any
#: other. Base64 is 6.0 bits a letter, base85 6.4, and code or prose under 5.7.
_BASE85, _DENSE_BITS = "base85", 6.25
#: Longer than the font Dear ImGui carries in base85, which is 11,980.
_DENSE = re.compile(rb"(?<![!-~\r\n])[!-~\r\n]{16384,}")
#: Different letters in 32 that are two apart: 27 in base85, 15 at most in a
#: table of a character set's pairs, which is as even as base85 is.
_CHANGING = 20
_MOST_BASE32 = 4 << 20
#: Inflated to say what is inside.
_MOST_INFLATED = 32 << 20
#: What is read of an archive written as text.
_MOST_READ, _MOST_FILES = 16 << 20, 1000

_PICTURES = ((b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8", "gif"), (b"\xff\xd8\xff", "jpeg"))


def _picture(data: bytes, threshold: float) -> bool:
    """Whether `data` is a picture, walked to its end by its own structure:
    what its first bytes claim is not taken for it."""
    for magic, name in _PICTURES:
        if data.startswith(magic):
            try:
                end = images._WALKERS[name](data)
            except (IndexError, struct.error):
                return False
            return bool(end) and end >= len(data) - 16
    # An icon is its frames, one after the other: a hot one has to be a PNG,
    # and anything between or after them is not the icon's.
    at = 0
    frames = sorted(icon.frames(data, len(data)) or [])
    for start, size in frames:
        frame = data[start:start + size]
        if start - at > (6 + 16 * len(frames) if not at else 16) or (
                ratio(shannon(frame), size) >= threshold and images._png(frame) != size):
            return False
        at = max(at, start + size)
    return bool(frames) and at >= len(data) - 16


def _decode(text: bytes) -> bytes:
    """`text` with the `=` that ends it put back: it is not in the run, and
    the bytes it stands for are a picture's last ones."""
    text = text[:-1] if len(text) % 4 == 1 else text + b"=" * (-len(text) % 4)
    return base64.b64decode(text)


def _read(text: bytes) -> tuple[str, bytes]:
    """What the letters of `text` stand for, by which of them it uses."""
    if not text.translate(None, _HEX):
        return "hexadecimal", bytes.fromhex(text[:len(text) // 2 * 2].decode())
    for letters in (_UPPER, _LOWER):
        if not text.translate(None, letters + b"234567"):
            # Python reads it slowly, and what it starts with says what it is.
            text = text[:min(len(text), _MOST_BASE32) // 8 * 8]
            return "base32", base64.b32decode(text.upper())
    return "base64", _decode(text.translate(_STANDARD))


def _numbers(run: bytes) -> bytes:
    """The bytes a list of numbers stands for, decimal or hexadecimal."""
    text = run.lower()
    # More than a third of hexadecimal is letters. A few in a decimal list
    # belong to whatever is beside it.
    if 20 * len(text.translate(None, _DIGITS + _BETWEEN)) < len(text):
        values = [int(n) for n in re.findall(rb"\d{1,10}", text)]
        most = max(values, default=0)
        if most <= 128 and b"-" in text:        # signed bytes
            values = [int(n) & 255 for n in re.findall(rb"-?\d{1,3}", text)]
        width = 1 if most < 1 << 8 else 2 if most < 1 << 16 else 4
        return b"".join((n & 0xFFFFFFFF).to_bytes(4, "little")[:width] for n in values)
    for mark in (b"0x", b"\\x", b"&h", b"h", b"x"):
        text = text.replace(mark, b" ")
    return bytes.fromhex("".join(
        # `0x0`, and the `0FCh` of an assembler, where the 0 is only a mark.
        n if len(n) % 2 == 0 else n[1:] if len(n) > 1 and n[0] == "0" else "0" + n
        for n in re.findall("[0-9a-f]+", text.decode())))


def is_program(data: bytes) -> bool:
    if data[:2] != b"MZ" or len(data) < 0x100:
        return False
    at = struct.unpack_from("<I", data, 0x3C)[0]
    return at <= len(data) - 26 and data[at:at + 4] == b"PE\x00\x00"


def inflated(data: bytes) -> bytes | None:
    """`data` decompressed, if it is one whole compressed stream."""
    for bits in ((31,) if data[:2] == b"\x1f\x8b" else (15, -15)):
        inflater = zlib.decompressobj(bits)
        try:
            out = inflater.decompress(data, _MOST_INFLATED)
        except zlib.error:
            continue
        if len(out) >= 64 and (inflater.eof or inflater.unconsumed_tail) and \
                len(inflater.unused_data) <= 16:
            return out
    return None


def hidden_program(data: bytes) -> bytes | None:
    """A program further inside `data`, or one XOR-ed with a repeating key."""
    finder, ctx = EmbeddedProgramExtractor(), {"size": len(data) + 1}
    finder.begin(Path(), ctx, {})
    # One byte in front, because a program at 0 is the file's own to the
    # finder.
    finder.feed(b"\x00" + data)
    finder.finish(Path(), ctx, {})
    for program in ctx.get("embedded_programs", []):
        start, key = program["offset"] - 1, program["key"]
        body = data[start:start + (program["length"] or len(data))]
        if program["keeps_zeros"]:
            return body.translate(bytes(b if b in (0, key[0]) else b ^ key[0] for b in range(256)))
        stream = (key * (len(body) // len(key) + 1))[:len(body)]
        return (int.from_bytes(body, "little") ^ int.from_bytes(stream, "little")
                ).to_bytes(len(body), "little")
    return None


def carries_program(data: bytes) -> bool:
    """A program as it is, or compressed. How hot it is does not matter:
    nobody writes a program out as text but to hide it."""
    if is_program(data):
        return True
    inner = inflated(data) if data[:1] in (b"\x1f", b"\x78") else None
    if inner is not None:
        return is_program(inner)
    return hidden_program(data) is not None


def _hot(decoded: bytes, least: int = 4096) -> bool:
    """Whether any `least` bytes of it in a row are as random as encrypted
    data. Not the whole of it: what belongs to something else can lie on
    either side."""
    start = None
    for at in range(0, max(1, len(decoded) - 2048), 1024):
        window = decoded[at:at + 4096]
        if ratio(shannon(window), len(window)) < _HOT:
            start = None
            continue
        start = at if start is None else start
        if at + 4096 - start >= least:
            return True
    return False


def _steps(data: bytes) -> bytes:
    """What is added to each byte to make the next. A table that counts has
    every value in it as often as encrypted data does, and one step."""
    return bytes((b - a) & 255 for a, b in zip(data, data[1:]))


def _plain_archive(data: bytes) -> bool:
    """Whether `data` is a ZIP with nothing in it that runs or is encrypted,
    by its files' own bytes: PySide carries its Python files like that."""
    if not data.startswith(b"PK\x03\x04"):
        return False
    archive = zips.Archive(io.BytesIO(data))
    left = _MOST_READ
    for member in archive.listed + archive.unlisted(_MOST_FILES):
        if member.is_directory:
            continue
        if archive.is_encrypted(member):
            return False
        try:
            body = io.BufferedReader(archive.contents(member, left)).read(left)
        except Exception:       # damaged: not an archive anybody uses
            return False
        left -= len(body)
        if left <= 0 or body[:2] == b"MZ" or body[:4] == b"\x7fELF" or (
                len(body) >= 4096 and _hot(body)):
            return False
    return bool(archive.listed)


def _regions(data: bytes, start: int):
    """Where in `data` there could be text of the shapes below, as text, as
    UTF-16 or as bytes with zeros between: most of a program is none of them."""
    open_: dict[str, list[int]] = {}
    for at in range(start, len(data), _STEP):
        look = data[at:at + 96]
        zeros = look.count(0)
        if zeros > 84:
            continue
        kinds = []
        text, name = look, "text"
        if zeros > 28:
            for half, other in ((look[::2], look[1::2]), (look[1::2], look[::2])):
                if other.count(0) >= 40:
                    text, name = half, "wide"
                    break
            else:
                name = "text" if zeros < 40 else ""
            if 36 <= zeros <= 76:
                kinds.append("bytes")
        elif not look.strip(_NIBBLES):
            kinds.append("bytes")
        if name and (not text[:16].strip(_PIECE) or not text[32:48].strip(_PIECE)
                     or (not text[:48].strip(_NUMBER)
                         and len(text[:48].translate(None, _NOT_HEX)) >= 12)
                     or (not text.translate(None, _PRINTED)
                         and len(text[:48].translate(None, _PIECE)) >= 4)):
            kinds.append(name)
        for kind in kinds:
            region = open_.get(kind)
            if region and at - region[1] <= 3 * _STEP:
                region[1] = at
                continue
            if region and region[1] - region[0] >= 2 * _STEP:
                yield kind, max(start, region[0] - _STEP), region[1] + _STEP + 96
            open_[kind] = [at, at]
    for kind, (low, high) in open_.items():
        if high - low >= 2 * _STEP:
            yield kind, max(start, low - _STEP), high + _STEP + 96


def _narrow(data: bytes) -> tuple[bytes, list[tuple[int, int]]]:
    """The UTF-16 strings in `data` as ASCII, and where each one was."""
    out, places, last = bytearray(), [], None
    for match in _WIDE.finditer(data):
        if last is not None:
            out += bytes(1 if match.start() - last <= _APART else _APART + 1)
        places.append((len(out), match.start()))
        out += match.group()[::2]
        last = match.end()
    return bytes(out), places


def _wide_place(places: list[tuple[int, int]], at: int) -> int:
    narrow, wide = places[max(0, bisect.bisect_right(places, (at, 1 << 62)) - 1)]
    return wide + 2 * (at - narrow)


def _pieces(text: bytes):
    """Strings of letters one after another, read as one."""
    group: list[tuple[int, int]] = []
    for match in _TOKEN.finditer(text):
        if group and match.start() - group[-1][1] > _APART:
            yield from _joined(text, group + last_piece(text, group))
            group = []
        group.append(match.span())
    if group:
        yield from _joined(text, group + last_piece(text, group))


def last_piece(text: bytes, group: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """What is left over for the last of many strings of one length is often
    too short to be taken for one on its own. Without it an archive has no
    end, and one with nothing in it was held (v0.7.37)."""
    if len(group) < 2 or group[-1][1] - group[-1][0] != group[-2][1] - group[-2][0]:
        return []
    match = _LAST.match(text, group[-1][1])
    if not match:
        return []
    low, high = group[-1]
    piece = match.group(1)
    if not text[low:high].translate(None, _HEX) and piece.translate(None, _HEX):
        return []
    return [match.span(1)]


def _joined(text: bytes, group: list[tuple[int, int]]):
    if sum(high - low for low, high in group) < 5400:
        return
    pieces = [text[low:high] for low, high in group]
    if _in_order(pieces):
        return
    form, found = read_pieces(pieces, any(text[high:high + 1] == b"=" for _, high in group[:-1]))
    yield form + " in pieces" if len(group) > 1 else form, group[0][0], group[-1][1], found


def _in_order(pieces: list[bytes]) -> bool:
    """Hashes, one after another from the lowest to the highest: what the C#
    compiler names a program's constant arrays after, in the order it sorts
    them, and more than one such list where programs were merged. Every second
    piece of anything encrypted is lower than the one before it (v0.7.41)."""
    size = len(pieces[0]) if pieces else 0
    return (len(pieces) > 12 and size in (32, 40, 64, 96, 128)
            and not b"".join(pieces).translate(None, _HEX)
            and all(len(piece) == size for piece in pieces)
            and sum(a >= b for a, b in zip(pieces, pieces[1:])) <= len(pieces) // 32)


def _between_edges(pieces: list[bytes]) -> list[bytes]:
    """Without the few short words on either side: `A_0` and `aa` read as
    numbers beside a list that they are not in."""
    size = len(pieces[len(pieces) // 2]) if pieces else 0
    low, high = 0, len(pieces)
    while low < high and len(pieces[low]) != size:
        low += 1
    while high > low and len(pieces[high - 1]) != size:
        high -= 1
    edges = sum(map(len, pieces[:low] + pieces[high:]))
    return pieces[low:high] if edges <= 512 else pieces


def read_pieces(pieces: list[bytes], apart: bool) -> tuple[str, bytes]:
    """What strings stand for together, or each on its own when they were
    written that way. Which letters there are is asked of all of them: a
    string of nothing but A is base64 for zeros, and looks like base32."""
    form, whole = _read(b"".join(pieces))
    if not apart or form != "base64":
        return form, whole
    return form, b"".join(_decode(piece.translate(_STANDARD)) for piece in pieces)


def _lists(text: bytes):
    """Lists of numbers, and what is written as one: UUIDs, addresses."""
    for match in _NUMBERS.finditer(text):
        at = match.start()
        for part in _GAP.split(match.group()):
            if len(part) >= 4096 and not _in_order(
                    _between_edges(part.translate(_SPACED).split())):
                low = text.find(part, at)
                yield _LIST, low, low + len(part), _numbers(part)
                at = low + len(part)


def _base85(text: bytes):
    """Printed text with no gaps that is too even to be anything written."""
    for match in _DENSE.finditer(text):
        run = match.group().translate(None, b"\r\n")
        if len(run) < 16384:
            continue
        dense = 0
        for at in range(0, len(run) - 4095, 4096):
            window = run[at:at + 4096]
            if shannon(window) >= _DENSE_BITS and all(
                    sum(len(set(window[i:i + 64:2])) for i in range(first, 4096, 64))
                    >= _CHANGING * 64 for first in (0, 1)):
                dense += 1
        if dense >= 3:
            yield _BASE85, *match.span(), run[:len(run) * 4 // 5]


def _spread(data: bytes):
    """Bytes with zeros between them, and bytes written as two of 4 bits."""
    for step, zeros in _LANES.items():
        whole = len(data) // step * step        # so that every lane is as long
        runs = [[m.span() for m in zeros.finditer(data[lane:whole:step])] for lane in range(step)]
        done = 0
        for low, high in sorted({run for lane in runs for run in lane}):
            low = max(low, done)
            silent = set()
            for lane, found in enumerate(runs):
                for start, end in found:
                    if min(high, end) - max(low, start) >= 8192 // step:
                        low, high = max(low, start), min(high, end)
                        silent.add(lane)
                        break
            if not step // 2 <= len(silent) < step or high - low < 8192 // step:
                continue
            done = high
            kept = bytearray((high - low) * (step - len(silent)))
            loud = [lane for lane in range(step) if lane not in silent]
            for at, lane in enumerate(loud):
                kept[at::len(loud)] = data[low * step + lane:high * step:step]
            yield _ZEROS, low * step, high * step, bytes(kept)
    for match in _NIBBLED.finditer(data):
        run = match.group()
        run = run[:len(run) // 2 * 2]
        yield "half bytes", *match.span(), bytes(
            a << 4 | b for a, b in zip(run[::2], run[1::2]))


class EncodedDataExtractor(StreamExtractor):
    """Long base64 runs in a program, ASCII or UTF-16, line breaks allowed.

    Most of a program is not text, so it is looked at every `_STEP` bytes and
    read in full only where a look lands in something that could be a run.
    """

    name = "encoded"

    def applies_to(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> bool:
        return ctx.get("family") in config_list(config, "embedded_program_families", [])

    def begin(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> None:
        self._least = max(4096, config_int(config, "base64_min_decoded_bytes", 4096))
        self._threshold = config_ratio(config, "entropy_window_ratio", 0.94)
        shortest = self._least * 4 // 3
        self._ascii = re.compile(rb"(?<![A-Za-z0-9+/\r\n])[A-Za-z0-9+/\r\n]{%d,}" % shortest)
        self._wide = re.compile(rb"(?<![A-Za-z0-9+/\r\n]\x00)"
                                rb"(?:[A-Za-z0-9+/\r\n]\x00){%d,}" % shortest)
        #: Kept from one block to the next, so that a run across them is seen
        #: at its shortest in one of the two.
        #: The longest of the shortest: 8 KiB as `0xff, ` in UTF-16.
        self._keep = 32 * self._least
        self._buffer = bytearray()
        self._base = 0
        self._next = _BLOCK
        self._spans: list[list[int]] = []
        #: Runs of base64 already judged or waited for, and what is judged up to.
        self._runs: list[tuple[int, int]] = []
        self._other: list[list[Any]] = []
        self._overlap = self._keep
        self._looked = 0
        self._programs = 0

    def feed(self, chunk: bytes) -> None:
        self._buffer += chunk
        if len(self._buffer) >= self._next:
            self._search(last=False)
            # Not before another block of it, however much a run left waiting.
            self._next = len(self._buffer) + _BLOCK

    def _worth_reading(self, data: bytes) -> bool:
        for at in range(0, len(data), _STEP):
            look = data[at:at + _LOOK]
            if not look.strip(_TEXT):
                return True
            even, odd = look[::2], look[1::2]
            if (not odd.strip(b"\x00") and not even.strip(_TEXT)) or \
                    (not even.strip(b"\x00") and not odd.strip(_TEXT)):
                return True
        return False

    def _search(self, last: bool) -> None:
        data = bytes(self._buffer)
        keep = min(self._keep, len(data))
        if self._worth_reading(data):
            for pattern in (self._ascii, self._wide):
                for match in pattern.finditer(data):
                    low, high = match.span()
                    self._runs.append((self._base + low, self._base + high))
                    if high == len(data) and not last and high - low < _MAX_RUN:
                        # It goes on in the next block: wait for the rest.
                        keep = max(keep, high - low)
                        continue
                    self._judge(match.group(), self._base + low, self._base + high)
        self._search_pieces(data)
        drop = len(data) - keep
        del self._buffer[:drop]
        self._base += drop

    def _judge(self, run: bytes, low: int, high: int) -> None:
        text = run.translate(None, b"\r\n\x00")
        if len(text) * 3 // 4 < self._least:
            return
        form, decoded = _read(text)
        if len(decoded) < self._least:
            return
        if form in ("base64", "hexadecimal") and (
                carries_program(decoded) or carries_program(_read(text[::-1])[1])):
            self._programs += 1
            self._spans.append([low, high, len(decoded), form])
            return
        # A long stretch of it will do: 100 KB of the letter A after a payload
        # does not make it less of one. Node.js carries WebAssembly like this,
        # with stretches of up to 11 KiB.
        if ratio(shannon(decoded), len(decoded)) < self._threshold and \
                not _hot(decoded, _STRETCH):
            return
        # The byte before a string can be a letter too: .NET writes a string's
        # length there, and the run then starts one early (v0.7.35).
        if form == "base64" and any(_picture(_decode(text[early:]), self._threshold) for early in range(4)):
            return
        for span in reversed(self._spans):
            if span[1] < self._base:
                break
            if low <= span[1] and high >= span[0]:
                # The rest of a run judged in pieces.
                span[0], span[1] = min(low, span[0]), max(high, span[1])
                span[2] = max(span[2], len(decoded))
                return
        self._spans.append([low, high, len(decoded), form])

    # A payload written so that no run of it is long enough, or random enough.

    def _search_pieces(self, data: bytes) -> None:
        start = max(0, self._looked - self._overlap - self._base)
        self._looked = self._base + len(data)
        runs = [(max(low - self._base, start), high - self._base) for low, high in self._runs
                if high > self._base + start]
        self._runs = [(low, high) for low, high in self._runs if high > self._looked - self._overlap]
        if runs:
            view = bytearray(data)
            for low, high in runs:
                view[low:high] = bytes(high - low)
            data = bytes(view)
        for kind, low, high in _regions(data, start):
            part, places = data[low:high], None
            if kind == "bytes":
                found = _spread(part)
            else:
                if kind == "wide":
                    part, places = _narrow(part)
                found = chain(_pieces(part), _lists(part), _base85(part))
            for form, at, end, read in found:
                program = form != _BASE85 and carries_program(read)
                if form != _BASE85 and not program and (
                        len(read) < self._least * _TIMES.get(form, 1)
                        or not _hot(read) or _plain_archive(read)
                        # A picture in a page, cut where .NET cuts a page.
                        or (form.startswith("base64") and _picture(read, self._threshold))
                        or (form in _TIMES and not _hot(_steps(read)))):
                    continue
                if places is not None:
                    at, end = _wide_place(places, at), _wide_place(places, end - 1) + 2
                self._note(form, self._base + low + at, self._base + low + end, len(read), program)

    def _note(self, form: str, low: int, high: int, size: int, program: bool = False) -> None:
        self._programs += program
        for span in reversed(self._other):
            if low <= span[1] and high >= span[0]:
                if high > span[1]:
                    # The rest of one that goes on from the block before.
                    span[2] += size * (high - span[1]) // (high - low)
                    span[1] = high
                return
        self._other.append([low, high, size, form])

    def finish(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        self._search(last=True)
        self._buffer = bytearray()
        # A run of base64 is judged whole, so what it is counts first.
        self._other = [span for span in self._other if not any(
            span[0] < high and span[1] > low for low, high, *_ in self._spans)]
        listed = config_int(config, "embedded_max_listed", 64)
        spans = sorted(self._spans + self._other)
        return {"payloads": len(spans), "programs": min(self._programs, len(spans)),
                "forms": sorted({form for *_, form in spans}),
                "largest_decoded_bytes": max((size for _, _, size, _ in spans), default=0),
                "spans": [{"offset": low, "length": high - low, "decoded_bytes": size,
                           "form": form} for low, high, size, form in spans[:listed]]}

    def findings(self, data: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        if not data["payloads"]:
            return []
        out = []
        if data["programs"]:
            out.append(mk_finding(self.name, "program_as_text",
                f"{data['programs']} program(s) written out as text in this one", "medium",
                evidence=[{"name": "count", "value": data["programs"]}]))
        if data["programs"] == data["payloads"]:
            return out
        return out + [mk_finding(self.name, "encoded_data",
            f"{data['payloads']} run(s) of data written as {' and '.join(data['forms'])} that "
            "stand for random-looking data of no format known here, the largest about "
            f"{data['largest_decoded_bytes']} bytes, the first at offset "
            f"{data['spans'][0]['offset']}: how a program carries an encrypted payload "
            "without looking as if it does", "medium",
            evidence=[{"name": "payloads", "value": data["payloads"]},
                      {"name": "forms", "value": ", ".join(data["forms"])},
                      {"name": "largest_decoded_bytes", "value": data["largest_decoded_bytes"]},
                      {"name": "offset", "value": data["spans"][0]["offset"]}])]
