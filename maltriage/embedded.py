"""
A whole program carried inside another one, as it is or XOR-ed.

A dropper keeps the program it installs in its own file. Encrypted or
compressed, that program is random bytes and the entropy pass sees it.
XOR-ed with a short repeating key it is not: the result is no hotter than the
code it came from, and until v0.7.32 nothing here noticed it at all.

It is found by what a repeating key cannot hide. XOR two bytes that were
encoded with the same key byte and the key cancels out, so the bytes of a
known text sixteen apart keep the same difference whatever the key is, for
any key whose length divides sixteen: 1, 2, 4, 8 or 16. The text is the
sentence every linker puts at the start of a Windows program. Finding it also
gives the key.

The sentence alone is not a program: a linker carries it as a constant, and
so does this module. A hit counts only when the bytes before it, decoded with
the same key, are a DOS header that points at a PE header with a machine, a
section count and an optional header that make sense.

Each program found is opened like a member of an archive (v0.7.33): cut out
where its own section table says it ends, its key taken off, and analysed as
a file. What it carries after its sections is lost unless it is signed.

What this does not find: a program whose DOS stub was removed or changed, a
key of any other length, any encoding but XOR, and, when the encoder leaves
zeros and its own key byte alone, a key that is one of the sentence's letters. A program in base64 is the
`base64_encoded_pe_header` YARA rule's business.
"""

from __future__ import annotations

import io
import struct
from pathlib import Path
from typing import Any

from .base import StreamExtractor
from .config import config_bool, config_int, config_list
from .models import mk_finding
from .pe import image_length, is_library

_LAG = 16
_STUBS = (b"This program cannot be run in DOS mode",
          b"This program must be run under Win32")


def _differences(data: bytes) -> bytes:
    """Each byte XOR the one `_LAG` after it, in one operation on one large
    integer: about 3 ms a MiB, with no dependency. The last `_LAG` bytes have
    no partner and come out as themselves."""
    value = int.from_bytes(data, "little")
    return (value ^ (value >> (8 * _LAG))).to_bytes(len(data), "little")


_NEEDLES = tuple((stub, _differences(stub)[:-_LAG]) for stub in _STUBS)

#: How far before the sentence the DOS header may start. Linkers put it 0x4E
#: or 0x50 bytes in; the DOS header itself is 0x40.
_BEFORE = 0x200
#: How far after the DOS header the PE header may start, and what is read of it.
_MAX_LFANEW = 0x1000
_PE_BYTES = 26
#: What is read of a program to say how long it is: a section table of 96
#: entries after the farthest PE header.
_HEADERS = _MAX_LFANEW + 24 + 240 + 96 * 40
#: Bytes kept from one block to the next. A program whose headers are not seen
#: whole in this block has them past its end, so it starts this close to it.
_KEEP = _HEADERS
_BLOCK = 1 << 20

_MACHINES = {0x014C: "x86", 0x8664: "x64", 0x01C0: "ARM", 0x01C4: "ARM", 0xAA64: "ARM64"}


def _period(key: bytes) -> int:
    return next(n for n in (1, 2, 4, 8, 16) if key == key[:n] * (_LAG // n))


def _header(data, at: int, decode, marks: bytes) -> tuple[int, str] | None:
    """The DOS header the sentence at `at` belongs to: where it starts and
    the machine its PE header names, or `None`. `marks` is what an `M` looks
    like in `data` at each place in the key, so that most of the bytes
    before the sentence are passed over without being decoded."""
    for start in range(at - 0x40, max(at - _BEFORE, 0) - 1, -1):
        if data[start] != marks[(start - at) % _LAG] or decode(start, 2) != b"MZ":
            continue
        lfanew = struct.unpack("<I", decode(start + 0x3C, 4))[0]
        if not at - start < lfanew <= _MAX_LFANEW:
            continue
        header = decode(start + lfanew, _PE_BYTES)
        if len(header) < _PE_BYTES or header[:4] != b"PE\x00\x00":
            continue
        machine, sections = struct.unpack_from("<HH", header, 4)
        if machine in _MACHINES and 1 <= sections <= 96 and \
                struct.unpack_from("<H", header, 24)[0] in (0x10B, 0x20B):
            return start, _MACHINES[machine]
    return None


def program_at(data, at: int, stub: bytes, remaining: int) -> dict[str, Any] | None:
    """The program whose DOS stub sentence is at `at` in `data`, under
    whatever key turns the bytes there into `stub`. `remaining` is how much of
    the file there is from the start of `data`."""
    key = bytes(data[at + i] ^ stub[i] for i in range(_LAG))
    if bytes(data[at + i] ^ key[i % _LAG] for i in range(len(stub))) != stub:
        return None

    def plain(offset: int, size: int) -> bytes:
        return bytes(byte ^ key[(offset + i - at) % _LAG]
                     for i, byte in enumerate(data[offset:offset + size]))

    period, keeps_zeros = _period(key), False
    decode = plain
    found = _header(data, at, plain, bytes(0x4D ^ byte for byte in key))
    if found is None and period == 1 and key[0]:
        # The usual refinement: zeros are left alone, because a run of them
        # would otherwise spell the key out, and so is the key byte itself,
        # which would otherwise become a zero.
        def sparing(offset: int, size: int) -> bytes:
            return bytes(byte if byte in (0, key[0]) else byte ^ key[0]
                         for byte in data[offset:offset + size])
        mark = 0x4D if key[0] == 0x4D else 0x4D ^ key[0]
        found, keeps_zeros = _header(data, at, sparing, bytes([mark]) * _LAG), True
        decode = sparing
    if found is None:
        return None
    turn = (found[0] - at) % _LAG
    headers = decode(found[0], _HEADERS)
    return {"offset": found[0], "machine": found[1],
            # To the end of its sections or of its certificate table, or
            # `None` when its headers do not say.
            "length": image_length(headers, remaining - found[0]),
            "library": is_library(headers),
            "key_bytes": period if any(key) else 0, "keeps_zeros": keeps_zeros,
            # Turned to start with the program. For the archive extractor to
            # decode it with; `finish` takes it out of what is reported.
            "key": key[turn:] + key[:turn]}


class Decoded(io.RawIOBase):
    """A program inside an open file, as a file of its own that reads as the
    program does once its key is taken off."""

    def __init__(self, handle, start: int, length: int, key: bytes, keeps_zeros: bool):
        super().__init__()
        self._handle, self._start, self._length, self._at = handle, start, length, 0
        self._key = key if any(key) else b""
        self._table = (bytes(b if b in (0, key[0]) else b ^ key[0] for b in range(256))
                       if keeps_zeros else None)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        size = min(len(buffer), self._length - self._at)
        if size <= 0:
            return 0
        self._handle.seek(self._start + self._at)
        chunk = self._handle.read(size)
        if self._table is not None:
            chunk = chunk.translate(self._table)
        elif self._key and chunk:
            turn = self._at % _LAG
            stream = ((self._key[turn:] + self._key[:turn])
                      * (len(chunk) // _LAG + 1))[:len(chunk)]
            chunk = (int.from_bytes(chunk, "little")
                     ^ int.from_bytes(stream, "little")).to_bytes(len(chunk), "little")
        buffer[:len(chunk)] = chunk
        self._at += len(chunk)
        return len(chunk)


class EmbeddedProgramExtractor(StreamExtractor):
    """Programs inside a program, found in the pipeline's one read.

    Memory is one block and what is kept from the last. Work is bounded by
    `embedded_max_candidates`: a file can repeat the sentence as often as it
    likes, and each repeat costs a look at the bytes before it.
    """

    name = "embedded"

    def applies_to(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> bool:
        return ctx.get("family") in config_list(config, "embedded_program_families", [])

    def begin(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> None:
        self._buffer = bytearray()
        self._base = 0
        self._size = ctx.get("size") or 0
        self._found: dict[int, dict[str, Any]] = {}
        self._left = config_int(config, "embedded_max_candidates", 65536)
        self._truncated = False

    def feed(self, chunk: bytes) -> None:
        self._buffer += chunk
        if len(self._buffer) >= _BLOCK:
            self._search()
            drop = len(self._buffer) - _KEEP
            del self._buffer[:drop]
            self._base += drop

    def _search(self) -> None:
        data = bytes(self._buffer)
        differences = _differences(data)
        for stub, needle in _NEEDLES:
            at = differences.find(needle)
            while at >= 0:
                if self._left <= 0:
                    self._truncated = True
                    return
                self._left -= 1
                if at + len(stub) <= len(data):
                    program = program_at(data, at, stub, self._size - self._base)
                    # The first bytes of the file are the file's own header.
                    if program and self._base + program["offset"] > 0:
                        program["offset"] += self._base
                        # Seen again with more of its headers in the block.
                        known = self._found.get(program["offset"])
                        if known is None or known["length"] is None:
                            self._found[program["offset"]] = program
                at = differences.find(needle, at + 1)

    def finish(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        self._search()
        self._buffer = bytearray()
        found = [self._found[offset] for offset in sorted(self._found)]
        listed = config_int(config, "embedded_max_listed", 64)
        # Opened in phase 3 as members of this file (v0.7.33).
        if found:
            ctx["embedded_programs"] = [dict(p) for p in found[:listed]]
            if self._will_open(ctx, config):
                # For the entropy pass, which finishes after this one: a hot
                # window in these is a member's, and is judged there (v0.7.34).
                ctx["member_spans"] = [(p["offset"], p["length"])
                                       for p in found[:listed] if p["length"]]
        for program in found:
            del program["key"], program["library"]
        data = {"count": len(found),
                "encoded": sum(1 for p in found if p["key_bytes"]),
                "programs": sorted(found, key=lambda p: not p["key_bytes"])[:listed]}
        if self._truncated:
            data["parse_errors"] = [
                "stopped looking for programs after "
                f"{config_int(config, 'embedded_max_candidates', 65536):,} copies of the "
                "DOS stub sentence"]
        return data

    @staticmethod
    def _will_open(ctx: dict[str, Any], config: dict[str, Any]) -> bool:
        """Whether the archive extractor has the depth and the budget left to
        open every program found here."""
        budget, programs = ctx.get("budget"), ctx["embedded_programs"]
        return (config_bool(config, "archive_recursion", True) and budget is not None
                and ctx.get("depth", 0) < budget.max_depth
                and budget.entries_used + len(programs) <= budget.max_entries
                and budget.listed_used + len(programs) <= budget.max_listed
                and all((p["length"] or 0) <= budget.max_member_bytes for p in programs)
                and budget.bytes_used + sum(p["length"] or 0 for p in programs)
                <= budget.max_total_bytes)

    def findings(self, data: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        first = next((p for p in data["programs"] if p["key_bytes"]), None)
        plain = next((p for p in data["programs"] if not p["key_bytes"]), None)
        count = data["count"] - data["encoded"]
        if first:
            out.append(mk_finding(self.name, "encoded_program",
                f"{data['encoded']} whole program(s) hidden inside this one, XOR-ed with a "
                f"repeating key; the first is at offset {first['offset']}, for "
                f"{first['machine']}, under a key of {first['key_bytes']} byte(s). A program "
                "is stored this way so that a scanner does not recognise it", "medium",
                evidence=[{"name": "encoded_programs", "value": data["encoded"]},
                          {"name": "offset", "value": first["offset"]},
                          {"name": "key_bytes", "value": first["key_bytes"]}]))
        if count:
            where = (f", the first at offset {plain['offset']}, for {plain['machine']}"
                     if plain else "")
            out.append(mk_finding(self.name, "embedded_program",
                f"{count} whole program(s) stored as they are inside this one{where}; "
                "installers do this, and so do droppers", "low",
                evidence=[{"name": "embedded_programs", "value": count}]
                         + ([{"name": "offset", "value": plain["offset"]}] if plain else [])))
        return out
