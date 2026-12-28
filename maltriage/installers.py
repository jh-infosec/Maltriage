"""
How much of a program's appended data an installer's own format accounts for.

A small program with a big hot overlay is what a loader with its payload
looks like, and what nearly every installer looks like. Until v0.7.35 that
shape was `high_file_entropy`, `low`, whatever the overlay was.

What tells them apart is that an installer's program has to find its own
data, so the data says what it is and how long. This module asks for that,
by lengths and checksums that have to agree, never by a name or a string a
loader could carry too:

  NSIS        its first header, at the start, and the length it gives
  Inno Setup  the loader's offset table (resource 11111): its CRC, offsets
              in order, and the length of the whole program it gives
  WiX Burn    the `.wixburn` section: where the program ends, and each
              container's size, each one a cabinet of that size
  7-Zip       a signature header whose CRC holds, and the end it gives
  RAR         every block, by its CRC and length, to the end block
  cabinet     its header, and the length it gives
  ZIP         its end record, and the directory it points at

Each returns the span it accounts for, not a verdict on the file: what is
appended after an installer's data is not the installer's, and is judged on
its own. All of them can be forged, by building an installer of that kind
around the payload: this says what the data is, not that it is safe. What of
it can be opened is opened by the archive extractor (v0.7.40), at the places
`carried` gives it.

Measured on 59 distinct programs in a Downloads folder and 1,955 in Program
Files, 26 of the 30 overlays of 64 KiB or more that are as random as an
encrypted payload are one of these. The other four are two signed programs
nothing here recognises, one that was held already, and an Inno Setup
installer whose table's CRC does not hold.
"""

from __future__ import annotations

import io
import struct
import zlib
from typing import Any, Callable

from . import cab, inno as inno_setup, nsis as nsis_setup, rar as rar_archives, resources, sevenzip

Read = Callable[[int, int], bytes]
Span = tuple[str, int, int]

#: How far into the overlay a 7-Zip or RAR archive may start: a
#: self-extracting one can have its settings, as text, before it.
_PREAMBLE = 1 << 20
_MAX_BLOCKS = 100_000
#: A RAR 5 header is at most this long, by the format.
_MAX_RAR5_HEADER = 2 << 20

#: The largest directory a ZIP's members are looked up in.
_MAX_DIRECTORY = 4 << 20
#: What `zips.py` reads on every Python.
_ZIP_METHODS = {0, 8, 9, 12, 14}

_NSIS = b"\xef\xbe\xad\xdeNullsoftInst"
_INNO = b"rDlPtS"
_BURN = 0x00F14300
_SEVEN_ZIP = b"7z\xbc\xaf\x27\x1c"
_RAR4 = b"Rar!\x1a\x07\x00"
_RAR5 = b"Rar!\x1a\x07\x01\x00"


def nsis(read: Read, start: int, end: int) -> int | None:
    """Where an NSIS installer's data ends. Its first header is the flags,
    a 16-byte signature, the header's length and the length of everything
    from the first header on."""
    head = read(start, 28)
    if len(head) < 28 or head[4:20] != _NSIS:
        return None
    header, length = struct.unpack_from("<II", head, 20)
    return start + length if 28 < length <= end - start and header else None


def inno(table: bytes | None, start: int, end: int) -> int | None:
    """Where an Inno Setup installer's data ends, by the loader's offset
    table: 12 bytes of identity, a version, the least the whole file can be,
    three offsets into it and a CRC-32 of the table."""
    if not table or table[:6] != _INNO or len(table) < 16:
        return None
    version = struct.unpack_from("<I", table, 12)[0]
    layout = {1: "<IIIIII", 2: "<qqIIqqI"}.get(version)
    if layout is None:
        return None
    size = 16 + struct.calcsize(layout)
    if len(table) < size + 4 or \
            zlib.crc32(table[:size]) != struct.unpack_from("<I", table, size)[0]:
        return None
    total, program, _, _, first, second = struct.unpack_from(layout, table, 16)[:6]
    # The last is zero when the data is on other disks.
    offsets = [at for at in (program, first, second) if at]
    if not offsets or not all(start <= at < total for at in offsets) or total > end:
        return None
    return total


def burn(section: bytes | None, read: Read, start: int, end: int) -> int | None:
    """Where a WiX Burn bundle's containers end. The first follows the
    program; the rest follow that, or the signature the program had before
    they were attached when there is one."""
    found = burn_containers(section, read, start, end)
    return found[-1][1] if found else None


def burn_containers(section: bytes | None, read: Read, start: int,
                    end: int) -> list[tuple[int, int]]:
    """Where each of them starts and ends."""
    out: list[tuple[int, int]] = []
    if not section or len(section) < 52:
        return out
    if struct.unpack_from("<I", section, 0)[0] != _BURN:
        return out
    stub, _, signature, signature_size, _, count = struct.unpack_from("<6I", section, 24)
    if stub != start or not 1 <= count <= 64 or len(section) < 48 + 4 * count:
        return out
    at = start
    for index, size in enumerate(struct.unpack_from(f"<{count}I", section, 48)):
        if index == 1 and signature:
            if not at <= signature <= end:
                break
            at = signature + signature_size
        if not size or at + size > end or not cab.validates(read(at, 64), size):
            break
        out.append((at, at + size))
        at += size
    return out


def seven_zip(read: Read, start: int, end: int) -> tuple[int, int] | None:
    window = read(start, min(end - start, _PREAMBLE + 32))
    at = window.find(_SEVEN_ZIP)
    while at >= 0:
        head = window[at:at + 32]
        if len(head) == 32 and zlib.crc32(head[12:]) == struct.unpack_from("<I", head, 8)[0]:
            offset, size = struct.unpack_from("<QQ", head, 12)
            last = start + at + 32 + offset + size
            if last <= end:
                return start + at, last
        at = window.find(_SEVEN_ZIP, at + 1)
    return None


def _rar4(read: Read, at: int, end: int) -> int | None:
    at += len(_RAR4)
    for _ in range(_MAX_BLOCKS):
        head = read(at, 7)
        if len(head) < 7:
            return None
        crc, kind, flags, size = struct.unpack("<HBHH", head)
        if size < 7 or not 0x72 <= kind <= 0x7B:
            return None
        block = read(at, size)
        if len(block) < size:
            return None
        # A main or file block's CRC leaves out the comment inside it, which
        # RAR 2 and before wrote there; those are checked by shape alone.
        embedded = (kind == 0x73 and flags & 0x02) or (kind == 0x74 and flags & 0x08)
        if not embedded and kind != 0x79 and zlib.crc32(block[2:]) & 0xFFFF != crc:
            return None
        if kind == 0x73 and flags & 0x80:
            return None     # every block after it is encrypted
        if kind == 0x7B:
            return at + size
        extra = 0
        if flags & 0x8000 or kind == 0x74:
            if size < 11:
                return None
            extra = struct.unpack_from("<I", block, 7)[0]
            if kind in (0x74, 0x7A) and flags & 0x100 and size >= 36:
                extra += struct.unpack_from("<I", block, 32)[0] << 32
        at += size + extra
        if at == end:
            return end      # no end block: RAR 2 and before
        if at > end:
            return None
    return None


def _vint(data: bytes, at: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if at >= len(data):
            raise ValueError("a number runs past its header")
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
    raise ValueError("a number of more than ten bytes")


def _rar5(read: Read, at: int, end: int) -> int | None:
    at += len(_RAR5)
    for _ in range(_MAX_BLOCKS):
        head = read(at, 7)
        if len(head) < 7:
            return None
        size, begins = _vint(head, 4)
        if not 2 <= size <= _MAX_RAR5_HEADER:
            return None
        block = read(at, begins + size)
        if len(block) < begins + size or \
                zlib.crc32(block[4:]) != struct.unpack_from("<I", block)[0]:
            return None
        kind, cursor = _vint(block, begins)
        flags, cursor = _vint(block, cursor)
        if kind == 4:
            return None     # every block after it is encrypted
        if flags & 1:
            _, cursor = _vint(block, cursor)
        data = _vint(block, cursor)[0] if flags & 2 else 0
        at += len(block) + data
        if at > end:
            return None
        if kind == 5:
            return at
    return None


def rar(read: Read, start: int, end: int) -> tuple[int, int] | None:
    window = read(start, min(end - start, _PREAMBLE + 8))
    for magic, walk in ((_RAR5, _rar5), (_RAR4, _rar4)):
        at = window.find(magic)
        if at >= 0:
            try:
                last = walk(read, start + at, end)
            except ValueError:
                last = None
            if last is not None and last <= end:
                return start + at, last
    return None


def outlines(read: Read, start: int, end: int, inno_table: bytes | None = None,
             burn_section: bytes | None = None) -> list[Span]:
    """(kind, start, end) of everything in the overlay that says what it is
    and how long. Nothing raises: what does not hold is not there. A ZIP's
    start is what its offsets count from, and may be the program's own."""
    out: list[Span] = []
    for kind, last in (("NSIS", nsis(read, start, end)),
                       ("Inno Setup", inno(inno_table, start, end)),
                       ("WiX Burn", burn(burn_section, read, start, end))):
        if last is not None:
            out.append((kind, start, last))
    if out:
        return out
    size = cab.validates(read(start, 64), end - start)
    if size:
        out.append(("cabinet", start, start + size))
    for kind, found in (("7-Zip", seven_zip(read, start, end)), ("RAR", rar(read, start, end))):
        if found:
            out.append((kind, *found))
    return out


def explain(read: Read, start: int, end: int, inno_table: bytes | None = None,
            burn_section: bytes | None = None) -> list[Span]:
    """(kind, start, end) for every part of the overlay that accounts for
    itself: of a ZIP, a 7z or a RAR, where its files are, and not what lies between
    them or cannot be read."""
    out = []
    for span in outlines(read, start, end, inno_table, burn_section) + _joined(read, end, []):
        if span[0] in ("ZIP", "7-Zip", "RAR"):
            out.extend((span[0], max(lo, start), hi) for lo, hi in member_spans(read, *span)
                       if start < hi <= end and lo < hi)
        elif span[0] == "Inno Setup":
            # Of a version nothing here reads, all of it: that is said, and
            # an installer is no more a payload for being new.
            out.extend((span[0], max(lo, start), min(hi, end))
                       for lo, hi in member_spans(read, *span) or [span[1:]])
        else:
            out.append(span)
    return out


def _joined(read: Read, end: int, inside: list[Span]) -> list[Span]:
    found = joined_zip(read, end)
    # A ZIP inside another archive's data is that archive's.
    return [found] if found and not any(lo < found[2] <= hi for _, lo, hi in inside) else []


def joined_zip(read: Read, end: int) -> Span | None:
    """The ZIP that ends where a program does, wherever in it that starts:
    after everything, or in a section of its own."""
    record = _last_record(read, end)
    found = zip_ending(read, record, end) if record is not None else None
    return ("ZIP", *found[:2]) if found else None


def cut_zip(read: Read, size: int) -> int:
    """How many parts there are before this one, when it is the last of a ZIP
    that was cut (`.z01`, `.z02`, `.zip`), and 0 when it is not."""
    record = _last_record(read, size)
    head = read(record, 22) if record is not None else b""
    if len(head) < 22:
        return 0
    disk, first, here, files, length, offset, comment = struct.unpack_from("<HHHHIIH", head, 4)
    if not 0 < disk < 0xFFFF or first > disk or here > files or record + 22 + comment != size:
        return 0
    if first == disk:
        # The whole directory is in this part, and counted from its start.
        return disk if offset + length == record and read(offset, 4) == b"PK\x01\x02" else 0
    return disk if length > record else 0


def _last_record(read: Read, end: int) -> int | None:
    search = max(0, end - resources._EOCD_SEARCH)
    at = read(search, end - search).rfind(resources._EOCD)
    return search + at if at >= 0 else None


def _directory(read: Read, record: int) -> tuple[int, int, int, int] | None:
    """(files, size of the directory, where it is counted to be, where it
    is), by the end record at `record` and the longer one before it that a
    large ZIP has, and any ZIP can."""
    data = read(record, 22)
    if len(data) < 22:
        return None
    files, size, offset = struct.unpack_from("<HII", data, 10)
    ends = record
    if files == 0xFFFF or 0xFFFFFFFF in (size, offset):
        locator = read(record - 20, 20) if record >= 76 else b""
        if locator[:4] != b"PK\x06\x07":
            return None
        ends = record - 76
        longer = read(ends, 56)
        if longer[:4] != b"PK\x06\x06" or len(longer) < 56:
            return None
        files, size, offset = struct.unpack_from("<QQQ", longer, 32)
    return files, size, offset, ends - size


def zip_ending(read: Read, record: int, end: int) -> tuple[int, int, int] | None:
    """(what its offsets count from, its end, its first byte) of the ZIP whose
    end record is at `record`. The offsets count from the program's start or
    from its own."""
    found = _directory(read, record)
    if found is None:
        return None
    files, _, offset, at = found
    base = at - offset
    if not files or base < 0 or read(at, 4) != b"PK\x01\x02":
        return None
    entry = read(at, 46)
    member = struct.unpack_from("<I", entry, 42)[0] if len(entry) == 46 else 0
    if read(base + member, 4) != b"PK\x03\x04":
        return None
    comment = struct.unpack("<H", read(record + 20, 2))[0]
    last = min(end, record + 22 + comment)
    return base, last, min((lo for lo, _ in zip_spans(read, base, last, record)), default=base)


def zip_spans(read: Read, base: int, end: int, record: int | None = None) -> list[tuple[int, int]]:
    """Where in the file a ZIP's members are, each as long as its directory
    says, and the directory. Not what is between them, nor a member that is
    encrypted or packed in no way that is read: the rest of the program's
    own bytes are judged for what they look like, and so are those."""
    record = _last_record(read, end) if record is None else record
    found = _directory(read, record) if record is not None else None
    if found is None or found[1] > _MAX_DIRECTORY:
        return []
    _, size, _, at = found
    entries, cursor = read(at, size), 0
    out = [(at, record + 22)]
    while entries[cursor:cursor + 4] == b"PK\x01\x02" and cursor + 46 <= len(entries):
        flags, method = struct.unpack_from("<HH", entries, cursor + 8)
        stored, plain = struct.unpack_from("<II", entries, cursor + 20)
        name, extra, comment = struct.unpack_from("<3H", entries, cursor + 28)
        member, = struct.unpack_from("<I", entries, cursor + 42)
        fields = entries[cursor + 46 + name:cursor + 46 + name + extra]
        cursor += 46 + name + extra + comment
        if fields[:2] == b"\x01\x00" and len(fields) >= 4:
            # What did not fit, in this order.
            more = iter(struct.unpack_from(f"<{(len(fields) - 4) // 8}Q", fields, 4))
            plain = next(more, 0) if plain == 0xFFFFFFFF else plain
            stored = next(more, 0) if stored == 0xFFFFFFFF else stored
            member = next(more, 0) if member == 0xFFFFFFFF else member
        head = read(base + member, 30)
        if flags & 1 or method not in _ZIP_METHODS or head[:4] != b"PK\x03\x04" or len(head) < 30:
            continue
        data = base + member + 30 + sum(struct.unpack_from("<HH", head, 26))
        out.append((base + member, min(end, data + stored)))
    return out


def member_spans(read: Read, kind: str, start: int, end: int) -> list[tuple[int, int]]:
    """Where in the file the data of what the archive extractor will open is.
    What is random there is a member's, and judged in the member's report."""
    if kind == "ZIP":
        return zip_spans(read, start, end)
    if kind == "Inno Setup":
        try:
            return inno_setup.Installer(read, end).extents()
        except Exception:       # said when it is opened
            return []
    if kind == "7-Zip":
        try:
            return sevenzip.Archive(_Window(read, start, end)).extents(start)
        except Exception:       # said when it is opened
            return []
    if kind == "RAR":
        try:
            return rar_archives.Archive(_Window(read, start, end)).extents(start)
        except Exception:       # said when it is opened
            return []
    if kind == "NSIS":
        # Its header is only a mark and two lengths, so its script has to read.
        try:
            nsis_setup.Installer(read, start, end)
        except Exception:
            return []
    return [(start, end)] if kind in ("NSIS", "cabinet") else []


class _Window(io.RawIOBase):
    """Bytes `start` to `end` as a file."""

    def __init__(self, read: Read, start: int, end: int):
        super().__init__()
        self._bytes, self._start, self._size, self._at = read, start, end - start, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = 0) -> int:
        self._at = max(0, {0: 0, 1: self._at, 2: self._size}[whence] + offset)
        return self._at

    def readinto(self, buffer) -> int:
        data = self._bytes(self._start + self._at, min(len(buffer), self._size - self._at))
        buffer[:len(data)] = data
        self._at += len(data)
        return len(data)


def overlay_start(read: Read) -> int:
    """Where a program's last section ends, or 0."""
    found = resources._sections(read)
    return max((raw + size for _, _, raw, size in found[0] if raw and size), default=0) if found else 0


def carried(read: Read, end: int) -> list[Span]:
    """(kind, start, end) of what a Windows program has behind it that is an
    archive or an installer's data, for the archive extractor. `end` is where
    the file's own content does. A WiX Burn bundle is its containers."""
    start = overlay_start(read)
    out: list[Span] = []
    if 0 < start < end:
        section = _burn_section(read)
        table = next((data for at, size in resources.declared(read, end)
                      if (data := read(at, min(size, 256)))[:6] == _INNO), None)
        for span in outlines(read, start, end, table, section):
            if span[0] == "WiX Burn":
                out.extend(("cabinet", lo, hi)
                           for lo, hi in burn_containers(section, read, start, end))
            else:
                out.append(span)
    return out + _joined(read, end, out) if start else []


def _burn_section(read: Read) -> bytes | None:
    offset = struct.unpack("<I", read(0x3C, 4))[0]
    head = read(offset, 24)
    count, optional = struct.unpack_from("<H", head, 6)[0], struct.unpack_from("<H", head, 20)[0]
    table = read(offset + 24 + optional, 40 * min(count, 96))
    for at in range(0, len(table) - 39, 40):
        if table[at:at + 8] == b".wixburn":
            size, raw = struct.unpack_from("<II", table, at + 16)
            return read(raw, min(size, 512))
    return None
