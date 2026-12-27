"""
Archives a program carries as resources.

An installer, a self-extracting package or a dropper keeps its payload in
the program's own resources as often as after its code: a ZIP under a named
resource type, an IExpress package's cabinet under RT_RCDATA "CABINET". In
v0.7.24's Downloads run, 7 of the 10 held programs were signed installers
held for nothing but a resource section of ZIP and CAB data, and nothing in
maltriage had looked inside one.

This module finds those archives: it reads the section table and the
resource directory through a `read(offset, size)` function, so the pipeline
can ask through the handle it is already reading with and the PE extractor
can ask of the bytes it has mapped, and checks each resource's data against
the archive's own structure. A ZIP is believed when its end record is in the
resource and its central directory ends where that record begins; a cabinet
when its header describes a cabinet that fits. What is found is opened by
the archive extractor, and each file inside is analysed as a member.

The resource tree is the author's drawing and can be drawn as a loop: it is
walked three levels deep, the loader's depth, each directory once, with a
bound on entries.
"""

from __future__ import annotations

import struct
from typing import Callable

from . import cab

MAX_ENTRIES = 65_536
MAX_ARCHIVES = 64
_MIN_ARCHIVE = 64
_EOCD = b"PK\x05\x06"
_EOCD_SEARCH = 65_535 + 22

Read = Callable[[int, int], bytes]


def walk(read: Read, root: int, end: int) -> list[tuple[int, int]]:
    """Every leaf's (data RVA, size) under the resource directory at file
    offset `root`, reading nothing at or past `end`."""
    leaves, stack, seen, entries = [], [(0, 0)], set(), 0
    while stack:
        relative, depth = stack.pop()
        at = root + relative
        if relative in seen or at + 16 > end:
            continue
        seen.add(relative)
        head = read(at, 16)
        if len(head) < 16:
            continue
        named, numbered = struct.unpack_from("<HH", head, 12)
        count = min(named + numbered, max(0, (end - at - 16) // 8))
        table = read(at + 16, 8 * count)
        for index in range(len(table) // 8):
            entries += 1
            if entries > MAX_ENTRIES:
                return leaves
            target = struct.unpack_from("<I", table, 8 * index + 4)[0]
            if target & 0x80000000:
                if depth < 2:
                    stack.append((target & 0x7FFFFFFF, depth + 1))
                continue
            leaf = root + target
            if leaf + 8 > end:
                continue
            record = read(leaf, 8)
            if len(record) == 8:
                leaves.append(struct.unpack("<II", record))
    return leaves


def named(read: Read, size: int, wanted: tuple[str, ...], kind: int = 10,
          most: int = 65_536) -> dict[str, bytes]:
    """What a PE's resources of type `kind` (10 is data of its own) with these
    names hold, as far as `most` bytes, in the first language of each."""
    root, end = _directory(read, size)
    out: dict[str, bytes] = {}

    def table(relative: int) -> list[tuple[int, int]]:
        head = read(root + relative, 16)
        if len(head) < 16 or root + relative + 16 > end:
            return []
        data = read(root + relative + 16, 8 * min(sum(struct.unpack_from("<HH", head, 12)), 4096))
        return [struct.unpack_from("<II", data, 8 * i) for i in range(len(data) // 8)]
    below = next((at for key, at in table(0) if key == kind and at >> 31), 0) if root else 0
    for key, at in table(below & 0x7FFFFFFF) if below else []:
        if not key >> 31 or not at >> 31:
            continue
        where = root + (key & 0x7FFFFFFF)
        length = int.from_bytes(read(where, 2), "little")
        name = read(where + 2, 2 * min(length, 64)).decode("utf-16-le", "replace").upper()
        leaf = next((to for _, to in table(at & 0x7FFFFFFF) if not to >> 31), None)
        record = read(root + leaf, 8) if leaf and name in wanted and name not in out else b""
        if len(record) == 8:
            rva, length = struct.unpack("<II", record)
            place = _place(read, rva, length)
            out[name] = read(place, min(length, most)) if place is not None else b""
    return out


def zip_length(read: Read, start: int, size: int) -> int | None:
    """How much of `size` bytes at `start` is one ZIP, judged by its own end
    record: the record must be inside, and the central directory it names
    must end where it begins, with offsets counted from `start`."""
    if read(start, 4) != b"PK\x03\x04":
        return None
    tail_from = max(0, size - _EOCD_SEARCH)
    tail = read(start + tail_from, size - tail_from)
    at = tail.rfind(_EOCD)
    if at < 0 or at + 22 > len(tail):
        return None
    directory_size, directory_at, comment = struct.unpack_from("<IIH", tail, at + 12)
    record = tail_from + at
    if directory_at + directory_size != record:
        return None
    return min(size, record + 22 + comment)


def archive(read: Read, start: int, size: int) -> tuple[str, int] | None:
    """("zip" or "cab", its length) for an archive at `start` that fits in
    `size` bytes, or `None`."""
    if size < _MIN_ARCHIVE:
        return None
    length = zip_length(read, start, size)
    if length:
        return "zip", length
    length = cab.validates(read(start, 64), size)
    if length:
        return "cab", length
    return None


def _sections(read: Read) -> tuple[list[tuple[int, int, int, int]], int] | None:
    """The section table, as (virtual address, virtual size, raw pointer,
    raw size), and the resource directory's RVA, from the headers."""
    dos = read(0, 64)
    if len(dos) < 64 or dos[:2] != b"MZ":
        return None
    offset = struct.unpack_from("<I", dos, 0x3C)[0]
    head = read(offset, 24)
    if len(head) < 24 or head[:4] != b"PE\x00\x00":
        return None
    count = struct.unpack_from("<H", head, 6)[0]
    optional_size = struct.unpack_from("<H", head, 20)[0]
    optional = read(offset + 24, optional_size)
    if len(optional) < 2:
        return None
    magic = struct.unpack_from("<H", optional, 0)[0]
    directories = {0x10B: 96, 0x20B: 112}.get(magic)
    if directories is None or len(optional) < directories + 24:
        return None
    rva = struct.unpack_from("<I", optional, directories + 16)[0]
    table = read(offset + 24 + optional_size, 40 * min(count, 96))
    sections = []
    for index in range(len(table) // 40):
        vsize, va, raw_size, raw = struct.unpack_from("<IIII", table, 40 * index + 8)
        sections.append((va, vsize, raw, raw_size))
    return sections, rva


_RESOURCES_MAGIC = 0xBEEFCACE
_MAX_MANAGED = 10_000


def _seven_bit(data: bytes, at: int) -> tuple[int, int]:
    value, shift = 0, 0
    while at < len(data) and shift < 35:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
        shift += 7
    raise ValueError("a 7-bit integer runs off the end")


def resources_entries(read: Read, start: int, length: int) -> list[tuple[int, int]]:
    """(file offset, length) of every value in the .NET `.resources` file of
    `length` bytes at `start` (the ResourceReader format: header, reader
    names, version, counts, type names, alignment, name hashes and
    positions, data section; each value a 7-bit type code, then for a byte
    array or stream a 32-bit length and the bytes, and for anything else
    the bytes up to the next value). Empty if it does not read as one."""
    head = read(start, min(length, 1 << 20))
    try:
        if len(head) < 12 or struct.unpack_from("<I", head, 0)[0] != _RESOURCES_MAGIC:
            return []
        skip = struct.unpack_from("<i", head, 8)[0]
        at = 12 + skip
        version, count, types = struct.unpack_from("<iii", head, at)
        if not 0 <= count <= _MAX_MANAGED or not 0 <= types <= 4096 or version not in (1, 2):
            return []
        at += 12
        for _ in range(types):
            size_, at = _seven_bit(head, at)
            at += size_
        at += (-at) % 8
        at += 4 * count
        table = read(start + at, 4 * count + 4)
        positions = struct.unpack_from(f"<{count}i", table, 0)
        data_section = struct.unpack_from("<i", table, 4 * count)[0]
        names = at + 4 * count + 4
        if not 0 < data_section <= length:
            return []
        offsets = []
        for position in positions:
            entry = read(start + names + position, 5 + 4096)
            size_, p = _seven_bit(entry, 0)
            if p + size_ + 4 > len(entry):
                return []
            offsets.append(struct.unpack_from("<i", entry, p + size_)[0])
    except (struct.error, ValueError):
        return []
    ends = sorted(set(offsets)) + [length - data_section]
    out = []
    for offset in offsets:
        if not 0 <= offset < length - data_section:
            continue
        begin = data_section + offset
        end = min(length, data_section + ends[ends.index(offset) + 1])
        code_bytes = read(start + begin, 5)
        try:
            code, p = _seven_bit(code_bytes, 0)
        except ValueError:
            continue
        value_at, value_end = begin + p, end
        if version == 2 and code in (0x20, 0x21):
            size_bytes = read(start + value_at, 4)
            if len(size_bytes) < 4:
                continue
            value_length = struct.unpack("<i", size_bytes)[0]
            value_at += 4
            value_end = min(end, value_at + max(0, value_length))
        value_end = min(value_end, length)
        if value_end > value_at:
            out.append((start + value_at, value_end - value_at))
    return out


def managed_values(read: Read, size: int) -> list[tuple[int, int]]:
    """(file offset, length) of every value a .NET assembly carries as a
    managed resource: each raw manifest resource whole, and each value
    inside a `.resources` file separately. Empty for anything else."""
    try:
        return _managed_values(read, size)
    except (struct.error, KeyError, ValueError):
        return []


def _managed_values(read: Read, size: int) -> list[tuple[int, int]]:
    found = _sections(read)
    if found is None:
        return []
    sections, _ = found
    dos = read(0, 64)
    offset = struct.unpack_from("<I", dos, 0x3C)[0]
    head = read(offset, 24)
    optional = read(offset + 24, struct.unpack_from("<H", head, 20)[0])
    magic = struct.unpack_from("<H", optional, 0)[0]
    directories = {0x10B: 96, 0x20B: 112}[magic]
    if len(optional) < directories + 15 * 8:
        return []
    clr_rva = struct.unpack_from("<I", optional, directories + 14 * 8)[0]

    def to_offset(rva: int, length: int) -> int | None:
        for va, _, raw, raw_size in sections:
            if va <= rva and rva + length <= va + raw_size:
                return raw + rva - va
        return None

    at = to_offset(clr_rva, 72) if clr_rva else None
    if at is None:
        return []
    header = read(at, 72)
    if len(header) < 72 or struct.unpack_from("<I", header, 0)[0] != 72:
        return []
    rva, length = struct.unpack_from("<II", header, 24)
    blob_at = to_offset(rva, length) if rva and length else None
    if blob_at is None or blob_at + length > size:
        return []
    out: list[tuple[int, int]] = []
    position = 0
    while position + 4 <= length and len(out) < _MAX_MANAGED:
        item = struct.unpack("<I", read(blob_at + position, 4))[0]
        start = blob_at + position + 4
        if position + 4 + item > length:
            break
        inside = resources_entries(read, start, item)
        if inside:
            out.extend(inside)
        elif item:
            out.append((start, item))
        position = _next_value(read, blob_at, position + 4 + item, length)
    return out


def _next_value(read: Read, blob_at: int, position: int, length: int) -> int:
    """Where the next managed resource starts. The C# compiler pads each
    value with zeros to 8 bytes (the ManifestResource offsets point at the
    padded places) and the runtime header's size ends where the last value
    does; a writer that packs values back to back is still read, because
    the padded place is taken only when the bytes skipped are zeros and the
    length found there fits in what is left."""
    aligned = (position + 7) & ~7
    if aligned == position or aligned + 4 > length:
        return position
    skipped = read(blob_at + position, aligned - position)
    if skipped.strip(b"\0"):
        return position
    item = struct.unpack("<I", read(blob_at + aligned, 4))[0]
    return aligned if aligned + 4 + item <= length else position


def locate(read: Read, size: int) -> list[tuple[int, int, str]]:
    """Every ZIP and cabinet a PE's resource directory declares, as (file
    offset, length, kind), at most `MAX_ARCHIVES`. Empty for anything that
    is not a PE with resources."""
    candidates = declared(read, size)
    # And what a .NET assembly carries as managed resources (v0.7.27).
    candidates.extend(managed_values(read, size))

    out: list[tuple[int, int, str]] = []
    for start, length in candidates:
        if len(out) >= MAX_ARCHIVES:
            break
        if start + length > size:
            continue
        kind = archive(read, start, length)
        if kind and all(start != o for o, _, _ in out):
            out.append((start, kind[1], kind[0]))
    return out


def declared(read: Read, size: int) -> list[tuple[int, int]]:
    """(file offset, length) of everything a PE's resource directory lists."""
    root, end = _directory(read, size)
    if not root:
        return []
    sections = (_sections(read) or ([], 0))[0]
    placed = ((_place(read, rva, length, sections), length) for rva, length in walk(read, root, end))
    return [(at, length) for at, length in placed if at is not None]


def _directory(read: Read, size: int) -> tuple[int, int]:
    """Where in the file the resource directory is and its section ends, or 0."""
    sections, rva = _sections(read) or ([], 0)
    for va, vsize, raw, raw_size in sections if rva else []:
        if va <= rva < va + max(vsize, raw_size) and raw_size:
            return raw + rva - va, min(size, raw + raw_size)
    return 0, 0


def _place(read: Read, rva: int, length: int,
           sections: list[tuple[int, int, int, int]] | None = None) -> int | None:
    for va, _, raw, raw_size in (_sections(read) or ([], 0))[0] if sections is None else sections:
        if va <= rva and rva + length <= va + raw_size:
            return raw + rva - va
    return None


def handle_reader(handle) -> Read:
    """A `read` over an open file, leaving its position as it found it."""
    def read(offset: int, size: int) -> bytes:
        if offset < 0 or size <= 0:
            return b""
        position = handle.tell()
        try:
            handle.seek(offset)
            return handle.read(size)
        finally:
            handle.seek(position)
    return read


def bytes_reader(data) -> Read:
    def read(offset: int, size: int) -> bytes:
        if offset < 0 or size <= 0:
            return b""
        return bytes(data[offset:offset + size])
    return read
