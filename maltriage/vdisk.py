"""
Virtual disks and what is on them: VHD, VHDX, and the partitions of either or
of a plain copy of a disk.

Windows opens a `.vhd` or a `.vhdx` with a double-click, as it does an ISO,
and what is inside comes without the mark of a file from the internet. Until
v0.7.52 both were recognised and not opened, and a VHD of fixed size, which
has its mark at its end, was not even recognised.

Three layers, each a view of the one below it:

  the file       bytes at places
  the disk       a VHD or VHDX keeps a disk in blocks, in any order, and
                 leaves out those that are empty
  the partition  a stretch of the disk, by an MBR, a GPT or both

A view can say where in the file any of its bytes are, so a member of a volume
is read from the file itself, like one of an ISO. Which file system a
partition has is told by its first sectors and not by what the table calls it,
which is only a number somebody chose.

Not read, and said to be: a disk that is a difference from another one, for
what only the other has; the log of a VHDX that was not closed; volumes locked
by BitLocker, and file systems that Windows does not open.
"""

from __future__ import annotations

import struct
from typing import Any, Callable, Iterator

from . import disk, exfat, ntfs, udf
from .disk import HOLE, Member

Places = Callable[[int, int], Iterator[tuple[int, int]]]

SECTOR = 512
_VHD, _VHDX = b"conectix", b"vhdxfile"
_MOST_PIECES = 200_000
_MOST_TABLE = 16 << 20
_MOST_PARTITIONS = 128
#: How much of a member's places is worked out: more than is ever unpacked.
_MOST_MEMBER = 4 << 30


class DiskError(ValueError):
    """A disk whose own description does not hold."""


class View:
    """A disk or a part of one. `places` gives (where in the file, how many
    bytes) one after another for any stretch of it, `HOLE` for zeros."""

    def __init__(self, size: int, places: Places, read: disk.Reader, sector: int = SECTOR):
        self.size, self._places, self._read, self.sector = size, places, read, sector

    def places(self, at: int, length: int) -> list[tuple[int, int]]:
        length = max(0, min(length, self.size - at)) if at >= 0 else 0
        out: list[tuple[int, int]] = []
        if not length:
            return out
        for start, size in self._places(at, length):
            if out and (start == out[-1][0] == HOLE or start != HOLE != out[-1][0] and start == sum(out[-1])):
                out[-1] = (out[-1][0], out[-1][1] + size)
            elif len(out) >= _MOST_PIECES:
                break
            else:
                out.append((start, size))
        return out

    def read(self, at: int, length: int) -> bytes:
        return b"".join(bytes(size) if start == HOLE else self._read(start, size)
                        for start, size in self.places(at, length))

    def part(self, first: int, size: int) -> View:
        return View(max(0, min(size, self.size - first)),
                    lambda at, length: iter(self.places(first + at, length)), self._read)


def _plain(read: disk.Reader, size: int) -> View:
    return View(size, lambda at, length: iter([(at, length)]), read)


def _in_blocks(size: int, block: int, where: Callable[[int], int], read: disk.Reader) -> View:
    """A disk kept in blocks: `where` one starts in the file, or `HOLE`."""
    def places(at: int, length: int) -> Iterator[tuple[int, int]]:
        while length > 0:
            number, inside = divmod(at, block)
            take = min(block - inside, length)
            start = where(number)
            yield (start if start == HOLE else start + inside), take
            at += take
            length -= take
    return View(size, places, read)


# VHD: a footer of 512 bytes at the end, and for one that grows a copy of it at
# the start, all numbers highest byte first.


def vhd_footer(read: disk.Reader, size: int) -> int | None:
    """Where the footer is, by its mark. Some programs wrote 511 bytes of it."""
    for length in (512, 511):
        if size >= length and read(size - length, 8) == _VHD:
            return size - length
    return None


def _vhd(read: disk.Reader, size: int, problems: list[str]) -> View:
    at = vhd_footer(read, size)
    if at is None:
        if read(0, 8) != _VHD:
            raise DiskError("vhd: it has no footer")
        # Cut short. The copy at the start says the same.
        problems.append("vhd: its end is missing; it was read by the copy of its footer")
        at = 0
    footer = read(at, 512).ljust(512, b"\0")
    kind = struct.unpack_from(">I", footer, 60)[0]
    length = struct.unpack_from(">Q", footer, 48)[0]
    if kind == 2:
        return _plain(read, at).part(0, length)
    if kind not in (3, 4):
        raise DiskError(f"vhd: a disk of type {kind}, which there is not")
    start = struct.unpack_from(">Q", footer, 16)[0]
    header = read(start, 1024)
    if header[:8] != b"cxsparse" or len(header) < 1024:
        raise DiskError("vhd: the header of its blocks is not where the footer says")
    table_at, _, count, block = struct.unpack_from(">QIII", header, 16)
    if block < SECTOR or block & (block - 1) or block > 1 << 28:
        raise DiskError(f"vhd: blocks of {block} bytes")
    if kind == 4:
        problems.append("vhd: it is a difference from another disk; only what this file has was read")
    table = read(table_at, min(count * 4, _MOST_TABLE))
    # Each block has a list of its used sectors in front of it.
    before = -(-(block // SECTOR // 8) // SECTOR) * SECTOR

    def where(number: int) -> int:
        if (number + 1) * 4 > len(table):
            return HOLE
        sector = struct.unpack_from(">I", table, number * 4)[0]
        return HOLE if sector == 0xFFFFFFFF else sector * SECTOR + before
    return _in_blocks(length, block, where, read)


# VHDX: tables named by GUID, lowest byte first.


def _guid(text: str) -> bytes:
    a, b, c, d, e = text.split("-")
    return (bytes.fromhex(a)[::-1] + bytes.fromhex(b)[::-1] + bytes.fromhex(c)[::-1]
            + bytes.fromhex(d) + bytes.fromhex(e))


_BLOCKS, _METADATA = (_guid(g) for g in ("2DC27766-F623-4200-9D64-115E9BFD4A08",
                                         "8B7CA206-4790-4B9A-B8FE-575F050F886E"))
_PARAMETERS, _SIZE, _SECTOR_SIZE = (_guid(g) for g in (
    "CAA16737-FA36-4D43-B3B6-33F0AA44E76B", "2FA54224-CD1B-4876-B211-5DBED83BF4B8",
    "8141BF1D-A96F-4709-BA47-F233A8FAAB5F"))
_KIB, _MIB = 1 << 10, 1 << 20


def _vhdx(read: disk.Reader, size: int, problems: list[str]) -> View:
    # Two headers, of which the one written last counts.
    headers = [head for head in (read(64 * _KIB, 4096), read(128 * _KIB, 4096))
               if head[:4] == b"head" and len(head) >= 80]
    if headers:
        newest = max(headers, key=lambda head: struct.unpack_from("<Q", head, 8)[0])
        if any(newest[48:64]):
            problems.append("vhdx: it was not closed, and has changes in its log that were not read")
    regions: dict[bytes, tuple[int, int]] = {}
    for at in (192 * _KIB, 256 * _KIB):
        table = read(at, 64 * _KIB)
        if table[:4] != b"regi" or len(table) < 16:
            continue
        for n in range(min(struct.unpack_from("<I", table, 8)[0], 2047, (len(table) - 16) // 32)):
            name, start, length = struct.unpack_from("<16sQI", table, 16 + n * 32)
            regions.setdefault(name, (start, length))
        if _BLOCKS in regions and _METADATA in regions:
            break
    if _BLOCKS not in regions or _METADATA not in regions:
        raise DiskError("vhdx: it does not say where its blocks are")
    start, length = regions[_METADATA]
    table = read(start, 64 * _KIB)
    if table[:8] != b"metadata" or len(table) < 32:
        raise DiskError("vhdx: its description is not where it says")
    items: dict[bytes, bytes] = {}
    for n in range(min(struct.unpack_from("<H", table, 10)[0], 2047, (len(table) - 32) // 32)):
        name, offset, length = struct.unpack_from("<16sII", table, 32 + n * 32)
        if name in (_PARAMETERS, _SIZE, _SECTOR_SIZE):
            items.setdefault(name, read(start + offset, min(length, 16)))
    try:
        block, flags = struct.unpack("<II", items[_PARAMETERS][:8])
        length = struct.unpack("<Q", items[_SIZE][:8])[0]
        sector = struct.unpack("<I", items.get(_SECTOR_SIZE, b"\0\2\0\0")[:4])[0]
    except (KeyError, struct.error):
        raise DiskError("vhdx: its description leaves out its size") from None
    if not _MIB <= block <= 256 * _MIB or block & (block - 1) or sector not in (512, 4096):
        raise DiskError(f"vhdx: blocks of {block} bytes and sectors of {sector}")
    if flags & 2:
        problems.append("vhdx: it is a difference from another disk; only what this file has was read")
    start, length_of_table = regions[_BLOCKS]
    table = read(start, min(length_of_table, _MOST_TABLE))
    # After so many blocks the table has one entry about their sectors.
    ratio = (sector << 23) // block

    def where(number: int) -> int:
        at = (number + number // ratio) * 8
        if at + 8 > len(table):
            return HOLE
        entry = struct.unpack_from("<Q", table, at)[0]
        # 6 is a block that is there, 7 one of which a part is.
        return entry & ~(_MIB - 1) if entry & 7 in (6, 7) else HOLE
    view = _in_blocks(length, block, where, read)
    view.sector = sector
    return view


# What is on a disk.


def _marked(view: View) -> tuple[str, str]:
    """(the file system in a stretch of a disk, by its marks, or "", and why
    it is not one that is read)."""
    head = view.read(0, 4096)
    name = head[3:11]
    if name == b"NTFS    ":
        return "ntfs", ""
    if name == b"EXFAT   ":
        return "exfat", ""
    if name == b"-FVE-FS-":
        return "", "is locked by BitLocker"
    if name[:4] == b"ReFS":
        return "", "is ReFS, which this tool does not read"
    if view.read(32769, 5) in (b"CD001", b"BEA01"):
        return "iso", ""
    if head[54:58] == b"FAT1" or head[82:87] == b"FAT32" or (head[510:512] == b"\x55\xaa" and disk.is_fat(head)):
        return "fat", ""
    if head[1080:1082] == b"\x53\xef":
        return "", "is a Linux file system, which Windows does not open"
    if head[1024:1026] in (b"H+", b"HX") or head[32:36] == b"NXSB":
        return "", "is a file system of macOS, which Windows does not open"
    return "", "has no file system this tool knows" if any(head) else ""


def table_of(head: bytes, size: int, sector: int = SECTOR) -> list[tuple[int, int, int]]:
    """(type, first sector, sectors) of each partition in an MBR, or nothing
    when it is not one that could be."""
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return []
    out = []
    for at in range(446, 510, 16):
        active, kind = head[at], head[at + 4]
        first, count = struct.unpack_from("<II", head, at + 8)
        if not kind and not first and not count:
            continue
        if active not in (0, 0x80) or not kind or not first or not count or first * sector >= size:
            return []
        out.append((kind, first, count))
    return out


def is_disk(head: bytes, size: int) -> bool:
    """Whether a file is a copy of a disk, by its first bytes."""
    return head[512:520] == b"EFI PART" or bool(table_of(head, size))


def _partitions(view: View, problems: list[str]) -> Iterator[tuple[int, int]]:
    """(where it starts, its size) of each, from the MBR, the partitions one
    of those can hold, and the GPT, whatever either says of the other."""
    sector = view.sector
    seen: set[int] = set()
    pending = [(entry, 0) for entry in table_of(view.read(0, 512), view.size, sector)]
    for (kind, first, count), outer in pending:
        if len(seen) >= _MOST_PARTITIONS:
            problems.append(f"disk: more than {_MOST_PARTITIONS} partitions; the rest were not read")
            return
        if first in seen or kind == 0xEE:
            continue
        seen.add(first)
        if kind in (0x05, 0x0F, 0x85):
            # One that holds others: a table of its own at its start, with one
            # and the place of the next, from the start of the first of these.
            outer = outer or first
            inner = view.read(first * sector, 512)
            if inner[510:512] == b"\x55\xaa":
                for at in range(446, 478, 16):
                    kind, start, count = inner[at + 4], *struct.unpack_from("<II", inner, at + 8)
                    if kind and start and count:
                        begins = (outer if kind in (0x05, 0x0F, 0x85) else first) + start
                        pending.append(((kind, begins, count), outer))
            continue
        yield first * sector, count * sector
    for unit in dict.fromkeys((sector, 512, 4096)):
        head = view.read(unit, 92)
        if head[:8] != b"EFI PART":
            continue
        at, count, size = struct.unpack_from("<QII", head, 72)
        if not 128 <= size <= 4096 or size % 8:
            problems.append(f"disk: a GPT with entries of {size} bytes")
            return
        if count > _MOST_PARTITIONS:
            problems.append(f"disk: more than {_MOST_PARTITIONS} partitions; the rest were not read")
        table = view.read(at * unit, min(count, _MOST_PARTITIONS) * size)
        for n in range(len(table) // size):
            kind, first, last = struct.unpack_from("<16s16xQQ", table, n * size)
            if any(kind) and first * unit // sector not in seen and first <= last:
                seen.add(first * unit // sector)
                yield first * unit, (last - first + 1) * unit
        return


_VOLUMES = {"iso": udf.both, "udf": udf.both, "fat": disk.fat_members, "ntfs": ntfs.members,
            "exfat": exfat.members}
#: Every kind of image there is a way into.
KINDS = (*_VOLUMES, "vhd", "vhdx", "disk")


def members(kind: str, read: disk.Reader, size: int, problems: list[str]) -> Iterator[Member]:
    """Every file in an image, with where in the image's file its bytes are."""
    def within(at: int, length: int, read: disk.Reader = read) -> bytes:
        return read(at, min(length, size - at)) if 0 <= at < size and length > 0 else b""
    read = within
    if kind in _VOLUMES:
        yield from _volume(kind, _plain(read, size), "", problems)
        return
    try:
        view = _plain(read, size) if kind == "disk" else (_vhd if kind == "vhd" else _vhdx)(read, size, problems)
    except (DiskError, struct.error) as exc:
        problems.append(str(exc))
        return
    parts = [view.part(start, length) for start, length in _partitions(view, problems)]
    if not parts or _marked(view)[0]:
        # No partitions, or a volume where the table would be: Windows opens
        # a disk that is one volume from its first sector on.
        parts.insert(0, view)
    found = [(part, *_marked(part)) for part in parts]
    several = sum(bool(system) for _, system, _ in found) > 1
    for number, (part, system, why) in enumerate(found, start=1):
        if system:
            yield from _volume(system, part, f"partition {number}/" if several else "", problems)
        elif why:
            problems.append(f"disk: partition {number} {why}")


def _volume(system: str, view: View, prefix: str, problems: list[str]) -> Iterator[Member]:
    for member in _VOLUMES[system](view.read, view.size, problems):
        member.name = prefix + member.name
        member.of = prefix + member.of if member.of else ""
        if member.unpack is not None:
            unpack = member.unpack
            member.unpack = lambda _, unpack=unpack: unpack(view.read)
        out: list[tuple[int, int]] = []
        left = _MOST_MEMBER
        for start, length in member.extents:
            length = min(length, left)
            left -= length
            if length > 0:
                out += [(HOLE, length)] if start == HOLE else view.places(start, length)
            if len(out) > _MOST_PIECES:
                problems.append(f"disk: {member.name!r} is in more pieces than are followed")
                break
        member.extents = out
        yield member
