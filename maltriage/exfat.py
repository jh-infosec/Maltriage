"""
exFAT, the file system of large USB sticks and memory cards, as a volume on a
virtual disk or a copy of one.

Like FAT it has a table that says which cluster comes after which, but a file
whose clusters lie one behind the other says so instead, and then the table is
not looked at. A file is an entry with others behind it: its flags, where it is
and how long, and its name, fifteen letters to an entry.
"""

from __future__ import annotations

import struct
from typing import Iterator

from .disk import _MAX_DEPTH, _MAX_DIRECTORIES, _MAX_DIRECTORY_BYTES, HOLE, Member, Reader

_FILE, _STREAM, _NAME = 0x85, 0xC0, 0xC1
_HIDDEN, _FOLDER = 0x02, 0x10
_IN_A_ROW = 2


class _Volume:
    def __init__(self, read: Reader, size: int, problems: list[str]):
        self.read, self.size, self.problems = read, size, problems
        boot = read(0, 512)
        if len(boot) < 512 or boot[3:11] != b"EXFAT   ":
            raise ValueError("exfat: the boot sector is not one of exFAT")
        table, table_length, heap, self.clusters, self.root = struct.unpack_from("<IIIII", boot, 80)
        sector, each = boot[108], boot[109]
        if not 9 <= sector <= 12 or sector + each > 25:
            raise ValueError("exfat: the boot sector's numbers cannot be")
        self.table, self.table_length = table << sector, table_length << sector
        self.heap, self.cluster = heap << sector, 1 << sector + each

    def places(self, first: int, size: int, in_a_row: bool) -> list[tuple[int, int]]:
        """Where `size` bytes are that begin in a cluster."""
        out: list[tuple[int, int]] = []
        cluster, left, seen = first, size, set()
        if in_a_row:
            if 2 <= first < self.clusters + 2:
                out.append((self.heap + (first - 2) * self.cluster,
                            min(left, (self.clusters + 2 - first) * self.cluster)))
            return out
        while left > 0 and 2 <= cluster < self.clusters + 2:
            if cluster in seen:
                self.problems.append("exfat: a cluster chain loops; it was followed once")
                break
            seen.add(cluster)
            start, take = self.heap + (cluster - 2) * self.cluster, min(left, self.cluster)
            if out and sum(out[-1]) == start:
                out[-1] = (out[-1][0], out[-1][1] + take)
            else:
                out.append((start, take))
            left -= take
            if cluster * 4 + 4 > self.table_length:
                break
            entry = self.read(self.table + cluster * 4, 4)
            cluster = int.from_bytes(entry, "little") if len(entry) == 4 else 0
        return out


def members(read: Reader, size: int, problems: list[str]) -> Iterator[Member]:
    """Every file on the volume."""
    try:
        volume = _Volume(read, size, problems)
    except ValueError as exc:
        problems.append(str(exc))
        return
    pending = [("", volume.root, _MAX_DIRECTORY_BYTES, False, False, 0)]
    seen: set[int] = set()
    while pending:
        prefix, first, length, in_a_row, hidden, depth = pending.pop()
        if first in seen:
            problems.append("exfat: a directory appears twice in the tree; it was read once")
            continue
        seen.add(first)
        if len(seen) > _MAX_DIRECTORIES or depth > _MAX_DEPTH:
            problems.append(f"exfat: more than {_MAX_DIRECTORIES} directories, or nested deeper "
                            f"than {_MAX_DEPTH}; the rest were not read")
            return
        if length > _MAX_DIRECTORY_BYTES:
            problems.append(f"exfat: a directory of {length} bytes; the first "
                            f"{_MAX_DIRECTORY_BYTES} were read")
            length = _MAX_DIRECTORY_BYTES
        data = b"".join(read(at, size) for at, size in volume.places(first, length, in_a_row))
        at = 0
        while at + 32 <= len(data) and data[at]:
            entry = data[at:at + 32]
            at += 32
            if entry[0] != _FILE:
                continue
            behind = data[at:at + entry[1] * 32]
            parts = [behind[n:n + 32] for n in range(0, len(behind) - 31, 32)]
            stream = next((part for part in parts if part[0] == _STREAM), None)
            if stream is None:
                continue
            name = b"".join(part[2:] for part in parts if part[0] == _NAME)[:stream[3] * 2].decode(
                "utf-16-le", "replace")
            written, begins, its = struct.unpack("<Q4xIQ", stream[8:32])
            flags = struct.unpack_from("<H", entry, 4)[0]
            unseen = hidden or bool(flags & _HIDDEN)
            row = bool(stream[1] & _IN_A_ROW)
            if flags & _FOLDER:
                if begins >= 2:
                    pending.append((prefix + name + "/", begins, its, row, unseen, depth + 1))
                continue
            places = volume.places(begins, min(written, its), row)
            have = sum(length for _, length in places)
            if have < min(written, its):
                problems.append(f"exfat: the cluster chain of {prefix + name!r} ends before its size")
            elif its > written:
                places.append((HOLE, its - written))        # never written
            yield Member(prefix + name, its, places, hidden=unseen)
