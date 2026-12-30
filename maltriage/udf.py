"""
UDF, the file system of DVDs and of the larger ISO images.

An image can hold two trees of files at once, one of ISO 9660 and one of UDF,
and Windows shows the second when it is there. An image of Windows itself is
like that: its ISO 9660 tree has a single text file, which says to use
something that reads UDF. Until v0.7.52 that file was all there was to see of
one here, and of an image made to show one thing to a tool and another to
whoever opens it. Both are read now, and what only one has is said.

After ECMA-167 and the UDF revisions 1.02 to 2.60: plain partitions, those with
a table of spare sectors, and the metadata partition that Windows and most
others use from 2.50 on. Not read, and said to be: the table of a disc that was
written to in sessions.
"""

from __future__ import annotations

import struct
from typing import Iterator

from .disk import _MAX_DEPTH, _MAX_DIRECTORIES, _MAX_DIRECTORY_BYTES, HOLE, Member, Reader, iso_members

_ANCHOR, _PARTITION, _VOLUME, _END = 2, 5, 6, 8
_FILE_SET, _ENTRY, _LONG_ENTRY, _NAME, _MORE = 256, 261, 266, 257, 258
_FOLDER = 4
_UNSEEN, _IS_FOLDER, _DELETED, _PARENT = 1, 2, 4, 8
_MOST_EXTENTS = 100_000


def is_udf(read: Reader) -> bool:
    """Whether an image has UDF, by the marks in front of its first volume."""
    return any(read(32768 + n * step + 1, 5) in (b"NSR02", b"NSR03") for step in (2048, 4096) for n in range(8))


def _tag(block: bytes) -> int:
    """What a block says it is, when its own sum holds."""
    if len(block) < 16 or (sum(block[:16]) - block[4]) & 0xFF != block[4]:
        return -1
    return struct.unpack_from("<H", block)[0]


class _Volume:
    def __init__(self, read: Reader, size: int, problems: list[str]):
        self.read, self.size, self.problems = read, size, problems
        anchor = self._anchor()
        self.partitions: dict[int, tuple[int, int]] = {}
        volume = b""
        # Two copies of one list, and the second is for when the first is gone.
        for at in (16, 24):
            volume = self._descriptors(*struct.unpack_from("<II", anchor, at))
            if volume and self.partitions:
                break
        if not volume or not self.partitions:
            raise ValueError("udf: it does not say where its files are")
        own = struct.unpack_from("<I", volume, 212)[0]
        if own != self.block:
            problems.append(f"udf: blocks of {own} bytes; {self.block} were used, as its first one is")
        #: Each way a file's place can be given: which partition, and where in
        #: it the metadata is when the place is counted from there.
        self.maps: list[tuple[int, list[tuple[int, int]] | None]] = []
        self._read_maps(volume)
        length, block, part = struct.unpack_from("<IIH", volume, 248)
        self.root = self._root(part, block, length & 0x3FFFFFFF)

    def _anchor(self) -> bytes:
        for block in (2048, 512, 4096, 1024):
            last = self.size // block
            for at in (256, last - 257, last - 1, 512):
                if at > 0:
                    data = self.read(at * block, 512)
                    if _tag(data) == _ANCHOR and struct.unpack_from("<I", data, 12)[0] == at:
                        self.block = block
                        return data
        raise ValueError("udf: the block that says where all else is was not found")

    def _descriptors(self, length: int, at: int) -> bytes:
        """The volume's description, with the partitions noted. Of two with one
        number the one written last counts."""
        volume, newest, seen = b"", -1, {}
        for n in range(min(length // self.block, 512)):
            data = self.read((at + n) * self.block, max(self.block, 512))
            kind = _tag(data)
            if kind == _END or len(data) < 512:
                break
            order = struct.unpack_from("<I", data, 16)[0]
            if kind == _PARTITION:
                number, start, size = struct.unpack_from("<H", data, 22)[0], *struct.unpack_from("<II", data, 188)
                if order >= seen.get(number, 0):
                    seen[number] = order
                    self.partitions[number] = start, size
            elif kind == _VOLUME and order > newest:
                volume, newest = data, order
        return volume

    def _read_maps(self, volume: bytes) -> None:
        at, end = 440, min(440 + struct.unpack_from("<I", volume, 264)[0], len(volume))
        while at + 6 <= end and len(self.maps) < 64:
            kind, length = volume[at], volume[at + 1]
            entry = volume[at:at + length]
            if length < 6 or len(entry) < length:
                break
            at += length
            if kind == 1:
                self.maps.append((struct.unpack_from("<H", entry, 4)[0], None))
                continue
            name = entry[5:28]
            number = struct.unpack_from("<H", entry, 38)[0] if length >= 64 else -1
            if name.startswith(b"*UDF Metadata Partition") and length >= 64:
                self.maps.append((number, None))
                main, second = struct.unpack_from("<II", entry, 40)
                for place in (main, second):
                    file = self.entry(len(self.maps) - 1, place, plain=True)
                    if file and file[1]:
                        self.maps[-1] = number, file[1]
                        break
                else:
                    self.problems.append("udf: where its folders are described does not read")
            else:
                if not name.startswith(b"*UDF Sparable Partition"):
                    self.problems.append("udf: it was written in sessions, and their table is not read")
                self.maps.append((number, None))

    def place(self, part: int, block: int, length: int, plain: bool = False) -> list[tuple[int, int]]:
        """Where in the image a stretch of a partition is."""
        if not 0 <= part < len(self.maps):
            return []
        number, metadata = self.maps[part]
        if metadata is None or plain:
            start, blocks = self.partitions.get(number, (0, 0))
            if block >= blocks:
                return []
            return [((start + block) * self.block, min(length, (blocks - block) * self.block))]
        out = []
        at = block * self.block
        for start, size in metadata:
            if at >= size:
                at -= size
                continue
            take = min(length, size - at)
            out.append((HOLE if start == HOLE else start + at, take))
            length -= take
            at = 0
            if not length:
                break
        return out

    def bytes_of(self, places: list[tuple[int, int]], most: int) -> bytes:
        out = b""
        for start, length in places:
            length = min(length, most - len(out))
            if length <= 0:
                break
            out += bytes(length) if start == HOLE else self.read(start, length)
        return out

    def _root(self, part: int, block: int, length: int) -> tuple[int, int]:
        data = self.bytes_of(self.place(part, block, max(length, 512)), max(self.block, 512))
        if _tag(data) != _FILE_SET:
            raise ValueError("udf: its set of files is not where it says")
        _, where, which = struct.unpack_from("<IIH", data, 400)
        return which, where

    def entry(self, part: int, block: int, plain: bool = False
              ) -> tuple[int, list[tuple[int, int]], int] | None:
        """(what kind of file, where its bytes are, how many) for the entry in
        a block."""
        places = self.place(part, block, self.block, plain)
        data = self.bytes_of(places, self.block)
        kind = _tag(data)
        if kind not in (_ENTRY, _LONG_ENTRY) or len(data) < 216:
            return None
        size = struct.unpack_from("<Q", data, 56)[0]
        at = 168 if kind == _ENTRY else 208
        attributes, length = struct.unpack_from("<II", data, at)
        begins = at + 8 + attributes
        how = struct.unpack_from("<H", data, 34)[0] & 7
        if how == 3:            # small enough to be in the entry itself
            return data[27], [(places[0][0] + begins, min(size, length, max(0, len(data) - begins)))], size
        if how not in (0, 1):
            self.problems.append("udf: a file whose places are given in a way that is not read")
            return data[27], [], size
        return data[27], self._extents(data[begins:begins + length], how, part, size, plain), size

    def _extents(self, listed: bytes, how: int, part: int, size: int, plain: bool) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        step, at, left, further = 8 if how == 0 else 16, 0, size, 0
        while at + step <= len(listed) and left > 0 and len(out) < _MOST_EXTENTS:
            length, block = struct.unpack_from("<II", listed, at)
            which = struct.unpack_from("<H", listed, at + 8)[0] if how else part
            kind, length = length >> 30, length & 0x3FFFFFFF
            at += step
            if not length:
                break
            if kind == 3:       # the list goes on elsewhere
                further += 1
                data = self.bytes_of(self.place(which, block, length, plain), max(self.block, 512))
                if _tag(data) != _MORE or further > 4096:
                    break
                listed, at = data[24:24 + struct.unpack_from("<I", data, 20)[0]], 0
                continue
            take = min(length, left)
            # 1 and 2 are places that were never written to.
            found = [(HOLE, take)] if kind else self.place(which, block, take, plain)
            for start, piece in found:
                if out and (start == out[-1][0] == HOLE or start != HOLE != out[-1][0] and sum(out[-1]) == start):
                    out[-1] = (out[-1][0], out[-1][1] + piece)
                else:
                    out.append((start, piece))
            left -= take
        return out


def _text(raw: bytes) -> str:
    """A name, with the size of its letters in front."""
    return raw[1:].decode("utf-16-be" if raw[:1] == b"\x10" else "latin-1", "replace")


def members(read: Reader, size: int, problems: list[str]) -> Iterator[Member]:
    """Every file in the UDF tree."""
    try:
        volume = _Volume(read, size, problems)
    except (ValueError, struct.error) as exc:
        problems.append(str(exc) if str(exc).startswith("udf") else "udf: its description is cut off")
        return
    pending = [("", *volume.root, False, 0)]
    seen: set[tuple[int, int]] = set()
    while pending:
        prefix, part, block, hidden, depth = pending.pop()
        if (part, block) in seen:
            problems.append("udf: a directory appears twice in the tree; it was read once")
            continue
        seen.add((part, block))
        if len(seen) > _MAX_DIRECTORIES or depth > _MAX_DEPTH:
            problems.append(f"udf: more than {_MAX_DIRECTORIES} directories, or nested deeper "
                            f"than {_MAX_DEPTH}; the rest were not read")
            return
        folder = volume.entry(part, block)
        if folder is None or folder[0] != _FOLDER:
            problems.append("udf: a directory is not where the tree says")
            continue
        if folder[2] > _MAX_DIRECTORY_BYTES:
            problems.append(f"udf: a directory of {folder[2]} bytes; the first "
                            f"{_MAX_DIRECTORY_BYTES} were read")
        data = volume.bytes_of(folder[1], _MAX_DIRECTORY_BYTES)
        at = 0
        while at + 38 <= len(data):
            if _tag(data[at:at + 16]) != _NAME:
                problems.append("udf: a malformed directory entry; the rest of the directory was not read")
                break
            flags, letters = data[at + 18], data[at + 19]
            _, where, which = struct.unpack_from("<IIH", data, at + 20)
            begins = at + 38 + struct.unpack_from("<H", data, at + 36)[0]
            name = _text(data[begins:begins + letters])
            at = begins + letters + (-(begins + letters - at) % 4)
            if flags & (_DELETED | _PARENT):
                continue
            unseen = hidden or bool(flags & _UNSEEN)
            if flags & _IS_FOLDER:
                pending.append((prefix + name + "/", which, where, unseen, depth + 1))
                continue
            file = volume.entry(which, where)
            if file is None:
                problems.append(f"udf: {prefix + name!r} is not where the tree says")
                continue
            yield Member(prefix + name, file[2], file[1], hidden=unseen)


def both(read: Reader, size: int, problems: list[str]) -> Iterator[Member]:
    """What Windows shows of an image, and then what only its other tree has."""
    if not is_udf(read) and read(32769, 5) == b"CD001":
        yield from iso_members(read, size, problems)
        return
    shown: set[tuple[int, int]] = set()
    names: set[str] = set()
    for member in members(read, size, problems):
        shown.update(member.extents[:1])
        names.add(member.name.lower())
        yield member
    if read(32769, 5) != b"CD001":
        return
    for member in iso_members(read, size, problems):
        if member.extents[:1] and member.extents[0] in shown or member.name.lower() in names and not member.size:
            continue
        member.unshown = True
        yield member
