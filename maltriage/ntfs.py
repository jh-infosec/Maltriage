"""
NTFS, the file system Windows itself is on and most virtual disks have.

Everything on an NTFS volume is in one table, the MFT: a record of a kilobyte
for each file and folder, with its names, its flags and either its bytes or
where on the volume they are. The table is read from one end to the other
rather than by way of the folders, so a file that a folder does not list is
found all the same. What was deleted is passed over.

Read besides the plain case: a file whose record does not hold all there is to
say of it and names others that do; files that NTFS packs (LZNT1); files that
Windows packs for itself (`compact /exe`), which are an ordinary file to
whoever opens them; and named streams, which nothing shows and which can hold
a program like any other file.

Not read, and said to be: files encrypted by Windows (EFS), whose key is not
on the volume, and the journal of a volume that was not closed.

As everywhere here, nothing the volume says is believed: each number is checked
against the volume, and each list has an end.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from typing import Iterator

from . import wof
from .disk import HOLE, Member, Reader

_MOST_RECORDS = 200_000
_MOST_RUNS = 100_000
_MOST_LIST = 1 << 20
_MOST_DEPTH = 64
_IN_USE, _FOLDER = 1, 2
_NAME, _LIST, _DATA, _REPARSE, _STANDARD = 0x30, 0x20, 0x80, 0xC0, 0x10
_ROOT, _EXTEND, _FIRST_FREE = 5, 11, 24
_HIDDEN = 2
#: What a reparse point has for a file that Windows packed for itself.
_WOF = 0x80000017
_WOF_STREAM = "WofCompressedData"
#: Streams that Windows and well known programs put on ordinary files.
_ORDINARY = frozenset(("zone.identifier", "smartscreen", "encryptable", "favicon", "afp_afpinfo", "afp_resource"))


@dataclass
class _Attribute:
    kind: int
    name: str
    flags: int = 0
    #: What it holds, when that is in the record, and where in the record.
    content: bytes | None = None
    at: int = 0
    #: Otherwise where it is: (first cluster or `HOLE`, how many).
    first: int = 0
    runs: list[tuple[int, int]] = field(default_factory=list)
    size: int = 0
    #: How much of it was ever written. The rest reads as zeros.
    written: int = 0
    unit: int = 0


def _runs(data: bytes) -> list[tuple[int, int]]:
    """Pairs of a length and a step from the place before, each as long as a
    half of the byte in front of them says."""
    out: list[tuple[int, int]] = []
    at = place = 0
    while at < len(data) and data[at] and len(out) < _MOST_RUNS:
        long, wide = data[at] & 15, data[at] >> 4
        at += 1
        if not 1 <= long <= 8 or wide > 8 or at + long + wide > len(data):
            break
        length = int.from_bytes(data[at:at + long], "little")
        at += long
        if wide:
            place += int.from_bytes(data[at:at + wide], "little", signed=True)
        at += wide
        if place < 0 or not length:
            break
        out.append((place if wide else HOLE, length))
    return out


class _Volume:
    def __init__(self, read: Reader, size: int, problems: list[str]):
        self.read, self.size, self.problems = read, size, problems
        boot = read(0, 512)
        if len(boot) < 512 or boot[3:11] != b"NTFS    ":
            raise ValueError("ntfs: the boot sector is not one of NTFS")
        sector, each = struct.unpack_from("<HB", boot, 11)
        # Large clusters are written as a power of two, from the top down.
        self.cluster = sector * (each if each <= 128 else 1 << min(256 - each, 16))
        mft, = struct.unpack_from("<Q", boot, 48)
        clusters = struct.unpack_from("<b", boot, 64)[0]
        self.record_size = clusters * self.cluster if clusters > 0 else 1 << min(-clusters, 16)
        if sector not in (256, 512, 1024, 2048, 4096) or not self.cluster or self.cluster > 2 << 20 \
                or not 512 <= self.record_size <= 65536 or self.record_size % 512:
            raise ValueError("ntfs: the boot sector's numbers cannot be")
        self.table: list[tuple[int, int]] = [(mft, -(-self.record_size * 16 // self.cluster))]
        self.places = self._table_places()
        table = next((a for a in self.attributes(0) if a.kind == _DATA and not a.name), None)
        if table is None or not table.runs:
            raise ValueError("ntfs: its table is not where the boot sector says")
        self.table = table.runs
        self.places = self._table_places()
        # A table in many pieces names the last of them in records of its own,
        # which are in the first ones.
        whole = self.gathered(0)
        data = whole.get("")
        if data is not None and data.runs:
            self.table = data.runs
            self.places = self._table_places()
        self.count = sum(length for _, length in self.places) // self.record_size

    def _table_places(self) -> list[tuple[int, int]]:
        return [(first * self.cluster, length * self.cluster) for first, length in self.table
                if first != HOLE]

    def record(self, number: int) -> bytes:
        """A record with the ends of its sectors put back, or nothing."""
        at, left, out = number * self.record_size, self.record_size, b""
        for start, length in self.places:
            if at < length:
                take = min(left, length - at)
                out += self.read(start + at, take)
                left -= take
                at = 0
                if not left:
                    break
            else:
                at -= length
        if len(out) < self.record_size or out[:4] != b"FILE":
            return b""
        # The last two bytes of each sector are kept elsewhere, with a number
        # in their place that shows whether all of them were written.
        first, count = struct.unpack_from("<HH", out, 4)
        if first + count * 2 > len(out) or count < 2:
            return b""
        fixed = bytearray(out)
        for n in range(1, min(count, len(out) // 512 + 1)):
            if out[n * 512 - 2:n * 512] != out[first:first + 2]:
                return b""
            fixed[n * 512 - 2:n * 512] = out[first + n * 2:first + n * 2 + 2]
        return bytes(fixed)

    def parse(self, record: bytes) -> list[_Attribute]:
        out = []
        at = struct.unpack_from("<H", record, 20)[0] if record else 0
        while record and at + 24 <= len(record) and len(out) < 4096:
            kind, length, apart, letters, name_at, flags = struct.unpack_from("<IIBBHH", record, at)
            if kind == 0xFFFFFFFF or length < 24 or at + length > len(record):
                break
            body = record[at:at + length]
            found = _Attribute(kind, body[name_at:name_at + letters * 2].decode("utf-16-le", "replace"), flags)
            if apart:
                if length >= 64:
                    found.first, = struct.unpack_from("<Q", body, 16)
                    runs_at, unit = struct.unpack_from("<HH", body, 32)
                    found.size, found.written = struct.unpack_from("<QQ", body, 48)
                    found.unit = 1 << unit if unit <= 16 else 0
                    found.runs = _runs(body[runs_at:])
                    out.append(found)
            else:
                size, begins = struct.unpack_from("<IH", body, 16)
                found.content = body[begins:begins + size]
                found.at, found.size = at + begins, size
                out.append(found)
            at += length
        return out

    def attributes(self, number: int) -> list[_Attribute]:
        return self.parse(self.record(number))

    def all_of(self, number: int, own: list[_Attribute] | None = None) -> list[tuple[int, _Attribute]]:
        """(which record it is in, the attribute) for all of a file, those in
        other records too."""
        own = self.attributes(number) if own is None else own
        out = [(number, attribute) for attribute in own]
        listed = next((a for a in own if a.kind == _LIST), None)
        if listed is None:
            return out
        body = listed.content if listed.content is not None else self._bytes(listed, _MOST_LIST)
        others: dict[int, None] = {}
        at = 0
        while at + 26 <= len(body) and len(others) < 4096:
            length = struct.unpack_from("<H", body, at + 4)[0]
            if length < 26:
                break
            other = struct.unpack_from("<Q", body, at + 16)[0] & 0xFFFFFFFFFFFF
            if other != number:
                others[other] = None
            at += length
        for other in others:
            record = self.record(other)
            # One that is this file's, and not of another that it names.
            if record and struct.unpack_from("<Q", record, 32)[0] & 0xFFFFFFFFFFFF == number:
                out += [(other, attribute) for attribute in self.parse(record)]
        return out

    def _bytes(self, attribute: _Attribute, most: int) -> bytes:
        return b"".join(self.read(start, length) for start, length in
                        self.extents(attribute, min(attribute.size, most)) if start != HOLE)

    def gathered(self, number: int, own: list[_Attribute] | None = None) -> dict[str, _Attribute]:
        """What a file holds, by the name of each stream: the pieces of one put
        together in their order."""
        pieces: dict[str, list[_Attribute]] = {}
        for where, attribute in self.all_of(number, own):
            if attribute.kind == _DATA:
                if attribute.content is not None:
                    attribute.at += self.record_start(where)
                pieces.setdefault(attribute.name, []).append(attribute)
        out = {}
        for name, found in pieces.items():
            found.sort(key=lambda a: a.first)
            whole = found[0]
            have = sum(length for _, length in whole.runs)
            for piece in found[1:]:
                if piece.content is None and piece.first == have and len(whole.runs) < _MOST_RUNS:
                    whole.runs += piece.runs
                    have += sum(length for _, length in piece.runs)
            out[name] = whole
        return out

    def record_start(self, number: int) -> int:
        at = number * self.record_size
        for start, length in self.places:
            if at < length:
                return start + at
            at -= length
        return HOLE

    def extents(self, attribute: _Attribute, size: int) -> list[tuple[int, int]]:
        """Where on the volume the first `size` bytes are."""
        out: list[tuple[int, int]] = []
        left, written = size, min(size, attribute.written)
        for first, length in attribute.runs:
            if left <= 0:
                break
            take = min(length * self.cluster, left)
            real = 0 if first == HOLE else min(take, written)
            if real:
                out.append((first * self.cluster, real))
            if take > real:
                out.append((HOLE, take - real))
            written -= min(take, written)
            left -= take
        return out


class _Lznt1:
    """A file that NTFS packed: units of 16 clusters, each kept as it is when
    all of them are there, or packed into as many as there are."""

    def __init__(self, read: Reader, volume: _Volume, attribute: _Attribute):
        self._read, self._volume = read, volume
        self._left, self._written = attribute.size, attribute.written
        self._clusters = attribute.unit or 16
        self._runs = iter(attribute.runs)
        self._run = (HOLE, 0)
        self._made = b""

    def _unit(self) -> bytes:
        need, there = self._clusters, b""
        size = need * self._volume.cluster
        while need:
            first, length = self._run
            if not length:
                following = next(self._runs, None)
                if following is None:
                    break
                self._run = following
                continue
            take = min(length, need)
            if first != HOLE:
                there += self._read(first * self._volume.cluster, take * self._volume.cluster)
            self._run = (first if first == HOLE else first + take, length - take)
            need -= take
        if len(there) >= size or not there:
            return there.ljust(size, b"\0")
        return unpacked(there, size).ljust(size, b"\0")

    def read(self, size: int = -1) -> bytes:
        out = bytearray()
        while self._left > 0 and (size < 0 or len(out) < size):
            if not self._made:
                made = self._unit()
                if self._written < len(made):
                    made = made[:max(self._written, 0)].ljust(len(made), b"\0")
                self._written -= len(made)
                self._made = made[:self._left]
            piece = self._made if size < 0 else self._made[:size - len(out)]
            self._made = self._made[len(piece):]
            self._left -= len(piece)
            out += piece
        return bytes(out)

    def close(self) -> None:
        """Nothing is held open."""

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def unpacked(data: bytes, most: int) -> bytes:
    """LZNT1: chunks of 4 KiB, each a mix of bytes and of copies of what came
    before in it. One that breaks off ends where it does."""
    out = bytearray()
    at = 0
    while at + 2 <= len(data) and len(out) < most:
        head, = struct.unpack_from("<H", data, at)
        if not head:
            break
        at += 2
        end = min(at + (head & 0xFFF) + 1, len(data))
        if not head & 0x8000:
            out += data[at:end]
            at = end
            continue
        start = len(out)
        while at < end and len(out) - start < 4096:
            kinds = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not kinds >> bit & 1:
                    out.append(data[at])
                    at += 1
                    continue
                if at + 2 > end:
                    at = end
                    break
                pair, = struct.unpack_from("<H", data, at)
                at += 2
                # The further into the chunk, the more bits say how far back.
                done = len(out) - start
                far = max(4, (done - 1).bit_length()) if done else 4
                back, length = (pair >> 16 - far) + 1, (pair & (1 << 16 - far) - 1) + 3
                if back > done:
                    return bytes(out)
                length = min(length, 4096 - done)
                piece = out[len(out) - back:len(out) - back + length]
                out += (piece * (length // back + 1))[:length]
        # A chunk is 4 KiB, whatever it says, when another follows.
        del out[start + 4096:]
        if at + 2 <= len(data) and data[at:at + 2] != b"\0\0":
            out += bytes(start + 4096 - len(out))
        at = end
    return bytes(out[:most])


def _names(attributes: list[tuple[int, _Attribute]]) -> tuple[int, str, int]:
    """(its folder's record, its name, its flags), by the name Windows shows."""
    best = None
    for _, attribute in attributes:
        body = attribute.content
        if attribute.kind != _NAME or body is None or len(body) < 66:
            continue
        folder = struct.unpack_from("<Q", body, 0)[0] & 0xFFFFFFFFFFFF
        flags = struct.unpack_from("<I", body, 56)[0]
        text = body[66:66 + body[64] * 2].decode("utf-16-le", "replace")
        # 2 is the short name that some files have besides their own.
        if best is None or (best[0] == 2 != body[65]):
            best = body[65], folder, text, flags
    return (best[1], best[2], best[3]) if best else (_ROOT, "", 0)


def members(read: Reader, size: int, problems: list[str]) -> Iterator[Member]:
    """Every file on the volume and every named stream of one."""
    try:
        volume = _Volume(read, size, problems)
    except (ValueError, struct.error) as exc:
        problems.append(str(exc) if str(exc).startswith("ntfs") else "ntfs: its first record does not read")
        return
    if volume.count > _MOST_RECORDS:
        problems.append(f"ntfs: a table of {volume.count} records; the first {_MOST_RECORDS} were read")
    folders: dict[int, tuple[int, str, bool]] = {}
    files: list[tuple[int, int, str, bool]] = []
    broken = 0
    for number in range(min(volume.count, _MOST_RECORDS)):
        record = volume.record(number)
        if not record:
            continue
        flags = struct.unpack_from("<H", record, 22)[0]
        if not flags & _IN_USE or struct.unpack_from("<Q", record, 32)[0]:
            continue            # deleted, or more of another file's
        try:
            attributes = volume.all_of(number, volume.parse(record))
            folder, name, seen = _names(attributes)
            for _, attribute in attributes:
                if attribute.kind == _STANDARD and attribute.content and len(attribute.content) >= 36:
                    seen |= struct.unpack_from("<I", attribute.content, 32)[0]
        except (struct.error, ValueError):
            broken += 1
            continue
        if flags & _FOLDER:
            folders[number] = folder, name, bool(seen & _HIDDEN)
        if not (number < _FIRST_FREE and (name.startswith("$") or not name)) and number != _ROOT:
            files.append((number, folder, name, bool(seen & _HIDDEN)))
    paths: dict[int, tuple[str, bool, bool]] = {_ROOT: ("", False, False)}

    def path_of(number: int) -> tuple[str, bool, bool]:
        """(the path of a folder, whether it or one above it is hidden,
        whether it is one of the volume's own)."""
        line = []
        while number not in paths and number in folders and number not in line and len(line) < _MOST_DEPTH:
            line.append(number)
            number = folders[number][0]
        # One that leads nowhere is not shown by Windows, and is read.
        path, hidden, own = paths.get(number, ("", False, False))
        for number in reversed(line):
            _, name, is_hidden = folders[number]
            path, hidden = f"{path}{name or number}/", hidden or is_hidden
            own = own or number == _EXTEND
            paths[number] = path, hidden, own
        return path, hidden, own
    for number, folder, name, hidden in files:
        where, above, own = path_of(folder)
        if own:
            continue
        name = where + (name or f"file {number}")
        try:
            yield from _streams(volume, number, name, hidden or above, number in folders, problems)
        except (struct.error, ValueError):
            broken += 1
    if broken:
        problems.append(f"ntfs: {broken} record(s) do not read")


def _streams(volume: _Volume, number: int, name: str, hidden: bool, is_folder: bool,
             problems: list[str]) -> Iterator[Member]:
    own = volume.attributes(number)
    streams = volume.gathered(number, own)
    packed = _packed_by_windows(volume, number, own, streams)
    for stream, data in streams.items():
        if stream == _WOF_STREAM and packed is not None:
            continue
        member = Member(f"{name}:{stream}" if stream else name, data.size, of=name if stream else "",
                        hidden=hidden or bool(stream) and stream.lower() not in _ORDINARY)
        if not stream and packed is not None:
            method, content = packed
            held = content.content
            if held is not None:        # short enough to be in the record
                member.unpack = lambda _, held=held, method=method, size=data.size: wof.File(
                    lambda at, length: held[at:at + length], [(0, len(held))], method, size)
            else:
                member.unpack = lambda read, content=content, method=method, size=data.size: wof.File(
                    read, volume.extents(content, content.size), method, size)
        elif data.flags & 0x4000:
            member.encrypted = True
        elif data.content is not None:
            # Not read from there, for the ends of sectors in a record are not
            # what they stand for.
            member.extents = [(data.at, len(data.content))]
            member.unpack = lambda _, content=data.content: io.BytesIO(content)
        elif data.flags & 0xFF:
            member.unpack = lambda read, data=data: _Lznt1(read, volume, data)
        else:
            member.extents = volume.extents(data, data.size)
        yield member


def _packed_by_windows(volume: _Volume, number: int, own: list[_Attribute], streams: dict[str, _Attribute]
                       ) -> tuple[int, _Attribute] | None:
    """(the method, the stream it is in) of a file packed by `compact /exe`."""
    content = streams.get(_WOF_STREAM)
    if content is None or "" not in streams:
        return None
    for _, attribute in volume.all_of(number, own):
        body = attribute.content
        if attribute.kind == _REPARSE and body is not None and len(body) >= 24 \
                and struct.unpack_from("<I", body)[0] == _WOF:
            # Behind the size: a version, the provider (2: in the file itself),
            # a version of that, and the method.
            provider, _, method = struct.unpack_from("<III", body, 12)
            if provider == 2 and method in wof.METHODS:
                return method, content
    return None
