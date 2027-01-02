"""
RAR archives, version 2 and later, read without RAR's own library.

Malware is mailed in RAR because mail filters open it less often than ZIP,
and until v0.7.46 this tool did not either. The methods it packs with are in
`rarlz.py` and `ppmd.py`; this module reads what the archive says about its
files and hands each one on, checked against the CRC-32 or BLAKE2sp the
archive has for it.

Four things RAR has that a ZIP does not are read as well, because each has
been used against the person who opens one:

  a comment      in a self-extracting archive it is a script: which file to
                 run when it is unpacked, and whether to ask first
  streams        a file's alternate data streams on NTFS. The name of one
                 could lead out of the folder unpacked to until WinRAR 7.13
                 (CVE-2025-8088), so it is taken as a name like any other
  links          named, never followed
  volumes        an archive cut in parts, read together when the others are
                 beside this one (`volumes.py`). What goes on in one that is not
                 there is read as far as it goes, and that is said

What is encrypted is read when a password came with it (`passwords.py`), and
counted when none did. A header whose checksum does not hold is read
all the same, as WinRAR does, and said.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator

from . import locks, rarlz, zips
from .passwords import Finder

MARK_4 = b"Rar!\x1a\x07\x00"
MARK_5 = b"Rar!\x1a\x07\x01\x00"

_MOST_BLOCKS = 100_000
_MOST_HEADER = 2 << 20
_CHUNK = 1 << 16
_MOST_COMMENT = 1 << 20
#: How large a file may be that is unpacked to see whether a password is right.
_MOST_TRIED = 64 << 20


#: Which of our methods reads what a version of RAR packed.
_VERSIONS = {20: 2, 26: 2, 29: 3, 36: 3}


class Encrypted(ValueError):
    """The names are encrypted too."""


@dataclass
class Lock:
    """What one file is encrypted with."""

    salt: bytes
    start: bytes = b""          # of the chain; RAR 3 makes it with the key
    power: int = 0
    check: bytes = b""          # tells a wrong password
    mixed: bool = False         # its checksums are mixed with the password


@dataclass
class Member:
    name: str
    size: int                       # 0 with `unknown`, when it does not say
    packed: int = 0
    offset: int = 0                 # where its packed data is
    crc: int | None = None
    blake: bytes | None = None
    method: int = 0                 # 0 stored
    version: int = 5                # 2, 3 or 5, 7 for the larger windows, 0 not read
    window: int = 1 << 20
    solid: bool = False             # goes on from the file before
    encrypted: bool = False
    lock: Lock | None = None
    key: tuple[bytes, bytes] | None = None      # and where its chain begins
    sums: bytes | None = None                   # the key of its checksums
    is_directory: bool = False
    link: str | None = None         # what kind of link
    stream: bool = False            # an alternate data stream
    of: str = ""                    # and the file it belongs to
    begins_before: bool = False     # in the volume before
    goes_on: bool = False           # in the volume after
    unknown: bool = False
    #: The archive it is in, when that is a later volume, and where it goes on.
    source: "Archive | None" = None
    more: list[tuple["Archive", int, int]] = field(default_factory=list)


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


def _name_4(raw: bytes, flags: int) -> str:
    """RAR 4 keeps a name in the computer's own characters, and behind a zero
    byte what has to change in it to make it Unicode."""
    plain, zero, coded = raw.partition(b"\0")
    if flags & 0x200 and zero and coded:
        out: list[int] = []
        high, at, left, kinds = coded[0] << 8, 1, 0, 0
        try:
            while at < len(coded):
                if not left:
                    kinds, left, at = coded[at], 4, at + 1
                kind = kinds >> 6
                kinds, left = kinds << 2 & 255, left - 1
                if kind == 3:
                    size = coded[at]
                    at += 1
                    if size & 0x80:
                        add = coded[at]
                        at += 1
                        for _ in range((size & 0x7F) + 2):
                            out.append((plain[len(out)] + add & 255) | high)
                    else:
                        for _ in range(size + 2):
                            out.append(plain[len(out)])
                elif kind == 2:
                    out.append(coded[at] | coded[at + 1] << 8)
                    at += 2
                else:
                    out.append(coded[at] | (high if kind else 0))
                    at += 1
        except IndexError:      # it ends in the middle of one
            pass
        return struct.pack(f"<{len(out)}H", *out).decode("utf-16-le", "replace")
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        return plain.decode("cp437")


class Archive:
    """What a RAR says is in it. `handle` begins at its mark."""

    def __init__(self, handle: Any, finder: Finder | None = None):
        self._handle, self._size = handle, handle.seek(0, 2)
        self._finder = finder
        self._password: str | None = None
        #: What its headers are encrypted with, and the keys made so far.
        self._headers: Lock | None = None
        self._keys: dict[tuple[str, bytes, int], Any] = {}
        self.members: list[Member] = []
        self.comments: list[Member] = []
        self.notes: list[str] = []
        self.volume = False
        #: Which one of the set, from 0, or None when it does not say; whether
        #: another follows, and whether their names are numbered.
        self.number: int | None = None
        self.another = False
        self.missing = False
        self.numbered = True
        self.damaged_headers = 0
        mark = self._read(0, 8)
        self.version = 5 if mark == MARK_5 else 4
        if mark == MARK_5:
            self._walk(8, self._block_5)
        elif mark[:7] == MARK_4:
            self._walk(7, self._block_4)
        else:
            raise ValueError("no RAR mark")

    def _read(self, at: int, size: int) -> bytes:
        if at >= self._size:    # and that can be more than there are places for
            return b""
        self._handle.seek(at)
        return self._handle.read(size)

    def _walk(self, at: int, block: Callable[[int], int]) -> None:
        for _ in range(_MOST_BLOCKS):
            try:
                following = block(at)
            except Encrypted:
                raise
            except (ValueError, struct.error, IndexError) as exc:
                if not self.members:
                    raise
                self.notes.append(f"the headers stop making sense after "
                                  f"{len(self.members)} file(s) ({exc})")
                return
            if not following:
                return
            at = following
        self.notes.append("more blocks than are read")

    # ------------------------------------------------------------- RAR 3, 4

    def _block_4(self, at: int) -> int:
        """Where the next block is, or 0 after the last."""
        block, after = self._locked_4(at) if self._headers else (b"", 0)
        head = block[:7] if self._headers else self._read(at, 7)
        if not head:
            return 0
        crc, kind, flags, size = struct.unpack("<HBHH", head)
        if size < 7:
            raise ValueError("a block that cannot be")
        if not self._headers:
            block, after = self._read(at, size), at + size
        if len(block) < size:
            raise ValueError("a block that is cut short")
        if not 0x72 <= kind <= 0x7B:
            raise ValueError("a kind of block there is not")
        embedded = (kind == 0x73 and flags & 0x02) or (kind == 0x74 and flags & 0x08)
        if not embedded and kind != 0x79 and zlib.crc32(block[2:]) & 0xFFFF != crc:
            self.damaged_headers += 1
        if kind == 0x7B:
            self.another = bool(flags & 1)
            if flags & 8 and size >= 9 + (4 if flags & 2 else 0):
                self.number = struct.unpack_from("<H", block, 11 if flags & 2 else 7)[0]
            return 0
        if kind == 0x73:
            self.volume, self.numbered = bool(flags & 1), bool(flags & 0x10)
            self.number = 0 if flags & 0x100 else None
            if flags & 0x02 and size >= 26:
                # RAR 2 and before had the comment in here, as a block.
                own, unpacked, version, method = struct.unpack_from("<HHBB", block, 18)
                if block[15] == 0x75 and 13 <= own <= size - 13 and method >= 0x30:
                    self.comments.append(Member(
                        "CMT", unpacked, own - 13, at + 26, method=method - 0x30,
                        version=_VERSIONS.get(version, 0)))
            if flags & 0x80:
                self._headers = Lock(b"")
                if self._find(lambda word: self._reads_4(word, at + size)) is None:
                    raise Encrypted("the archive's headers are encrypted")
            return at + size
        extra = 0
        if flags & 0x8000 or kind in (0x74, 0x7A):
            extra = struct.unpack_from("<I", block, 7)[0]
            if kind in (0x74, 0x7A):
                extra = self._file_4(block, kind, flags, after)
        return after + extra

    def _find(self, opens: Callable[[str], bool]) -> str | None:
        self._password = self._finder.find(opens) if self._finder else None
        return self._password

    def _key(self, password: str, lock: Lock) -> tuple[bytes, bytes]:
        """(the key, where the chain begins)"""
        known = (password, lock.salt, lock.power)
        if known not in self._keys:
            if len(self._keys) > 64:
                self._keys.clear()
            self._keys[known] = (locks.rar5_key(*known) if self.version == 5 else
                                 locks.rar3_key(password, lock.salt))
        made = self._keys[known]
        return (made, lock.start) if self.version == 5 else made

    def _locked_4(self, at: int, password: str | None = None) -> tuple[bytes, int]:
        """(an encrypted header, where what is behind it starts). Each has its
        own salt in front."""
        salt, first = self._read(at, 8), self._read(at + 8, 16)
        if self._finder is not None and self._finder.stop():
            raise ValueError("no time left")
        if len(first) < 16:
            return b"", at
        key, start = self._key(password or self._password or "", Lock(salt))
        size = struct.unpack_from("<H", locks.aes.chained(key, start, first), 5)[0]
        whole = size + 15 & ~15
        return locks.aes.chained(key, start, self._read(at + 8, whole))[:size], at + 8 + whole

    def _reads_4(self, password: str, at: int) -> bool:
        block, _ = self._locked_4(at, password)
        return len(block) >= 7 and 0x72 <= block[2] <= 0x7B and \
            zlib.crc32(block[2:]) & 0xFFFF == struct.unpack_from("<H", block)[0]

    def _file_4(self, block: bytes, kind: int, flags: int, data: int) -> int:
        packed, size, system, crc, _, version, method, length, attributes = \
            struct.unpack_from("<IIBIIBBHI", block, 7)
        where = 32
        if flags & 0x100:
            high, higher = struct.unpack_from("<II", block, where)
            unknown = size == higher == 0xFFFFFFFF
            packed, size, where = packed | high << 32, size | higher << 32, where + 8
        else:
            unknown = size == 0xFFFFFFFF
        name = _name_4(block[where:where + length], flags if kind == 0x74 else 0)
        # The directory mark takes the place of the window's size.
        is_directory = flags & 0xE0 == 0xE0 or version < 20 and bool(attributes & 0x10)
        unix = system in (3, 4, 5) and attributes >> 12 & 15
        member = Member(
            name.replace("\\", "/"), 0 if unknown else size, packed, data, crc, unknown=unknown,
            method=method - 0x30, version=_VERSIONS.get(version, 0),
            window=0x10000 << (flags >> 5 & 7), solid=bool(flags & 0x10),
            encrypted=bool(flags & 0x04), is_directory=is_directory or unix == 4,
            lock=Lock(block[where + length:where + length + 8] if flags & 0x400 else b"") if flags & 0x04 else None,
            link="symbolic" if unix == 10 else None,
            begins_before=bool(flags & 0x01), goes_on=bool(flags & 0x02))
        if not 0 <= member.method <= 5:
            raise ValueError("a method there is not")
        if kind == 0x74:
            self.members.append(member)
        elif name == "CMT":
            self.comments.append(member)
        elif name == "STM" and (self.members or member.begins_before):
            # The stream's name is what the header has behind its own.
            own = block[where + length + (8 if flags & 0x400 else 0):]
            wide = own.decode("utf-16-le", "replace").partition("\0")[0]
            self._stream(member, wide)
        return packed

    def _stream(self, member: Member, name: str) -> None:
        of = next((m.name for m in reversed(self.members) if not m.stream), "")
        member.stream, member.name = True, name.removeprefix(":")
        member.of = of
        self.members.append(member)

    # ---------------------------------------------------------------- RAR 5

    def _block_5(self, at: int) -> int:
        block, after = self._locked_5(at) if self._headers else (b"", 0)
        head = block if self._headers else self._read(at, 14)
        if not head:
            return 0
        size, begins = _vint(head, 4)
        if not 2 <= size <= _MOST_HEADER:
            raise ValueError("a block that cannot be")
        if not self._headers:
            block = self._read(at, begins + size)
            after = at + len(block)
        if len(block) < begins + size:
            raise ValueError("a block that is cut short")
        if zlib.crc32(block[4:]) != struct.unpack_from("<I", block)[0]:
            self.damaged_headers += 1
        kind, cursor = _vint(block, begins)
        flags, cursor = _vint(block, cursor)
        extra = packed = 0
        if flags & 1:
            extra, cursor = _vint(block, cursor)
            if extra > size:
                raise ValueError("a block that cannot be")
        if flags & 2:
            packed, cursor = _vint(block, cursor)
        data = after
        if kind == 4:
            self._headers = self._lock_5(block[cursor:], chain=False)
            if self._headers is None or self._find(lambda word: self._reads_5(word, data)) is None:
                raise Encrypted("the archive's headers are encrypted")
            return data
        if kind == 5:
            self.another = bool(_vint(block, cursor)[0] & 1)
            return 0
        if kind == 1:
            about_archive, cursor = _vint(block, cursor)
            self.volume = bool(about_archive & 1)
            self.number = _vint(block, cursor)[0] if about_archive & 2 else 0
        elif kind in (2, 3):
            about = dict(self._records(block, len(block) - extra)) if extra else {}
            self._file_5(block, cursor, kind, flags, packed, data, about)
        return data + packed

    @staticmethod
    def _lock_5(record: bytes, chain: bool = True) -> Lock | None:
        """What a header says about the encryption of a file, or of all headers
        after it."""
        try:
            version, at = _vint(record, 0)
            flags, at = _vint(record, at)
        except ValueError:
            return None
        power, salt = record[at] if at < len(record) else 99, record[at + 1:at + 17]
        at += 17
        start = record[at:at + 16] if chain else b""
        at += 16 if chain else 0
        check = record[at:at + 8] if flags & 1 else b""
        if check and hashlib.sha256(check).digest()[:4] != record[at + 8:at + 12]:
            check = b""             # damaged, and WinRAR goes on without it
        if version or power > locks.MOST_POWER or len(salt) < 16 or chain and len(start) < 16:
            return None
        return Lock(salt, start, power, check, bool(flags & 2) and chain)

    def _locked_5(self, at: int, password: str | None = None) -> tuple[bytes, int]:
        """The same as for RAR 4. Here the chain's beginning is in front."""
        start, first = self._read(at, 16), self._read(at + 16, 16)
        if len(first) < 16 or self._headers is None:
            return b"", at
        key, _ = self._key(password or self._password or "", self._headers)
        size, begins = _vint(locks.aes.chained(key, start, first), 4)
        if not 2 <= size <= _MOST_HEADER:
            raise ValueError("a block that cannot be")
        whole = begins + size + 15 & ~15
        return locks.aes.chained(key, start, self._read(at + 16, whole))[:begins + size], at + 16 + whole

    def _reads_5(self, password: str, at: int) -> bool:
        lock = self._headers
        if lock is None or lock.check and locks.rar5_check(password, lock.salt, lock.power) != lock.check:
            return False
        try:
            block, _ = self._locked_5(at, password)
        except ValueError:
            return False
        return len(block) > 6 and zlib.crc32(block[4:]) == struct.unpack_from("<I", block)[0]

    def unlock(self, stop: Callable[[], bool]) -> bool:
        """Look for the password of the files that are encrypted. RAR 5 has
        something to check one with; before, a file is unpacked, and the
        smallest is taken that does not go on from another."""
        shut = [m for m in self.members if m.encrypted and not m.is_directory]
        if self._finder is None or not any(m.lock for m in shut):
            return False
        for member in sorted((m for m in shut if m.lock and m.packed and not m.begins_before),
                             key=lambda m: (not (m.lock and m.lock.check), m.solid, m.packed))[:3]:
            lock = member.lock
            if lock is None or member.version == 2:
                continue

            def opens(word: str, member: Member = member, lock: Lock = lock) -> bool:
                if lock.check and self.version == 5:
                    return locks.rar5_check(word, lock.salt, lock.power) == lock.check
                if member.solid or member.size > _MOST_TRIED:
                    return False
                self._give(member, word)
                content = next((c for _, c in self.contents(lambda m: m is member, stop)), None)
                try:
                    while content is not None and content.read(_CHUNK):
                        pass
                except (ValueError, EOFError, TimeoutError):
                    return False
                finally:
                    member.key = None
                return content is not None and content.sound is True
            word = self._finder.find(opens)
            if word is not None:
                for one in shut:
                    # A salt of its own for each costs a key for each.
                    if stop():
                        break
                    if one.lock and (not one.lock.check or one.lock.salt == lock.salt
                                     or locks.rar5_check(word, one.lock.salt, one.lock.power) == one.lock.check):
                        self._give(one, word)
                for one in self.comments:
                    if one.lock:
                        self._give(one, word)
                return True
        return False

    def _give(self, member: Member, word: str) -> None:
        if member.lock and member.version != 2:
            self._password = word
            member.key = self._key(word, member.lock)
            if member.lock.mixed:
                known = (word, member.lock.salt, -member.lock.power - 1)
                if known not in self._keys:
                    self._keys[known] = locks.rar5_sums(word, member.lock.salt, member.lock.power)
                member.sums = self._keys[known]

    @staticmethod
    def _records(block: bytes, at: int) -> Iterator[tuple[int, bytes]]:
        try:
            while at < len(block):
                size, at = _vint(block, at)
                kind, where = _vint(block, at)
                yield kind, block[where:at + size]
                at += size
        except ValueError:
            return

    def _file_5(self, block: bytes, at: int, kind: int, flags: int, packed: int, data: int,
                about: dict[int, bytes]) -> None:
        about_file, at = _vint(block, at)
        size, at = _vint(block, at)
        _, at = _vint(block, at)
        at += 4 if about_file & 2 else 0
        crc = None
        if about_file & 4:
            crc, at = struct.unpack_from("<I", block, at)[0], at + 4
        packing, at = _vint(block, at)
        _, at = _vint(block, at)
        length, at = _vint(block, at)
        name = block[at:at + length].decode("utf-8", "replace")
        version = packing & 63
        window = 0x20000 << (packing >> 10 & (31 if version else 15))
        window += window // 32 * (packing >> 15 & 31) if version else 0
        member = Member(
            name, 0 if about_file & 8 else size, packed, data, crc, unknown=bool(about_file & 8),
            method=packing >> 7 & 7, window=window, solid=bool(packing & 64),
            version={0: 5, 1: 5 if packing & 0x100000 else 7}.get(version, 0),
            encrypted=1 in about, is_directory=bool(about_file & 1),
            lock=self._lock_5(about[1]) if 1 in about else None,
            begins_before=bool(flags & 8), goes_on=bool(flags & 16))
        checksum = about.get(2, b"")
        if checksum[:1] == b"\0" and len(checksum) >= 33:
            member.blake = checksum[1:33]
        if 5 in about:
            shape = _vint(about[5], 0)[0]
            member.link = {4: "hard", 5: "copy"}.get(shape, "symbolic")
        if kind == 2:
            self.members.append(member)
        elif name == "CMT":
            self.comments.append(member)
        elif name == "STM" and (self.members or member.begins_before):
            self._stream(member, about.get(7, b"").decode("utf-8", "replace"))

    # ----------------------------------------------------------- the volumes

    def follow(self, find: Callable[[int], Iterable[Any]], stop: Callable[[], bool],
               looks_first: bool) -> int:
        """Read on in the volumes after this one, `find(n)` giving the files the
        nth can be, and return how many there were.

        From the first volume that is all of them. From another it is only as
        far as the last file in it goes, so that in a set scanned part by part
        each file is analysed once."""
        read, last = 0, self
        # RAR says which one is the first since version 3; before, by the name.
        first = self.number == 0 or self.number is None and looks_first and not any(
            m.begins_before for m in self.members)
        while self.volume and not stop():
            open_ = next((m for m in reversed(self.members) if m.goes_on), None)
            if not open_ and not (first and last.another):
                break
            for handle in find(read + 1):
                try:
                    after = Archive(handle, self._finder)
                except (ValueError, struct.error, IndexError, OSError):
                    continue
                if self._takes(after, last, open_):
                    break
            else:
                break
            read, last = read + 1, after
            self.notes += after.notes
            self.damaged_headers += after.damaged_headers
            for member in after.members:
                if member.begins_before:
                    if open_ and (member.name, member.stream) == (open_.name, open_.stream):
                        open_.more.append((after, member.offset, member.packed))
                        open_.packed += member.packed
                        open_.goes_on = member.goes_on
                        # What is said last is about all of it.
                        open_.crc, open_.blake = member.crc, member.blake
                        if open_.lock and member.lock:
                            open_.lock.mixed = member.lock.mixed
                        open_ = None
                elif first:
                    member.source = after
                    self.members.append(member)
        self.missing = any(m.goes_on for m in self.members) or first and last.another
        return read

    def _takes(self, after: "Archive", last: "Archive", open_: Member | None) -> bool:
        """Whether `after` is the volume that comes after `last`."""
        if after.version != self.version or not after.volume:
            return False
        if after.number is not None and after.number != (last.number or 0) + 1 and \
                (after.number == 0 or last.number is not None):
            return False
        going = [m for m in after.members if m.begins_before]
        if not open_:
            return not going
        return any((m.name, m.stream, m.size, m.method) ==
                   (open_.name, open_.stream, open_.size, open_.method) for m in going)

    # ----------------------------------------------------------- the content

    def extents(self, base: int) -> list[tuple[int, int]]:
        """Where the packed data is of what can be read."""
        return [(base + m.offset, base + m.offset + m.packed) for m in self.members
                if m.packed and (m.key or not m.encrypted)]

    def _take(self, member: Member) -> Callable[[], bytes]:
        packed = member.packed - sum(size for _, _, size in member.more)
        rest = [(member.source or self, member.offset, packed), *member.more]
        archive, at, left = rest.pop(0)

        def take() -> bytes:
            nonlocal archive, at, left
            while not left and rest:
                archive, at, left = rest.pop(0)
            piece = archive._read(at, min(left, _CHUNK)) if left else b""
            at, left = at + len(piece), left - len(piece)
            return piece
        if member.key:
            # One chain through all volumes: a block may begin in one and end in
            # the next.
            pieces = locks.chained(*member.key, iter(take, b""))
            return lambda: next(pieces, b"")
        return take

    @staticmethod
    def readable(member: Member) -> bool:
        """Whether there is something of this one here to read."""
        return not (member.encrypted and not member.key or member.is_directory or member.link
                    or member.begins_before or not (member.size or member.unknown))

    def contents(self, wanted: Callable[[Member], bool], stop: Callable[[], bool]
                 ) -> Iterator[tuple[Member, "Content"]]:
        """What is wanted, in the archive's order. In a solid archive what is
        between is unpacked too, since what follows goes on from it."""
        unpackers: dict[int, Any] = {}
        broken: dict[int, Exception] = {}
        chosen = [wanted(m) for m in self.members]
        # The last file each run of solid ones has to be unpacked for.
        needed, need = [False] * len(chosen), dict.fromkeys((0, 2, 3, 5), False)
        for i in range(len(chosen) - 1, -1, -1):
            member = self.members[i]
            if not member.method:
                needed[i] = chosen[i]
                continue
            family = min(member.version, 5)
            needed[i] = chosen[i] or need[family]
            need[family] = needed[i] and member.solid
        for member, take_it, needs in zip(self.members, chosen, needed):
            if not needs or member.is_directory or not (member.packed or take_it):
                continue
            family = min(member.version, 5)
            failed = None
            if member.method:
                if not member.solid:
                    broken.pop(family, None)
                failed = broken.get(family)
                if not failed and not family:
                    failed = rarlz.Unknown("packed by a method older than RAR 2 or newer than RAR 7")
                if not failed and family == 2 and member.unknown:
                    failed = ValueError("a file of RAR 2 without its size")
                if not failed and member.encrypted and not member.key:
                    failed = ValueError("it goes on from a file that is encrypted")
                if not failed and member.begins_before:
                    failed = ValueError("it goes on from a file in another volume")
            pieces: Iterator[bytes] = iter(())
            if failed is None:
                if not member.method:
                    pieces = iter(self._take(member), b"")
                elif family == 2:
                    unpacker = unpackers.setdefault(2, rarlz.Rar2())
                    pieces = unpacker.file(self._take(member), member.window, member.solid, member.size)
                elif family == 3:
                    unpacker = unpackers.setdefault(3, rarlz.Rar3())
                    pieces = unpacker.file(self._take(member), member.window, member.solid)
                else:
                    unpacker = unpackers.setdefault(5, rarlz.Rar5())
                    pieces = unpacker.file(self._take(member), member.window, member.solid,
                                           member.version == 7)
            content = Content(pieces, member, failed, stop)
            if take_it:
                yield member, content
            if member.method:
                content.finish()
                if content.failed:
                    broken[family] = content.failed

    def comment(self, stop: Callable[[], bool]) -> bytes:
        """The archive's comment, and in one that unpacks itself its script."""
        for member in self.comments:
            if member.encrypted and not member.key or not member.packed:
                continue
            pieces = iter(self._take(member), b"")
            if member.method:
                if not member.version:
                    continue
                if member.version == 2:
                    pieces = rarlz.Rar2().file(self._take(member), member.window, False, member.size)
                else:
                    fresh = rarlz.Rar3() if member.version == 3 else rarlz.Rar5()
                    pieces = fresh.file(self._take(member), member.window, False)
            try:
                return io.BufferedReader(Content(pieces, member, None, stop)).read(_MOST_COMMENT)
            except (ValueError, EOFError):
                continue
        return b""


class _Blake2sp:
    """BLAKE2sp: eight BLAKE2s side by side, 64 bytes to each in turn, and
    one more over what they give."""

    def __init__(self) -> None:
        self._leaves = [hashlib.blake2s(fanout=8, depth=2, inner_size=32, node_offset=i,
                                        last_node=i == 7) for i in range(8)]
        self._held = bytearray()

    def update(self, data: bytes) -> None:
        self._held += data
        whole = len(self._held) & ~511
        if whole:
            self._give(memoryview(self._held)[:whole].tobytes())
            del self._held[:whole]

    def _give(self, data: bytes) -> None:
        for i, leaf in enumerate(self._leaves):
            leaf.update(b"".join([data[at:at + 64] for at in range(i * 64, len(data), 512)]))

    def digest(self) -> bytes:
        self._give(bytes(self._held))
        root = hashlib.blake2s(fanout=8, depth=2, inner_size=32, node_depth=1, last_node=True)
        for leaf in self._leaves:
            root.update(leaf.digest())
        return root.digest()


class Content(io.RawIOBase):
    """One file's bytes, checked against the checksum the archive has."""

    def __init__(self, pieces: Iterator[bytes], member: Member, failed: Exception | None,
                 stop: Callable[[], bool]):
        self._pieces, self._member, self.failed = pieces, member, failed
        self._left = -1 if member.unknown else member.size
        self._held = b""
        self._stop = stop
        self._crc = 0
        self._blake = _Blake2sp() if member.blake else None
        self.sound: bool | None = None

    def readable(self) -> bool:
        return True

    def _next(self) -> bytes:
        """The next piece, b"" at the end."""
        if self.failed is not None:
            raise zips.kept(self.failed)
        while self._left:
            if self._stop():
                raise self._fails(TimeoutError("no time left"))
            try:
                piece = next(self._pieces, None)
            except (IndexError, OverflowError):
                raise self._fails(rarlz.Broken("packed data that cannot be")) from None
            except Exception as exc:
                raise self._fails(exc) from None
            if piece is None:
                if self._left > 0:
                    raise self._fails(EOFError("the data stops before its own end"))
                self._left = 0
            elif piece:
                if self._left > 0:
                    piece = piece[:self._left]
                    self._left -= len(piece)
                self._crc = zlib.crc32(piece, self._crc)
                if self._blake:
                    self._blake.update(piece)
            if not self._left and not self._member.goes_on:
                sums = self._member.sums
                if self._blake:
                    made = self._blake.digest()
                    self.sound = (hmac.new(sums, made, "sha256").digest() if sums else made) == self._member.blake
                elif self._member.crc is not None:
                    self.sound = (locks.mixed_crc(sums, self._crc) if sums else self._crc) == self._member.crc
            if piece:
                return piece
        return b""

    def _fails(self, exc: Exception) -> Exception:
        if self._member.goes_on and isinstance(exc, (ValueError, EOFError)):
            exc = EOFError("the rest is in another volume")
        self.failed = zips.kept(exc)
        return exc

    def readinto(self, buffer: Any) -> int:
        if not self._held:
            self._held = self._next()
        out = self._held[:len(buffer)]
        self._held = self._held[len(out):]
        buffer[:len(out)] = out
        return len(out)

    def finish(self) -> None:
        """Unpack what was not read: the next file goes on from it, and from
        what a method does after the last byte."""
        self._held = b""
        try:
            while self.failed is None and self._next():
                pass
            if self.failed is None:
                for _ in self._pieces:
                    if self._stop():
                        self.failed = TimeoutError("no time left")
                        return
        except Exception:
            # One in the file is kept in `failed`, for the file after this one.
            # Behind its last byte nothing is lost, and RAR goes on as well.
            pass


#: What a self-extracting archive's script can say, as its comment.
_SCRIPT = re.compile(r"(?im)^[ \t]*(Setup|Presetup|Silent|Overwrite|Path|Delete|Shortcut|"
                     r"TempMode|Title|SetupCode|Update|SavePath|License|Text)[ \t]*(?:=(.*))?$")


def script(comment: bytes) -> dict[str, list[str]]:
    """The commands in a comment, when it is a script."""
    if comment[:2] == b"\xff\xfe":
        text = comment.decode("utf-16-le", "replace")
    elif comment[1:2] == b"\0" and comment[3:4] == b"\0":
        text = comment.decode("utf-16-le", "replace")
    else:
        try:
            text = comment.decode("utf-8")
        except UnicodeDecodeError:
            text = comment.decode("cp1252", "replace")
    out: dict[str, list[str]] = {}
    for command, value in _SCRIPT.findall(text.replace("\r", "\n").rstrip("\0")):
        out.setdefault(command.lower(), []).append(value.strip())
    return out
