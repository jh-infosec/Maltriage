"""
A ZIP read the way a program that means to extract it would, not the way one
that means to reject it would.

`zipfile` stops at the first thing that does not hold: a checksum, a name
spelled one way in the directory and another beside the data, a method it
does not know. That is right for a library and wrong here. Until v0.7.35 one
damaged byte in any member left the whole archive unopened and the report at
`info`, beside a dropper that 7-Zip extracts without complaint.

So the directory says what to look for, and the data says what is there:

  - each member is read by the header beside its own data, and one that does
    not read costs only itself;
  - a size and a checksum are checked, and what does not match is analysed
    all the same and counted;
  - files the directory does not list are looked for in the bytes it does
    not account for. Two ZIPs joined together are one file whose directory
    lists the second's members; which ones a person sees depends on what
    they open it with.

Memory is bounded whatever a member asks for: `zipfile` gives LZMA the
dictionary the member names, and 145 bytes could name 4 GiB.
"""

from __future__ import annotations

import bz2
import io
import lzma
import struct
import zipfile
import zlib
from dataclasses import dataclass
from typing import Any, Iterator

from . import inflate64, locks
from .passwords import Finder

try:        # Python 3.14
    from compression import zstd as _zstd
except ImportError:
    _zstd = None

_LOCAL = b"PK\x03\x04"
_HEADER = struct.Struct("<4s5H3I2H")
_STORED, _DEFLATED, _DEFLATED64, _BZIP2, _LZMA, _ZSTD = 0, 8, 9, 12, 14, 93
#: Methods a header may name and still be taken for one.
_METHODS = {0, 1, 6, 8, 9, 10, 12, 14, 93, 95, 98, 99}
_BLOCK = 1 << 20
_PIECE = 16384
_FIRST = 64
#: Bytes outside every listed member that are searched for more.
_MAX_SEARCHED = 256 << 20
#: How many marks of a header there are looked at.
_MAX_TRIED = 65536
_UNKNOWN = 0xFFFFFFFF
#: What an xz file may make its decompressor use.
_MOST_MEMORY = 256 << 20


@dataclass
class Member:
    name: str
    offset: int                 # of the header beside its data
    stored: int | None          # `None` when only the data says
    size: int | None
    method: int
    encrypted: bool
    crc: int | None
    listed: bool = True
    #: What its first cipher has to check a password with.
    check: int = 0

    @property
    def is_directory(self) -> bool:
        return self.name.endswith("/")


class _Deflate:
    """`zlib`'s decompressor with the interface `bz2` and `lzma` have."""

    def __init__(self) -> None:
        self._inner = zlib.decompressobj(-15)

    @property
    def eof(self) -> bool:
        return self._inner.eof

    @property
    def needs_input(self) -> bool:
        return not self._inner.unconsumed_tail

    @property
    def unused_data(self) -> bytes:
        return self._inner.unused_data

    def decompress(self, data: bytes, most: int) -> bytes:
        return self._inner.decompress(self._inner.unconsumed_tail + data, most)


class Content(io.RawIOBase):
    """One member's bytes. A read returns no more than it was asked for, and
    what was read is checked against what the archive says it should be."""

    def __init__(self, handle, start: int, end: int, member: Member, most: int):
        self._handle, self._at, self._end = handle, start, end
        self._member, self._most = member, max(4096, most + 1)
        self._read, self._crc = 0, 0
        #: Whether the end was reached and the size and checksum both hold.
        self.sound: bool | None = None
        method = member.method
        if method == _STORED:
            self._decoder = None
        elif method == _DEFLATED:
            self._decoder = _Deflate()
        elif method == _DEFLATED64:
            # Taken in whole: this one is written in Python, and is given up
            # to a limit of its own.
            self._decoder = inflate64.Decompressor()
            while self._at < min(end, start + 2 * inflate64.MOST) and (data := self._raw(_BLOCK)):
                self._decoder.decompress(data, 0)
            self._decoder.needs_input = False
        elif method == _BZIP2:
            self._decoder = bz2.BZ2Decompressor()
        elif method == _LZMA:
            self._decoder = self._lzma()
        elif method == _ZSTD and _zstd is not None:
            self._decoder = _zstd.ZstdDecompressor()
        else:
            raise ValueError(f"compression method {method} is not one this reader knows")

    def readable(self) -> bool:
        return True

    def _raw(self, size: int) -> bytes:
        size = min(size, self._end - self._at)
        if size <= 0:
            return b""
        self._handle.seek(self._at)
        data = self._handle.read(size)
        self._at += len(data)
        return data

    def _lzma(self):
        """The decoder a member's own header describes: a version, the
        length of the properties, then those: a byte packing three numbers,
        and the dictionary's size, which is held to what will be read, since
        nothing can refer further back than that."""
        head = self._raw(4)
        properties = self._raw(struct.unpack_from("<H", head, 2)[0]) if len(head) == 4 else b""
        if len(properties) < 5 or properties[0] >= 225:
            raise ValueError("an LZMA header that does not read")
        packed, dictionary = struct.unpack_from("<BI", properties)
        return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{
            "id": lzma.FILTER_LZMA1, "lc": packed % 9, "lp": packed // 9 % 5,
            "pb": packed // 45, "dict_size": min(max(dictionary, 4096), self._most)}])

    def readinto(self, buffer) -> int:
        want, out = len(buffer), b""
        if self._decoder is None:
            out = self._raw(want)
        else:
            while want and not self._decoder.eof:
                data = self._raw(_PIECE) if self._decoder.needs_input else b""
                if not data and self._decoder.needs_input:
                    raise EOFError("the data stops before its own end")
                out = self._decoder.decompress(data, want)
                if out:
                    break
        if out:
            buffer[:len(out)] = out
            self._read += len(out)
            self._crc = zlib.crc32(out, self._crc)
        elif want and self.sound is None:
            self.sound = (self._member.size in (None, self._read)
                          and self._member.crc in (None, self._crc))
        return len(out)


class Gunzip(io.RawIOBase):
    """A gzip file's bytes, every stream joined to it included. `gzip` gives
    up what it has already decompressed when the checksum after it does not
    hold, or when anything else follows; here that is noted and kept."""

    def __init__(self, handle):
        self._handle = handle
        self._held, self._from = b"", 0
        self._decoder: _Deflate | None = None
        self._crc, self._read, self._streams, self._over = 0, 0, 0, False
        self.sound: bool | None = None

    def readable(self) -> bool:
        return True

    def _take(self, size: int) -> bytes:
        while len(self._held) - self._from < size:
            more = self._handle.read(_PIECE)
            if not more:
                break
            self._held, self._from = self._held[self._from:] + more, 0
        out = self._held[self._from:self._from + size]
        self._from += len(out)
        return out

    def _skip_text(self) -> None:
        for _ in range(65536):
            if self._take(1) in (b"", b"\x00"):
                return
        raise ValueError("a gzip header with no end")

    def _begin(self) -> bool:
        """Past the header of the next stream. Whether there is one."""
        head = self._take(10)
        if head[:3] != b"\x1f\x8b\x08" or len(head) < 10:
            if not self._streams:
                raise ValueError("a gzip header that does not read")
            if head.strip(b"\x00"):
                self.sound = False
            return False
        flags = head[3]
        if flags & 4:
            extra = self._take(2)
            self._take(int.from_bytes(extra, "little"))
        for flag in (8, 16):
            if flags & flag:
                self._skip_text()
        if flags & 2:
            self._take(2)
        self._decoder, self._crc, self._read, self._fed = _Deflate(), 0, 0, False
        self._streams += 1
        return True

    def readinto(self, buffer) -> int:
        want = len(buffer)
        while want and not self._over:
            if self._decoder is None and not self._begin():
                self._over = True
                break
            data = b""
            if self._decoder.needs_input:
                # A small piece first: a file of nothing but empty streams
                # would otherwise hand all that is held to each.
                data = self._take(_FIRST if not self._fed else _PIECE)
                self._fed = True
            if data:
                pass
            elif self._decoder.needs_input:
                raise EOFError("the data stops before its own end")
            out = self._decoder.decompress(data, want)
            self._crc = zlib.crc32(out, self._crc)
            self._read += len(out)
            if self._decoder.eof:
                self._from -= len(self._decoder.unused_data)
                if self._take(8) != struct.pack("<II", self._crc, self._read & 0xFFFFFFFF):
                    self.sound = False
                self._decoder = None
            if out:
                buffer[:len(out)] = out
                return len(out)
        return 0

    def close(self) -> None:
        self._handle.close()
        super().close()


class Unpacked(io.RawIOBase):
    """An xz, bzip2 or Zstandard file's bytes, every stream joined to it
    included. What was read before any damage is kept."""

    def __init__(self, handle, kind: str):
        if kind == "zstd" and _zstd is None:
            raise ValueError("Zstandard needs Python 3.14")
        self._handle, self._kind = handle, kind
        self._decoder: Any = None
        self._held, self._streams, self._over = b"", 0, False
        self.sound: bool | None = None

    def readable(self) -> bool:
        return True

    def _begin(self) -> None:
        self._decoder = (lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=_MOST_MEMORY)
                         if self._kind == "xz" else bz2.BZ2Decompressor()
                         if self._kind == "bzip2" else _zstd.ZstdDecompressor())
        self._streams += 1

    def readinto(self, buffer) -> int:
        want = len(buffer)
        while want and not self._over:
            if self._decoder is None:
                self._held = (self._held or self._handle.read(_PIECE)).lstrip(b"\x00")
                if not self._held:
                    self._over = True
                    break
                self._begin()
            data, self._held = self._held, b""
            if not data and self._decoder.needs_input:
                data = self._handle.read(_PIECE)
                if not data:
                    raise EOFError("the data stops before its own end")
            try:
                out = self._decoder.decompress(data, want)
            except Exception:
                if self._streams > 1:
                    # Something else after the last stream, not damage in it.
                    self.sound, self._over = False, True
                    break
                raise
            if self._decoder.eof:
                self._held, self._decoder = self._decoder.unused_data, None
            if out:
                buffer[:len(out)] = out
                return len(out)
        return 0

    def close(self) -> None:
        self._handle.close()
        super().close()


class Archive:
    """`handle` is an open file, or a file object over a ZIP inside one, or over
    the parts of one that was cut, with where each of them begins in `disks`."""

    def __init__(self, handle, read_directory: bool = True, disks: list[int] | None = None,
                 finder: Finder | None = None):
        self._handle, self._finder = handle, finder
        self.size = handle.seek(0, io.SEEK_END)
        self.problems: list[str] = []
        self.listed: list[Member] = []
        self.has_directory = False
        self.comment = b""
        if read_directory:
            try:
                with zipfile.ZipFile(handle) as archive:  # binary API
                    self.listed = [Member(i.filename, i.header_offset, i.compress_size,
                                          i.file_size, i.compress_type,
                                          bool(i.flag_bits & 1), i.CRC)
                                   for i in archive.infolist()]
                    self.comment = archive.comment
                    if disks:
                        self._count_from_their_parts(archive, disks)
                self.has_directory = True
            except (zipfile.BadZipFile, NotImplementedError, struct.error, ValueError,
                    IndexError, OverflowError) as exc:
                self.problems.append(
                    f"zip: its directory does not read ({type(exc).__name__}), so its files "
                    "were looked for by the headers beside them")

    def _count_from_their_parts(self, archive: zipfile.ZipFile, disks: list[int]) -> None:
        """In one that was cut, where a file is is said by its part and counted
        from the start of that. `zipfile` takes all to be one."""
        end = self._at(self.size - len(archive.comment) - 22, 22)
        shift = archive.start_dir - struct.unpack_from("<I", end, 16)[0]
        for member, info in zip(self.listed, archive.infolist()):
            member.offset = disks[info.volume] + info.header_offset - shift
        beside = [(self._header(member.offset), member) for member in self.listed]
        if beside and not any(found and found[0].name == member.name for found, member in beside):
            self.listed = []
            self.problems.append("zip: the last part does not belong to the others, so the files "
                                 "were looked for by the headers beside them")

    def _at(self, offset: int, size: int) -> bytes:
        if offset < 0:
            return b""
        self._handle.seek(offset)
        return self._handle.read(size)

    def _header(self, offset: int) -> tuple[Member, int] | None:
        """(the member the header at `offset` describes, where its data
        starts), or `None` when there is no header there."""
        raw = self._at(offset, _HEADER.size)
        if len(raw) < _HEADER.size:
            return None
        mark, version, flags, method, clock, _, crc, stored, size, name, extra = _HEADER.unpack(raw)
        if mark != _LOCAL:
            return None
        text = self._at(offset + _HEADER.size, name)
        start = offset + _HEADER.size + name + extra
        if len(text) < name or start > self.size:
            return None
        # The sizes and checksum follow the data instead, or are 64-bit.
        after = bool(flags & 8) and not stored
        unknown = after or _UNKNOWN in (stored, size)
        return Member(text.decode("utf-8" if flags & 0x800 else "cp437", "replace"),
                      offset, None if unknown else stored, None if unknown else size, method,
                      bool(flags & 1), None if unknown else crc, listed=False,
                      check=clock >> 8 if flags & 8 else crc >> 24), start

    def contents(self, member: Member, most: int) -> Content:
        found = self._header(member.offset)
        if found is None:
            raise ValueError("there is no file where the directory says")
        _, start = found
        end = self.size if member.stored is None else min(self.size, start + member.stored)
        return Content(self._handle, start, end, member, most)

    def is_encrypted(self, member: Member) -> bool:
        """Said twice, in the directory and beside the data. The second is
        what a program that extracts the file goes by."""
        if not member.encrypted or not member.listed:
            return member.encrypted
        found = self._header(member.offset)
        return found is None or found[0].encrypted

    # Encrypted ones.

    def unlocked(self, member: Member, most: int) -> Content | None:
        """What is in an encrypted member, when a password that came with it
        opens it."""
        found = self._header(member.offset)
        if self._finder is None or found is None or member.size == 0:
            return None
        beside, start = found
        stored = member.stored if member.stored is not None else beside.stored
        end = self.size if stored is None else min(self.size, start + stored)
        if end - start > most + 64:
            return None
        aes = self._aes(member.offset, start) if 99 in (member.method, beside.method) else None
        return (self._modern(member, start, end, aes, most) if aes
                else None if member.method == 99 else self._old(member, beside, start, end, most))

    def _aes(self, offset: int, start: int) -> tuple[int, int] | None:
        """(the size of its key, how it is packed) from the header beside it."""
        name, extra = struct.unpack("<HH", self._at(offset + 26, 4))
        held, at = self._at(start - extra, extra), 0
        while at + 4 <= len(held):
            kind, size = struct.unpack_from("<HH", held, at)
            if kind == 0x9901 and size >= 7 and at + 11 <= len(held) and held[at + 8] in (1, 2, 3):
                return 8 + 8 * held[at + 8], struct.unpack_from("<H", held, at + 9)[0]
            at += 4 + size
        return None

    def _modern(self, member: Member, start: int, end: int, aes: tuple[int, int], most: int) -> Content | None:
        size, method = aes
        salt, told = self._at(start, size // 2), self._at(start + size // 2, 2)
        begins, ends = start + size // 2 + 2, end - 10
        if ends < begins or self._finder is None:
            return None
        body: list[bytes] = []

        def opens(word: str) -> bool:
            for raw in _spelled(word):
                key, check, mark = locks.zip_keys(raw, salt, size)
                if mark == told:
                    packed = body[0] if body else self._at(begins, ends - begins)
                    body[:] = [packed]
                    if locks.checked(check, packed, self._at(ends, 10)):
                        body.append(key)
                        return True
            return False
        if self._finder.find(opens) is None:
            return None
        # One of its two versions leaves the checksum out, for it would say
        # what is in it.
        held = Member(member.name, 0, None, member.size, method, False, member.crc or None)
        return Content(io.BytesIO(locks.counted(body[1], body[0])), 0, ends - begins, held, most)

    def _old(self, member: Member, beside: Member, start: int, end: int, most: int) -> Content | None:
        if end - start < 12 or self._finder is None:
            return None
        first = self._at(start, min(end - start, 12 + 2048))
        checks = {beside.check, (member.crc or 0) >> 24} if member.crc else {beside.check}
        held = Member(member.name, 0, None, member.size, member.method, False, member.crc)
        got: list[bytes] = []
        finder = self._finder

        def rest(cipher: locks.Traditional) -> Iterator[bytes]:
            for at in range(start + len(first), end, _BLOCK):
                if finder.stop():
                    raise TimeoutError("no time left")
                yield cipher.decrypted(self._at(at, min(_BLOCK, end - at)))

        def opens(word: str) -> bool:
            for raw in _spelled(word):
                cipher = locks.Traditional(raw)
                if cipher.decrypted(first[:12])[11] not in checks:
                    continue
                # One wrong password in 256 comes this far, and what it makes of
                # the rest does not unpack.
                begun = cipher.decrypted(first[12:])
                if held.method and not _unpacks(begun, held, most, whole=12 + len(begun) >= end - start):
                    continue
                got[:] = [begun]
                if not held.method:
                    # Not packed, so its checksum has to tell.
                    got.extend(rest(cipher))
                    if held.crc is not None and zlib.crc32(b"".join(got)) != held.crc:
                        continue
                else:
                    ciphers[:] = [cipher]
                return True
            return False
        ciphers: list[locks.Traditional] = []
        if finder.find(opens) is None:
            return None
        if ciphers:
            got.extend(rest(ciphers[0]))
        got = [b"".join(got)]
        return Content(io.BytesIO(got[0]), 0, len(got[0]), held, most)

    def unlisted(self, most: int, floor: int = 0) -> list[Member]:
        """Files with a header of their own, in bytes from `floor` that no
        listed member accounts for: at most `most` of them."""
        covered = []
        for member in self.listed:
            found = self._header(member.offset)
            if found is not None:
                covered.append((member.offset, found[1] + (member.stored or 0)))
        out: list[Member] = []
        at, searched, tried, block, base = floor, 0, 0, b"", 0
        for low, high in sorted(covered) + [(self.size, self.size)]:
            while at < low:
                if not base <= at < base + len(block) - 3:
                    base, block = at, self._at(at, _BLOCK)
                    searched += len(block)
                    if len(block) < 4:
                        break
                if searched > _MAX_SEARCHED or tried >= _MAX_TRIED or len(out) >= most:
                    self.problems.append("zip: not all of it was searched for files its "
                                         "directory does not list")
                    return out
                hit = block.find(_LOCAL, at - base)
                if hit < 0:
                    at = base + len(block) - 3      # a mark across two blocks
                    continue
                at = base + hit
                if at >= low:
                    break
                tried += 1
                found = self._header(at)
                if found is None or found[0].method not in _METHODS or not found[0].name \
                        or "\x00" in found[0].name:
                    at += 4
                    continue
                out.append(found[0])
                at = max(at + 4, found[1] + (found[0].stored or 0))
            at = max(at, high)
        return out


def _spelled(word: str) -> list[bytes]:
    """A password as bytes: nothing in a ZIP says how its letters are kept."""
    out = [word.encode("utf-8", "surrogatepass")]
    if not word.isascii():
        for how in ("cp1252", "cp437", "cp850", "cp1251", "cp932", "gbk"):
            try:
                raw = word.encode(how)
            except UnicodeEncodeError:
                continue
            if raw not in out:
                out.append(raw)
    return out


def _unpacks(begun: bytes, member: Member, most: int, whole: bool) -> bool:
    """Whether the first of a member's packed data reads as that, and all of it
    when this is `whole`."""
    try:
        content = Content(io.BytesIO(begun), 0, len(begun), member, most)
        while content.read(65536):
            pass
    except EOFError:
        return not whole
    except Exception:
        return False
    return content.sound is not False or not whole


def kept(exc: Exception) -> Exception:
    """The same error without where it happened. An error that is kept holds on
    to all that was in use there, a window of 128 MiB among it, until Python
    next looks for what refers to itself."""
    try:
        return type(exc)(*exc.args)
    except Exception:
        return RuntimeError(type(exc).__name__)


def describe(exc: BaseException) -> str:
    """Why a member did not read, without its name."""
    text = str(exc) if isinstance(exc, (ValueError, EOFError, zlib.error, lzma.LZMAError)) else ""
    return f"{type(exc).__name__}: {text}"[:120] if text else type(exc).__name__
