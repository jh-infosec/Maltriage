"""
Microsoft Cabinet files, and the files in them.

A cabinet is the archive Windows installs from: driver packages, updates,
IExpress self-extracting programs (whose payload is a cabinet kept as a
resource called CABINET), and a good share of the installers in a Downloads
folder, which carry one inside their resources or after their code. Until
v0.7.25 maltriage did not know the format at all.

The layout (MS-CAB): a header (`MSCF`, the cabinet's length, where the file
list is, how many folders and files, flags, and optional reserved space),
then one entry per folder (where its data starts, how many data blocks, how
it is compressed), then one entry per file (length, offset within its
folder's uncompressed bytes, folder index, date, attributes, name), then
each folder's data blocks (`CFDATA`: checksum, compressed and uncompressed
length, data). A folder is one compressed stream across its blocks:
uncompressed (type 0), MSZIP (type 1: each block "CK" and a raw deflate
stream whose dictionary is the 32 KiB before it), Quantum (type 2), or LZX
(type 3, with the window size in the type's high byte, decoded by `lzx.py`).

Quantum is not decoded: it is rare, and its folders are reported rather
than guessed at. A file that continues from or into another cabinet of a
set is reported and not read. Everything is bounded: folders, files, data
blocks, and every byte decompressed counts against the caller's limit.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

from . import lzx

SIGNATURE = b"MSCF"
_HEADER = struct.Struct("<4sIIIIIBBHHHHH")      # 36 bytes
_FOLDER = struct.Struct("<IHH")
_FILE = struct.Struct("<IIHHHH")
_DATA = struct.Struct("<IHH")
_MAX_FOLDERS = 1024
_MAX_FILES = 65_536
_MAX_BLOCKS = 1 << 20
_BLOCK = 32_768
_FLAG_PREV, _FLAG_NEXT, _FLAG_RESERVE = 0x1, 0x2, 0x4
_NAME_UTF8 = 0x80
KINDS = {0: "stored", 1: "MSZIP", 2: "Quantum", 3: "LZX"}


class CabError(ValueError):
    """The bytes are not a cabinet this reader can describe."""


@dataclass
class Member:
    name: str
    folder: int
    offset: int
    size: int


@dataclass
class Cabinet:
    length: int
    folders: list[tuple[int, int, int]]          # (data offset, blocks, type)
    members: list[Member]
    data_reserve: int
    problems: list[str] = field(default_factory=list)
    #: {folder: where the blocks read of it end}.
    ends: dict[int, int] = field(default_factory=dict)

    def compression(self, folder: int) -> str:
        kind = self.folders[folder][2] & 0x0F
        return KINDS.get(kind, f"type {kind}")


class Window:
    """A part of a file, read through a handle, as though it were the file."""

    def __init__(self, handle, start: int, length: int):
        self.handle, self.start, self.length = handle, start, length

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or offset >= self.length or size <= 0:
            return b""
        self.handle.seek(self.start + offset)
        return self.handle.read(min(size, self.length - offset))


def read(source: Window) -> Cabinet:
    """The cabinet's folders and files, or `CabError`."""
    head = source.read_at(0, _HEADER.size)
    if len(head) < _HEADER.size or head[:4] != SIGNATURE:
        raise CabError("no cabinet header")
    (_, _, length, _, files_at, _, minor, major, folders, files, flags,
     _, _) = _HEADER.unpack(head)
    if major != 1 or length < _HEADER.size or length > source.length:
        raise CabError("the header does not describe a cabinet that fits")
    if folders > _MAX_FOLDERS or files > _MAX_FILES:
        raise CabError(f"{folders} folders and {files} files is more than is read")
    at = _HEADER.size
    header_reserve = folder_reserve = data_reserve = 0
    if flags & _FLAG_RESERVE:
        reserve = source.read_at(at, 4)
        if len(reserve) < 4:
            raise CabError("the reserved space is cut off")
        header_reserve, folder_reserve, data_reserve = struct.unpack("<HBB", reserve)
        at += 4 + header_reserve
    for flag in (_FLAG_PREV, _FLAG_NEXT):
        if flags & flag:
            # The name of the neighbouring cabinet and of its disk.
            for _ in range(2):
                text = source.read_at(at, 256)
                end = text.find(b"\x00")
                if end < 0:
                    raise CabError("a neighbouring cabinet's name does not end")
                at += end + 1
    found: list[tuple[int, int, int]] = []
    for _ in range(folders):
        entry = source.read_at(at, _FOLDER.size)
        if len(entry) < _FOLDER.size:
            raise CabError("the folder list is cut off")
        found.append(_FOLDER.unpack(entry))
        at += _FOLDER.size + folder_reserve
    cabinet = Cabinet(length, found, [], data_reserve)
    if flags & (_FLAG_PREV | _FLAG_NEXT):
        cabinet.problems.append("cab: one of a set of cabinets; files that span "
                                "into another cabinet are not read")
    at = files_at
    for _ in range(files):
        entry = source.read_at(at, _FILE.size + 256)
        if len(entry) < _FILE.size + 1:
            raise CabError("the file list is cut off")
        size, offset, folder, _, _, attributes = _FILE.unpack_from(entry)
        end = entry.find(b"\x00", _FILE.size)
        if end < 0:
            raise CabError("a file name does not end")
        raw = entry[_FILE.size:end]
        name = raw.decode("utf-8" if attributes & _NAME_UTF8 else "cp437", "replace")
        at += end + 1
        if folder >= 0xFFFD:
            cabinet.problems.append("cab: a file continues from or into another cabinet")
            continue
        if folder >= len(found):
            cabinet.problems.append("cab: a file names a folder the cabinet does not have")
            continue
        cabinet.members.append(Member(name, folder, offset, size))
    return cabinet


def folder_bytes(source: Window, cabinet: Cabinet, index: int, limit: int) -> bytes:
    """Up to `limit` bytes of one folder, decompressed. Raises `CabError` for
    a folder that cannot be read; returns what it could for one that stops
    part way, with the reason in `cabinet.problems`."""
    start, blocks, kind = cabinet.folders[index]
    method = kind & 0x0F
    if method == 2:
        raise CabError("cab: a Quantum-compressed folder is not decoded")
    if method not in (0, 1, 3):
        raise CabError(f"cab: compression type {method} is not one this reader knows")
    if blocks > _MAX_BLOCKS:
        raise CabError(f"cab: {blocks} data blocks is more than is read")
    pieces, at, total, expected = [], start, 0, 0
    for _ in range(blocks):
        head = source.read_at(at, _DATA.size + cabinet.data_reserve)
        if len(head) < _DATA.size:
            cabinet.problems.append("cab: a folder's data blocks are cut off")
            break
        _, stored, size = _DATA.unpack_from(head)
        at += _DATA.size + cabinet.data_reserve
        block = source.read_at(at, stored)
        at += stored
        if len(block) < stored:
            cabinet.problems.append("cab: a data block is cut off")
            break
        pieces.append((block, size))
        total += stored
        expected += size
        if expected > limit + _BLOCK:
            break
    cabinet.ends[index] = at
    if method == 0:
        out = b"".join(block for block, _ in pieces)
        return out[:limit]
    if method == 1:
        out = bytearray()
        for block, size in pieces:
            if block[:2] != b"CK":
                cabinet.problems.append("cab: an MSZIP block does not start with its mark")
                break
            # Each block is a deflate stream of its own, primed with what the
            # blocks before it produced.
            inflater = zlib.decompressobj(-15, zdict=bytes(out[-_BLOCK:])) if out \
                else zlib.decompressobj(-15)
            try:
                piece = inflater.decompress(block[2:], _BLOCK + 1)
            except zlib.error:
                cabinet.problems.append("cab: an MSZIP block does not inflate")
                break
            if len(piece) > _BLOCK:
                cabinet.problems.append("cab: an MSZIP block inflates past 32 KiB")
                break
            out += piece
            if len(out) >= limit:
                break
        return bytes(out[:limit])
    window_bits = (kind >> 8) & 0x1F
    try:
        out, notes = lzx.decompress(b"".join(block for block, _ in pieces),
                                    expected, window_bits, 0, limit)
    except lzx.LzxError as exc:
        raise CabError(f"cab: {exc}") from exc
    cabinet.problems.extend(f"cab: {note}" for note in notes)
    return out


def validates(blob_head: bytes, size: int) -> int | None:
    """How long the cabinet whose header starts `blob_head` says it is, if
    that fits in `size` bytes; `None` if it is not a cabinet header."""
    if len(blob_head) < _HEADER.size or blob_head[:4] != SIGNATURE:
        return None
    _, _, length, _, files_at, _, _, major, folders, files, _, _, _ = \
        _HEADER.unpack_from(blob_head)
    if major != 1 or not _HEADER.size <= length <= size or files_at >= length:
        return None
    if folders == 0 or folders > _MAX_FOLDERS or files > _MAX_FILES:
        return None
    return length
