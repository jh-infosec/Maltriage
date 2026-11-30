"""
OneNote sections: the files embedded in a `.one`.

Early in 2023, with macros blocked and disk images marked, OneNote became a
delivery format for a season: a notebook page with a picture of a button
saying "double-click to view", and under the picture an embedded `.hta`,
`.bat`, `.vbs`, `.wsf`, `.lnk` or executable. Double-clicking an embedded
file in OneNote opens it with whatever Windows associates with its
extension, after one warning most people click through.

A section file (MS-ONESTORE) is a revision store: file node lists, object
spaces and property sets. Reading all of it is a large job, and two small
structures say what matters:

  * every embedded file's bytes are a `FileDataStoreObject`: a fixed
    header GUID, a 64-bit length, the data, padding, and a fixed footer
    GUID. These are found by their header and checked by their footer;
  * the file's extension is in an `ObjectDeclarationFileData3RefCountFND`,
    as a string `<ifndf>{GUID}` naming the data store entry, followed by the
    extension as a string. The data store entry is tied to its bytes by a
    `FileDataStoreObjectReferenceFND` (node 0x094): a chunk reference
    pointing at the object and the same GUID. Both nodes are found by
    scanning rather than by walking the lists: a 0x094 node by its header,
    believed only if its size agrees with its formats and it points at an
    object that was found; a declaration by its string, kept only if it
    names a GUID such a node gave. Nothing inside an embedded file's bytes
    is read as either.

Each file is handed to `archives.py` as a member, named for its position
and extension, staged under the same budget as a ZIP's members and analysed
as a child. Nothing is executed and nothing is decoded but the structures
above.
"""

from __future__ import annotations

import re
import struct
import uuid
from bisect import bisect_right
from dataclasses import dataclass, field

MAGIC = uuid.UUID("7B5C52E4-D88C-4DA7-AEB1-5378D02996D3").bytes_le
STORE_HEADER = uuid.UUID("BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC").bytes_le
STORE_FOOTER = uuid.UUID("71FBA722-0F79-4A0B-BB13-899256426B24").bytes_le
REFERENCE_NODE = 0x094
_MAX_FILES = 256
_MAX_NAMES = 8
_IFNDF = re.compile("<ifndf>{".encode("utf-16-le"))
_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,16}")
_STP = {0: ("<Q", 8, 1), 1: ("<I", 4, 1), 2: ("<H", 2, 8), 3: ("<I", 4, 8)}
_CB = {0: 4, 1: 8, 2: 1, 3: 2}


def _node_sizes() -> dict[tuple[int, int], int]:
    """A 0x094 node's whole size, by its two reference formats."""
    return {(stp, cb): 4 + _STP[stp][1] + _CB[cb] + 16 for stp in _STP for cb in _CB}


_NODE_SIZES = _node_sizes()
# A FileNodeHeader is the node id in 10 bits, the node's size in 13, then
# the two formats. For node 0x094 the first byte is 0x94, the second is the
# size's low six bits shifted past the id's top two (which are zero), and
# the third is the size's high bits (zero: no 0x094 node reaches 64 bytes)
# and the low bit of the first format. One pass finds every candidate.
_NODE = re.compile(
    b"(?=\x94[" + b"".join(re.escape(bytes([(size << 2) & 0xFF]))
                             for size in sorted(set(_NODE_SIZES.values())))
    + b"][\x00\x80])")


@dataclass
class Embedded:
    """One embedded file: where its bytes are, and the extensions declared.

    `extensions` is every distinct extension the section declares for it,
    in file order. One is the ordinary case; two is a section disagreeing
    with itself, and whichever OneNote believes, both are reported.
    """

    number: int
    offset: int
    length: int
    extensions: list[str] = field(default_factory=list)
    footer: bool = True

    @property
    def extension(self) -> str:
        return self.extensions[0] if self.extensions else ""


def _string(data: bytes, at: int, limit: int = 1024) -> tuple[str, int] | None:
    """A StringInStorageBuffer: a character count, then UTF-16."""
    if at < 0 or at + 4 > len(data):
        return None
    count = struct.unpack_from("<I", data, at)[0]
    if count > limit or at + 4 + 2 * count > len(data):
        return None
    return data[at + 4:at + 4 + 2 * count].decode("utf-16-le", "replace"), at + 4 + 2 * count


class _Spans:
    """The embedded files' bytes, so nothing inside them is read as structure.

    A file embedded in a section can be anything, including another
    section, or bytes made to look like a declaration naming a harmless
    extension for the file that holds them.
    """

    def __init__(self, spans: list[tuple[int, int]]):
        self._starts = [start for start, _ in spans]
        self._ends = [end for _, end in spans]

    def __contains__(self, at: int) -> bool:
        index = bisect_right(self._starts, at) - 1
        return index >= 0 and at < self._ends[index]


def _stores(data: bytes, problems: list[str]) -> list[Embedded]:
    """Every FileDataStoreObject, found by its header, in file order."""
    found: list[Embedded] = []
    taken = 0
    for match in re.finditer(re.escape(STORE_HEADER), data):
        at = match.start()
        if at < taken:
            # Inside the file before: a section embedded in a section. Its
            # files are that member's to find, when it is analysed.
            continue
        if len(found) >= _MAX_FILES:
            problems.append(f"onenote: more than {_MAX_FILES} embedded files; the rest were not read")
            break
        if at + 36 > len(data):
            problems.append("onenote: an embedded file's header is cut short")
            continue
        length = struct.unpack_from("<Q", data, at + 16)[0]
        if length > len(data) - at - 36:
            problems.append(f"onenote: an embedded file claims {length} bytes past the end of the section")
            length = max(0, len(data) - at - 36)
        footer_at = at + ((36 + length + 7) // 8) * 8
        footer = data[footer_at:footer_at + 16] == STORE_FOOTER
        if not footer:
            problems.append("onenote: an embedded file has no footer where its length says")
        taken = at + 36 + length
        found.append(Embedded(number=len(found) + 1, offset=at + 36, length=length, footer=footer))
    return found


def _references(data: bytes, offsets: set[int], inside=(),
                problems: list[str] | None = None) -> dict[int, list[bytes]]:
    """Each data store object, by offset, with the GUIDs that name it.

    Every 0x094 node is found by its header, and believed only if the size
    it gives is the size its own two formats make, and the offset it gives
    is one where a data store object was found.
    """
    out: dict[int, list[bytes]] = {}
    for match in _NODE.finditer(data):
        at = match.start()
        if at in inside or at + 4 > len(data):
            continue
        header = struct.unpack_from("<I", data, at)[0]
        stp_format, cb_format = (header >> 23) & 3, (header >> 25) & 3
        size = _NODE_SIZES[(stp_format, cb_format)]
        if header & 0x3FF != REFERENCE_NODE or (header >> 10) & 0x1FFF != size:
            continue
        if at + size > len(data):
            continue
        stp_code, stp_size, stp_scale = _STP[stp_format]
        stp = struct.unpack_from(stp_code, data, at + 4)[0] * stp_scale
        if stp not in offsets:
            continue
        guid = data[at + size - 16:at + size]
        named = out.setdefault(stp, [])
        if guid in named:
            continue
        if len(named) >= _MAX_NAMES:
            if problems is not None:
                problems.append(f"onenote: an embedded file is referenced under more than "
                                f"{_MAX_NAMES} names; the rest were not read")
            continue
        named.append(guid)
    return out


def declarations(data: bytes, wanted: set[bytes], inside=()) -> dict[bytes, list[str]]:
    """The extensions declared for each data store GUID in `wanted`.

    Every declaration is read; only those naming a file that was found are
    kept, so filler cannot crowd out the one that matters and the table
    stays as small as the number of files.
    """
    out: dict[bytes, list[str]] = {}
    for match in _IFNDF.finditer(data):
        if match.start() in inside:
            continue
        # The string starts at the `<` and its character count is just before.
        reference = _string(data, match.start() - 4)
        if reference is None:
            continue
        text, end = reference
        found = re.search(r"\{([0-9a-fA-F-]{36})\}", text)
        if not found:
            continue
        try:
            key = uuid.UUID(found.group(1)).bytes_le
        except ValueError:
            continue
        if key not in wanted:
            continue
        extension = _string(data, end, 64)
        # Kept only if it is an extension: it reaches member names and
        # findings, and a section can put any text it likes here.
        text = extension[0].strip() if extension else ""
        text = text.lower() if _EXTENSION.fullmatch(text) else ""
        known = out.setdefault(key, [])
        if text not in known:
            known.append(text)
    return out


def files(data: bytes, problems: list[str]) -> list[Embedded]:
    """Every embedded file's location and extensions, in file order."""
    found = _stores(data, problems)
    inside = _Spans([(item.offset, item.offset + item.length) for item in found])
    references = _references(data, {item.offset - 36 for item in found}, inside, problems)
    names = declarations(data, {guid for guids in references.values() for guid in guids}, inside)
    for item in found:
        for guid in references.get(item.offset - 36, []):
            for extension in names.get(guid, []):
                if extension not in item.extensions:
                    item.extensions.append(extension)
        if len([e for e in item.extensions if e]) > 1:
            problems.append("onenote: an embedded file is declared with more than one extension")
    return found


def member_name(item: Embedded) -> str:
    """`embedded file 3.hta`: its place, and the extension Windows opens it by."""
    extension = next((e for e in item.extensions if _EXTENSION.fullmatch(e)), "")
    return f"embedded file {item.number}{extension}"
