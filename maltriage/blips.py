"""
The pictures in a Word, Excel or PowerPoint file of before 2007.

They are kept as they are, or packed, in the middle of the document, each in a
record of the drawing format that all three share (MS-ODRAW, a "BLIP"). To the
entropy pass a photo in a letter was a hot region in an otherwise quiet file,
which is `medium`: 145 of 813 ordinary files from the test sets of other tools
were held for their pictures (v0.7.53).

A record counts as a picture only when it is one: a PNG or a JPEG has to have an
end by its own structure, and a metafile has to unpack to the size it gives. What is behind a picture's own end is scored as before.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib

from . import images

#: What a record starts with: its version and kind of picture, its type, and
#: how long it is. F01A to F01C are metafiles, the others bitmaps.
_RECORD = re.compile(rb"(?s)(?=(..)([\x1a-\x1f\x29\x2a])\xf0(....))")
_METAFILES = (0x1A, 0x1B, 0x1C)
#: A stream smaller than this makes no difference to how random a file looks.
_SMALLEST = 1024
_MOST_PICTURES, _MOST_BYTES, _MOST_UNPACKED = 4096, 64 << 20, 64 << 20


def _bitmap(body: bytes) -> int | None:
    """Where the picture ends in its record. One or two hashes are in front of
    it, and a byte that says nothing."""
    for start in (17, 33):
        kind = "png" if body[start:start + 4] == b"\x89PNG" else "jpeg" if body[start:start + 2] == b"\xff\xd8" else ""
        if kind:
            end = images.end_of(kind, body[start:])
            return None if end is None else start + end
    return None


def _metafile(body: bytes, room: int) -> tuple[int | None, int]:
    """Where it ends, and how much was unpacked to know."""
    spent = 0
    for start in (16, 32):
        if start + 34 > len(body):
            break
        size, how = struct.unpack_from("<I", body, start)[0], body[start + 32]
        if how or not 0 < size <= room - spent:
            continue
        inflater = zlib.decompressobj()
        try:
            made = len(inflater.decompress(body[start + 34:], size + 1))
            spent += made
        except zlib.error:
            continue
        if made == size and inflater.eof:
            return len(body) - len(inflater.unused_data), spent
    return None, spent


def pictures(content: bytes) -> list[tuple[int, int]]:
    """(where, how long) of each picture's record in a stream."""
    out: list[tuple[int, int]] = []
    after, looked, room = 0, 0, _MOST_UNPACKED
    for match in _RECORD.finditer(content):
        at = match.start()
        size = struct.unpack("<I", match[3])[0]
        if at < after or size < 64 or at + 8 + size > len(content):
            continue
        looked += 1
        if looked > _MOST_PICTURES:
            break
        body = content[at + 8:at + 8 + size]
        kind = match[2][0]
        if kind in _METAFILES:
            end, spent = _metafile(body, room)
            room -= spent
        else:
            end = _bitmap(body)
        if end:
            out.append((at, 8 + end))
            after = at + 8 + end
    return out


#: What the ZIP with a document's colours and fonts has in it, and no other.
_THEME = re.compile(r"(?i)^(?:\[content_types\]\.xml|_rels/.*|.*/_rels/.*|(?:theme|ppt|word|xl|drs|clipboard)(?:/[\w. -]+)*)$")
_ZIP, _ZIP_END = b"PK\x03\x04", b"PK\x05\x06"
_MOST_ZIPS = 256


def zips(content: bytes) -> list[tuple[int, int, bool]]:
    """(where, how long, whether it is a theme) of each whole ZIP in a stream.
    Office 2007 and later put one with the theme into files of the old kind."""
    out: list[tuple[int, int, bool]] = []
    at = content.find(_ZIP)
    while at >= 0 and len(out) < _MOST_ZIPS:
        end = content.find(_ZIP_END, at)
        if end < 0:
            break
        end = min(end + 22, len(content))
        try:
            with zipfile.ZipFile(io.BytesIO(content[at:end])) as archive:
                listed = archive.infolist()
            names = [one.filename for one in listed]
            good = bool(names) and min(one.header_offset for one in listed) == 0
        except (zipfile.BadZipFile, ValueError, NotImplementedError, struct.error, OSError):
            good = False
        if good:
            theme = all(_THEME.match(name) and name.lower().endswith((".xml", ".rels", "/", ".png", ".jpg", ".jpeg"))
                        for name in names)
            out.append((at, end - at, theme))
            at = content.find(_ZIP, end)
        else:
            at = content.find(_ZIP, at + 4)
    return out


_DRAWING, _CONTINUE, _THEME_RECORD, _CONTINUE_LONG = 0x00EB, 0x003C, 0x0896, 0x0875


def _joined(book: bytes) -> list[tuple[bytes, list[tuple[int, int, int]]]]:
    """The records of a workbook that are cut every 8 KiB, put together: what
    they hold, and (where in that, where in the stream, how long) of each."""
    out: list[tuple[bytes, list[tuple[int, int, int]]]] = []
    pieces: list[tuple[int, int, int]] = []
    whole = bytearray()
    goes_on, front = 0, 0
    at = 0

    def done() -> None:
        if pieces:
            out.append((bytes(whole), list(pieces)))
        pieces.clear()
        whole.clear()
    while at + 4 <= len(book):
        kind, size = struct.unpack_from("<HH", book, at)
        size = min(size, len(book) - at - 4)
        if kind in (_DRAWING, _THEME_RECORD) and not (kind == _DRAWING and goes_on == _CONTINUE):
            done()
            goes_on, front = (_CONTINUE, 0) if kind == _DRAWING else (_CONTINUE_LONG, 12)
            begins = 0 if kind == _DRAWING else 16
        elif goes_on and kind in (goes_on, _DRAWING):
            begins = front
        else:
            done()
            goes_on = 0
        if goes_on and size > begins:
            pieces.append((len(whole), at + 4 + begins, size - begins))
            whole += book[at + 4 + begins:at + 4 + size]
        at += 4 + size
    done()
    return out


def _is_packed_text(content: bytes) -> bool:
    """Whether a stream is the text of a message, which Outlook packs."""
    return content[8:12] == b"LZFu" and struct.unpack_from("<I", content)[0] + 4 == len(content)


def _encrypted(document) -> tuple[str, ...]:
    """The streams that are encrypted, when the document is, by names in small
    letters. They look like nothing but what they are."""
    word = document.named("WordDocument")[:32]
    if len(word) >= 12 and word[:2] == b"\xec\xa5" and word[11] & 1:
        return ("worddocument", "1table", "0table", "data")
    if document.named("EncryptedSummary"):
        return ("powerpoint document", "pictures", "encryptedsummary")
    info = document.named("EncryptionInfo")[:4]
    if len(info) == 4 and struct.unpack("<HH", info)[0] in (2, 3, 4):
        return ("encryptedpackage",)
    return ()


def regions(data, most_entries: int) -> list[tuple[int, int]]:
    """Where in the file its pictures, its theme and what is encrypted are.
    `data` is the file, or a map of it."""
    from . import office, ole, unlock

    try:
        document = office.Document(data, most_entries)
    except ole.OleFormatError:
        return []               # the reader of the document says why
    out: list[tuple[int, int]] = []
    left = _MOST_BYTES
    encrypted = _encrypted(document)
    for path, entry in document.streams.items():
        size, leaf = entry["size"], path.lower()
        if size < _SMALLEST or size > left:
            continue
        left -= size
        places = document.places(entry)
        content = document.read(places)
        if leaf in encrypted or _is_packed_text(content) or (leaf == "workbook" and any(
                kind == unlock._FILEPASS for kind, _, _ in unlock._records(content[:4096]))):
            out += places
            continue
        found = [(at, long) for at, long in pictures(content)]
        found += [(at, long) for at, long, theme in zips(content) if theme]
        if leaf.rpartition("/")[2] in ("workbook", "book"):
            for whole, pieces in _joined(content):
                inside = pictures(whole) + [(at, long) for at, long, theme in zips(whole) if theme]
                for at, long in inside:
                    for start, where, length in pieces:
                        low, high = max(at, start), min(at + long, start + length)
                        if low < high:
                            found.append((where + low - start, high - low))
        for at, long in found:
            out += office._within(places, at, long)
    return out
