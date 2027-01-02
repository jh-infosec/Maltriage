"""
TNEF: what Outlook sends a message as when it does not know who reads it. Others
see one attachment, `winmail.dat`, with all the real ones inside.

A list of attributes, each with its length, and in some of them a list of
properties as a saved message has them. Attachments and the message's own page
are given; the rest is how things looked.
"""

from __future__ import annotations

import struct
from typing import Iterator

from .mail import Part, last_of

MAGIC = b"\x78\x9f\x3e\x22"
_ATTACHMENT_BEGINS, _TITLE, _DATA, _PROPERTIES, _MESSAGE = 0x9002, 0x8010, 0x800F, 0x9005, 0x9003
_CODE_PAGE = 0x9007
#: How long a property is, by its type. Those not here have their length in
#: front.
_FIXED = {0: 0, 1: 0, 2: 4, 3: 4, 4: 4, 5: 8, 6: 8, 7: 8, 0xA: 4, 0xB: 4, 0x14: 8, 0x40: 8, 0x48: 16}
_TEXT, _WIDE_TEXT, _OBJECT, _BYTES = 0x1E, 0x1F, 0x0D, 0x102
_P_DATA, _P_LONG_NAME, _P_NAME, _P_SHOWN, _P_KIND, _P_PAGE = 0x3701, 0x3707, 0x3704, 0x3001, 0x3703, 0x1013
_MOST_ATTRIBUTES, _MOST_PROPERTIES = 100_000, 20_000


def _text(raw: bytes, wide: bool, page: str) -> str:
    for how in ("utf-16-le",) if wide else ("utf-8", page):
        try:
            text = raw.decode(how, "replace" if wide else "strict")
            break
        except (LookupError, UnicodeError):
            continue
    else:
        text = raw.decode("latin-1")
    return text.split("\0")[0].strip()


def properties(data: bytes) -> Iterator[tuple[int, int, int, int]]:
    """(which, its type, where its value starts, how long it is) of each."""
    if len(data) < 4:
        return
    count, at = struct.unpack_from("<I", data)[0], 4
    for _ in range(min(count, _MOST_PROPERTIES)):
        if at + 4 > len(data):
            return
        kind, which = struct.unpack_from("<HH", data, at)
        at += 4
        if which >= 0x8000:         # has a name of its own
            if at + 24 > len(data):
                return
            named, size = struct.unpack_from("<II", data, at + 16)
            at += 24 + (size + 3 & ~3 if named else 0)
        several, kind = kind & 0x1000, kind & 0xFFF
        fixed = _FIXED.get(kind)
        values = 1
        if several or fixed is None:
            if at + 4 > len(data):
                return
            values = struct.unpack_from("<I", data, at)[0]
            at += 4
        for _ in range(min(values, _MOST_PROPERTIES)):
            size = fixed
            if size is None:
                if at + 4 > len(data):
                    return
                size = struct.unpack_from("<I", data, at)[0]
                at += 4
            if at + size > len(data):
                return
            yield which, kind, at, size
            at += size + 3 & ~3


def parts(data, problems: list[str]) -> Iterator[Part]:
    """The files in a TNEF file, and the page of its message."""
    at, number = 6, 0
    name, content, page = "", None, "cp1252"
    for _ in range(_MOST_ATTRIBUTES):
        if at + 9 > len(data):
            break
        which, size = struct.unpack_from("<HxxI", data, at + 1)
        start = at + 9
        if start + size > len(data):
            problems.append("cut off inside an attribute")
            size = len(data) - start
        at = start + size + 2
        if which == _ATTACHMENT_BEGINS:
            if content:
                number += 1
                yield _part(name, content, number)
            name, content = "", None
        elif which == _CODE_PAGE and size >= 4:
            page = f"cp{struct.unpack_from('<I', data, start)[0]}"
        elif which == _TITLE:
            name = name or _text(bytes(data[start:start + size]), False, page)
        elif which == _DATA:
            content = content or (start, size, data)
        elif which in (_PROPERTIES, _MESSAGE):
            held = bytes(data[start:start + size])
            best, kinds = 9, ""
            for what, kind, where, length in properties(held):
                value = held[where:where + length]
                if which == _MESSAGE:
                    if what == _P_PAGE and length:
                        yield Part("page.html", "page", "text/html", value, [(start + where, length)])
                elif what == _P_DATA and kind in (_OBJECT, _BYTES):
                    # An object has what it is in front: a message, or a
                    # document in a storage.
                    skip = 16 if kind == _OBJECT else 0
                    if length > skip:
                        content = (start + where + skip, length - skip, data)
                elif what in (_P_LONG_NAME, _P_NAME, _P_SHOWN) and kind in (_TEXT, _WIDE_TEXT):
                    rank = (_P_LONG_NAME, _P_NAME, _P_SHOWN).index(what)
                    said = _text(value, kind == _WIDE_TEXT, page)
                    if said and rank < best:
                        best, name = rank, said if rank < 2 or not name else name
                elif what == _P_KIND:
                    kinds = _text(value, kind == _WIDE_TEXT, page)
            if kinds and name and "." not in name:
                name += kinds
    if content:
        yield _part(name, content, number + 1)


def _part(name: str, content, number: int) -> Part:
    start, size, data = content
    body = bytes(data[start:start + size])
    name = last_of(name)
    if body.startswith(MAGIC) and not name.lower().endswith(".dat"):
        name = (name or f"message {number}") + ".dat"
    return Part(name or f"attachment {number}", "attachment", "", body, [(start, size)])
