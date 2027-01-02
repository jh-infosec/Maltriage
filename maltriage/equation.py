"""
Equations as Word had them until 2018, and the ones that are an exploit.

The Equation Editor was a program of its own that nobody had looked after since
2000. It copied the name of a font in an equation to a place for 32 letters
without looking how long it was (CVE-2017-11882, CVE-2018-0802), and the numbers
of a matrix likewise (CVE-2018-0798), and Office started it for whoever opened the
document. Microsoft removed it in January 2018, and the documents still come.

An equation by itself is ordinary in an older document. So its data is read as
far as those places (MTEF, as its makers described it), and only what does not
fit there is held.
"""

from __future__ import annotations

import struct
from typing import Any

from .models import mk_finding

#: Equation.3 as it is kept in a file, and Equation.2 before it.
CLSIDS = frozenset((bytes.fromhex("02ce020000000000c000000000000046"),
                    bytes.fromhex("01ce020000000000c000000000000046")))
#: What there is room for: letters in a font's name, rows or columns.
_LETTERS = 32
_MOST = 31
_LINE, _MATRIX, _FONT, _SIZE = 1, 5, 8, 9
#: Records with nothing in them: the end of a list and the names of sizes.
_BARE = (0, 10, 11, 12, 13, 14)


def judged(data: bytes, bare: bool = False) -> str:
    """"overlong" for an equation that writes past where it is kept, "plain"
    for one that does not as far as it is read, "" for none. A `bare` one has
    its size in front and need not have the header an equation has in a stream
    of its own."""
    if bare:
        data = data[4:]
    if len(data) < 6:
        return ""
    size = struct.unpack_from("<H", data)[0]
    body = data[size:] if 28 <= size <= 64 and len(data) > size else data if bare else b""
    if len(body) < 6 or body[0] not in (1, 2, 3):
        return "plain"          # of a version that was not read by the same code
    at = 5
    for _ in range(4096):
        if at >= len(body):
            break
        kind, options = body[at] & 15, body[at] >> 4
        at += 1
        if kind in _BARE:
            continue
        if kind == _LINE:
            # Moved, with a space of its own, with a ruler: what each adds.
            if options & 8:
                at += 6 if body[at:at + 2] == b"\x80\x80" else 2
            at += 1 if options & 4 else 0
            if options & 2:
                break
            continue
        if kind == _SIZE:
            at += {101: 3, 100: 4}.get(body[at] if at < len(body) else 0, 2)
            continue
        if kind == _FONT:
            end = body.find(b"\0", at + 2)
            if (end if end >= 0 else len(body)) - at - 2 >= _LETTERS:
                return "overlong"
            if end < 0:
                break
            at = end + 1
            continue
        if kind == _MATRIX and at + 5 <= len(body):
            at += 6 if options & 8 and body[at:at + 2] == b"\x80\x80" else 2 if options & 8 else 0
            if at + 5 <= len(body) and max(body[at + 3], body[at + 4]) > _MOST:
                return "overlong"
        break
    return "plain"


def findings(extractor: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    count = data.get("count") or 0
    if not count:
        return []
    out = []
    evidence = [{"name": "count", "value": count}]
    if data.get("overlong"):
        out.append(mk_finding(
            extractor, "equation_exploit",
            f"{data['overlong']} equation(s) with a font name or a matrix larger than the Equation Editor has "
            "room for, which is how CVE-2017-11882 and those after it run a program when the document opens",
            "high", evidence=evidence))
    if not out:
        out.append(mk_finding(
            extractor, "equation_object",
            f"{count} equation(s) of the Equation Editor, which was removed from Office in 2018 for its flaws; "
            "none has the shape of the known exploits", "low", evidence=evidence))
    return out
