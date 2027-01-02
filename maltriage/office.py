"""
What a Word, Excel, PowerPoint or Outlook file of the old kind carries: files.

A document can have a file of any kind in it, shown as an icon, and a message
has its attachments. RTF, OneNote and the newer formats were opened for theirs,
and these were not: a program in a `.doc` was counted, and an attachment of a
saved message was not even that (v0.7.53). Each is a member now, analysed like
one from an archive:

  a package         what Packager keeps in an `Ole10Native` stream, or another
                    document in one called `Package`
  an attachment     of an Outlook message, under its own name
  an object         of a presentation, itself such a file, usually packed
  the document      when it is encrypted and Office opens it without asking
                    (`unlock.py`)

Where they are in the file is given too, so that what is random about them is
judged in them and not in the document.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Iterator

from . import ole, ppt, unlock
from .passwords import Finder

_MOST_CARRIED, _MOST_BYTES = 1024, 256 << 20
_ATTACHED = re.compile(r"(?i)^(.*__attach_version1\.0_#[0-9a-f]{8})/__substg1\.0_37010102$")
#: An attachment's name, the long one first, as text of two bytes a letter or
#: of one, and what kind of file it says it is.
_NAMES = ("3707001f", "3707001e", "3704001f", "3704001e", "3001001f", "3001001e")
_KINDS = ("3703001f", "3703001e")
_SAID = ("0037001f", "0037001e", "1000001f", "1000001e", "10130102", "1013001e", "1013001f")
_MAGIC = {b"PK\x03\x04": ".zip", ole.OLE_MAGIC[:4]: ".ole", b"%PDF": ".pdf", b"{\\rt": ".rtf", b"MZ": ".exe"}


@dataclass
class Carried:
    """One file, what it is to the document, and where in it that is."""

    name: str
    what: str
    content: bytes
    places: list[tuple[int, int]] = field(default_factory=list)


class Document:
    """A compound file, with its streams by name and read at any time."""

    def __init__(self, data, most_entries: int):
        self.compound = ole.CompoundFile(data, most_entries)
        entries = self.compound.entries()
        root = entries[0] if entries else {}
        said, self.compound.problems = self.compound.problems, []
        self._mini = self.compound.chain(root.get("start", ole.ENDOFCHAIN), "") if root else []
        self._minifat = self.compound.chain(self.compound.first_minifat, "")
        self.streams = {path: entries[n] for path, n in ole._tree(entries, [])
                        if entries[n]["type"] == ole.TYPE_STREAM}
        self.compound.problems = said
        self.problems: list[str] = []

    def places(self, entry) -> list[tuple[int, int]]:
        """Where a stream's bytes are."""
        compound, size = self.compound, entry["size"]
        said, compound.problems = compound.problems, []
        if size < compound.mini_cutoff:
            unit, per = ole._MINI_SECTOR_SIZE, compound.sector_size // ole._MINI_SECTOR_SIZE
            found = [compound._offset(self._mini[n // per]) + n % per * unit
                     for n in compound._walk(entry["start"], "", -(-size // unit), len(self._mini) * per,
                                             lambda n: compound._next(n, self._minifat, compound.per_sector))]
        else:
            unit = compound.sector_size
            found = [compound._offset(n) for n in compound.chain(entry["start"], "", -(-size // unit))]
        compound.problems = said
        out: list[tuple[int, int]] = []
        for at in found:
            take = min(unit, size)
            size -= take
            if out and sum(out[-1]) == at:
                out[-1] = (out[-1][0], out[-1][1] + take)
            else:
                out.append((at, take))
        return out

    def read(self, places: list[tuple[int, int]]) -> bytes:
        return b"".join(bytes(self.compound.data[at:at + size]) for at, size in places)

    def named(self, path: str) -> bytes:
        """A stream by its name, in whatever case, or nothing."""
        entry = next((e for p, e in self.streams.items() if p.lower() == path.lower()), None)
        return self.read(self.places(entry)) if entry and entry["size"] <= _MOST_BYTES else b""


def package(native: bytes) -> tuple[str, bytes] | None:
    """(its name, the file) from an `Ole10Native` stream by Packager: a label,
    the path it came from, one it is unpacked to, and the file."""
    from .archives import _RUNNABLE_EXTENSIONS

    for start in (4, 0):
        body = native[start:]
        if len(body) < 2 or struct.unpack_from("<H", body)[0] != 2:
            continue
        label_end = body.find(b"\0", 2)
        path_end = body.find(b"\0", label_end + 1) if label_end > 0 else -1
        at = path_end + 5
        if path_end < 0 or at + 4 > len(body):
            continue
        temporary = struct.unpack_from("<I", body, at)[0]
        names = [body[2:label_end], body[label_end + 1:path_end], body[at + 4:at + 4 + temporary]]
        at += 4 + temporary
        if at + 4 > len(body):
            continue
        size = struct.unpack_from("<I", body, at)[0]
        said = [name for raw in names if (name := re.split(r"[\\/]", _text(raw, False))[-1])]
        # Three names, and nothing makes them agree. One that Windows runs is
        # what the others are there to cover.
        return (next((name for name in said if name.lower().endswith(_RUNNABLE_EXTENSIONS)), "")
                or next(iter(said), "package")), body[at + 4:at + 4 + size]
    return None


def _called(content: bytes, name: str) -> str:
    """With an ending by what it is, for one that has no name of its own."""
    return name + next((end for magic, end in _MAGIC.items() if content.startswith(magic)), ".bin")


def _text(raw: bytes, wide: bool) -> str:
    return raw.decode("utf-16-le" if wide else "cp1252", "replace").rstrip("\0").strip()


def _message(document: Document) -> Iterator[tuple[str, dict]]:
    """(name, stream) of each attachment."""
    by_name = {path.lower(): entry for path, entry in document.streams.items()}
    number = 0
    for path, entry in document.streams.items():
        found = _ATTACHED.match(path)
        if not found:
            continue
        number += 1

        def said(tags: tuple[str, ...], folder: str = found[1].lower()) -> str:
            for tag in tags:
                one = by_name.get(f"{folder}/__substg1.0_{tag}")
                if one and 0 < one["size"] <= 4096:
                    text = _text(document.read(document.places(one)), tag.endswith("f"))
                    if text:
                        return text
            return ""
        yield said(_NAMES) or f"attachment {number}{said(_KINDS)}", entry


def carried(document: Document, finder: Finder | None = None) -> Iterator[Carried]:
    """Every file in the document, one at a time."""
    count, room = 0, _MOST_BYTES
    top = {path.lower(): entry for path, entry in document.streams.items() if "/" not in path}

    def content(entry) -> tuple[bytes, list[tuple[int, int]]] | None:
        nonlocal count, room
        if count >= _MOST_CARRIED or entry["size"] > room:
            document.problems.append("office: it carries more than is read")
            return None
        count += 1
        room -= entry["size"]
        places = document.places(entry)
        return document.read(places), places

    if "encryptedpackage" in top and "encryptioninfo" in top:
        got = content(top["encryptedpackage"])
        if got:
            opened = unlock.package(document.named("EncryptionInfo"), got[0], finder)
            if opened is not None:
                yield Carried("decrypted document", "decrypted", opened, got[1])
        return
    book = top.get("workbook")
    if book is not None and book["size"] <= room:
        places = document.places(book)
        body = document.read(places)
        if any(kind == unlock._FILEPASS for kind, _, _ in unlock._records(body[:65536])):
            opened = unlock.workbook(body, finder)
            if opened is not None:
                # The same file, with that stream as it would be without.
                whole = bytearray(document.compound.data[:])
                at = 0
                for start, size in places:
                    whole[start:start + size] = opened[at:at + size]
                    at += size
                yield Carried("decrypted document", "decrypted", bytes(whole), places)
                return              # which has all the rest in it as well
    for number, (path, entry) in enumerate(document.streams.items(), start=1):
        leaf = path.rpartition("/")[2].lower()
        if leaf not in ("\x01ole10native", "package") or not entry["size"]:
            continue
        got = content(entry)
        if got is None:
            return
        found = package(got[0]) if leaf != "package" else None
        if found:
            yield Carried(found[0], "package", found[1], got[1])
        elif leaf == "package" or got[0][4:12] == ole.OLE_MAGIC or got[0][4:8] in (b"PK\x03\x04", b"%PDF"):
            body = got[0] if leaf == "package" else got[0][4:]
            yield Carried(_called(body, f"object {number}"), "object", body, got[1])
    for name, entry in _message(document):
        got = content(entry) if entry["size"] else None
        if got:
            yield Carried(name, "attachment", got[0], got[1])
    slides = top.get("powerpoint document")
    if slides is not None and slides["size"] <= room and "encryptedsummary" not in top:
        places = document.places(slides)
        where: list[tuple[int, int]] = []
        for number, body in enumerate(ppt.objects(document.read(places), _MOST_CARRIED, 16 << 20, [], 64 << 20,
                                                   where), start=1):
            yield Carried(f"object {number}.ole", "object", body, _within(places, *where[-1]))


def _within(places: list[tuple[int, int]], start: int, length: int) -> list[tuple[int, int]]:
    """Where in the file a stretch of a stream is."""
    out = []
    for at, size in places:
        if start < size and length > 0:
            take = min(size - start, length)
            out.append((at + start, take))
            length -= take
            start = 0
        else:
            start -= size
    return out


#: How much of what is found is kept for whoever opens it. More than that is
#: read again then.
_KEPT = 16 << 20


@dataclass
class Outline:
    """What there is to open and where, and why something stays shut."""

    some: bool = False
    places: list[tuple[int, int]] = field(default_factory=list)
    shut: str = ""
    kept: list[Carried] | None = field(default_factory=list)
    #: What a message says: its subject, and its text in two forms.
    said: list[str] = field(default_factory=list)
    finder: Finder | None = None


def outline(data, most_entries: int, finder: Finder | None = None) -> Outline:
    out = Outline(finder=finder)
    try:
        document = Document(data, most_entries)
    except ole.OleFormatError:
        return out              # the reader of the document says why
    size = 0
    try:
        for tag in _SAID:
            raw = document.named(f"__substg1.0_{tag}")[:1 << 20]
            if raw:
                out.said.append(raw.decode("utf-16-le", "replace") if tag.endswith("f") else raw.decode("utf-8", "replace"))
        for one in carried(document, finder):
            out.some = True
            out.places += one.places
            size += len(one.content)
            if size > _KEPT:
                out.kept = None
            if out.kept is not None:
                out.kept.append(one)
    except unlock.NotOpened as exc:
        out.shut = str(exc)
    return out
