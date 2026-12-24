"""
The files in a Windows Installer package.

An MSI is a compound file, as an old Word document is: a small database in
some of its streams, and in the others the cabinet with what it installs, and
the programs and scripts it runs while it does. Until v0.7.40 only the
database's outside was looked at. The program an MSI runs with the system's
own rights before anything is installed was not opened, nor was the cabinet.

Each stream that is not one of the database's tables is given as where in the
file its bytes are, so that it is read like a file on a disk image and opened
like any other member. Their names are written two letters to a character,
and are read here.
"""

from __future__ import annotations

import struct

_LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
#: What a table's name starts with.
_TABLE = "\u4840"
_SIGNATURE = "\x05DigitalSignature"
_MOST_SIGNATURE = 1 << 16

Stream = tuple[str, int, list[tuple[int, int]]]


def is_package(head: bytes, read) -> bool:
    """By the class its root names, as Windows does."""
    from . import ole       # which needs `archives`, which needs this

    if head[:8] != ole.OLE_MAGIC or len(head) < 512:
        return False
    shift, first = struct.unpack_from("<H", head, 30)[0], struct.unpack_from("<I", head, 48)[0]
    if shift not in (9, 12):
        return False
    return read(((first + 1) << shift) + 80, 16) in ole._MSI_CLSIDS


def name_of(raw: str) -> str:
    out = []
    for letter in raw:
        code = ord(letter)
        if 0x3800 <= code < 0x4800:
            out.append(_LETTERS[code - 0x3800 & 63] + _LETTERS[code - 0x3800 >> 6])
        elif 0x4800 <= code < 0x4840:
            out.append(_LETTERS[code - 0x4800])
        else:
            out.append(letter)
    return "".join(out)


def streams(data, most: int) -> tuple[list[Stream], list[tuple[int, int]]]:
    """(name, size, where its bytes are) of each stream that is a file, and
    where the package's signature is. `data` is the file, or a map of it."""
    from . import ole

    compound = ole.CompoundFile(data, most)
    entries = compound.entries()
    root = entries[0] if entries else {}
    mini = compound.chain(root.get("start", ole.ENDOFCHAIN), "")
    minifat = compound.chain(compound.first_minifat, "")
    small, sector = ole._MINI_SECTOR_SIZE, compound.sector_size

    def places(entry) -> list[tuple[int, int]]:
        size = entry["size"]
        if size < compound.mini_cutoff:
            unit = small
            found = [compound._offset(mini[n * small // sector]) + n * small % sector
                     for n in compound._walk(entry["start"], "", -(-size // small),
                                             len(mini) * (sector // small),
                                             lambda n: compound._next(n, minifat,
                                                                      compound.per_sector))]
        else:
            unit = sector
            found = [compound._offset(n) for n in
                     compound.chain(entry["start"], "", -(-size // sector))]
        out: list[list[int]] = []
        for at in found:
            if out and at == sum(out[-1]):
                out[-1][1] += unit
            else:
                out.append([at, unit])
        # The last one is as long as the stream's size leaves it.
        over = len(found) * unit - size
        if out and over > 0:
            out[-1][1] -= over
        return [(at, length) for at, length in out]

    files: list[Stream] = []
    signature: list[tuple[int, int]] = []
    for path, index in ole._tree(entries, compound.problems):
        entry = entries[index]
        if entry["type"] != ole.TYPE_STREAM or not entry["size"]:
            continue
        if entry["name"] == _SIGNATURE and entry["size"] <= _MOST_SIGNATURE:
            signature = places(entry)
        if entry["name"][:1] in (_TABLE, "\x05"):
            continue
        files.append((name_of(path), entry["size"], places(entry)))
    files.sort(key=lambda stream: stream[2][:1])
    return files, signature
