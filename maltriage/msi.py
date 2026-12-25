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

The tables hold something that runs too (v0.7.41). An action can be a command
line, or a script that is nowhere but in a cell of the table, and Windows
runs either with no file to look at. Both are given as files of their own.
"""

from __future__ import annotations

import struct

_LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
#: What a table's name starts with.
_TABLE = "\u4840"
_SIGNATURE = "\x05DigitalSignature"
_MOST_SIGNATURE = 1 << 16

#: The tables an action is put together from.
_WANTED = ("_StringPool", "_StringData", "_Columns", "CustomAction", "Property")
_MOST_TABLE, _MOST_ACTIONS = 32 << 20, 4096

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


def package(head: bytes, data, most: int):
    """What `streams` finds, when this is a package: by its class, or by
    having a database's tables, whatever its class says (v0.7.42)."""
    from . import ole

    if not is_package(head, lambda at, size: bytes(data[at:at + size])) and not any(
            entry["name"][:1] == _TABLE for entry in ole.CompoundFile(data, most).entries()):
        return None
    return streams(data, most)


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


def streams(data, most: int) -> tuple[list[Stream], list[tuple[int, int]], list[Stream]]:
    """(name, size, where its bytes are) of each stream that is a file, where
    the package's signature is, and the same of the tables that say what the
    package runs. `data` is the file, or a map of it."""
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
    tables: list[Stream] = []
    for path, index in ole._tree(entries, compound.problems):
        entry = entries[index]
        if entry["type"] != ole.TYPE_STREAM or not entry["size"]:
            continue
        if entry["name"] == _SIGNATURE and entry["size"] <= _MOST_SIGNATURE:
            signature = places(entry)
        if entry["name"][:1] == _TABLE and (name := name_of(entry["name"][1:])) in _WANTED:
            tables.append((name, entry["size"], places(entry)))
        if entry["name"][:1] in (_TABLE, "\x05"):
            continue
        files.append((name_of(path), entry["size"], places(entry)))
    files.sort(key=lambda stream: stream[2][:1])
    return files, signature, tables


def _strings(pool: bytes, data: bytes) -> tuple[list[str], int]:
    """Every string of the database, by its number, and how many bytes a
    number takes where one is used."""
    if len(pool) < 4:
        return [], 2
    first = struct.unpack_from("<I", pool)[0]
    encoding = {0: "latin-1", 65001: "utf-8"}.get(first & 0xFFFF, f"cp{first & 0xFFFF}")
    out, at, index = [""], 0, 4
    while index + 4 <= len(pool):
        size, uses = struct.unpack_from("<HH", pool, index)
        index += 4
        if not size and uses and index + 4 <= len(pool):
            # Too long for its field, so the next four bytes are the length.
            size = struct.unpack_from("<I", pool, index)[0]
            index += 4
        raw = data[at:at + size]
        at += size
        try:
            out.append(raw.decode(encoding, "replace"))
        except LookupError:
            out.append(raw.decode("latin-1"))
    return out, 3 if first & 0x80000000 else 2


def _columns(table: bytes, widths: list[int]) -> list[list[int]]:
    """A table is kept a column at a time."""
    rows = len(table) // sum(widths)
    out, at = [], 0
    for width in widths:
        out.append([int.from_bytes(table[at + n * width:at + (n + 1) * width], "little")
                    for n in range(rows)])
        at += rows * width
    return out


def actions(tables: dict[str, bytes]) -> list[tuple[str, str]]:
    """(file name, text) of what the package runs and has no file for: each
    script by its language, and every command line, one to a line."""
    strings, number = _strings(tables.get("_StringPool", b""), tables.get("_StringData", b""))
    say = lambda n: strings[n] if n < len(strings) else ""
    named = _columns(tables.get("_Columns", b""), [number, 2, number, 2])
    mine = sum(say(name) == "CustomAction" for name in named[0])
    # The fifth, when there is one, is 32 bits of flags.
    widths = [number, 2, number, number] + [4] * (mine == 5)
    if mine not in (0, 4, 5):
        raise ValueError(f"a table of actions with {mine} columns")
    values = {say(key): say(value) for key, value in
              zip(*_columns(tables.get("Property", b""), [number, number]))}
    scripts, commands = [], []
    rows = list(zip(*_columns(tables.get("CustomAction", b""), widths)))[:_MOST_ACTIONS]
    for _, kind, source, target, *_ in rows:
        kind, text = (kind ^ 0x8000) & 0x3F, say(target)
        what = kind & 7
        if what in (5, 6) and kind & 0x30 == 0x30:      # the script is a property's value
            text = values.get(say(source), "")
        elif what in (5, 6) and kind & 0x30 != 0x20:    # a file or a stream of its own
            continue
        if what in (5, 6) and text.strip():
            scripts.append((f"action {len(scripts) + 1}.{'js' if what == 5 else 'vbs'}", text))
        elif kind == 0x33 or what == 2:
            # A property set for a later command to use, or a command: with
            # the program first, where that is a property's value.
            program = values.get(say(source), "") if kind == 0x32 else ""
            commands.append(f"{program} {text}".strip())
    lines = "\n".join(line for line in commands if line)
    return scripts + ([("commands.txt", lines)] if lines else [])
