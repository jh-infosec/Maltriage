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

And they say what is to start later (v0.7.43): services, programs that start
when somebody signs in, and settings that make Windows start one in place of
another or have Defender look away. Those are kinds and counts; the command
lines among them are given as a file too.

All of it is text that Windows Installer puts together first: `[NAME]` is what
a property holds and `[\\x]` is an x, so a command can be in pieces that say
nothing one by one. It is put together here as well (v0.7.51).
"""

from __future__ import annotations

import re
import struct
from typing import Any, Callable

_LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
#: What a table's name starts with.
_TABLE = "\u4840"
_SIGNATURE = "\x05DigitalSignature"
_MOST_SIGNATURE = 1 << 16

#: The tables an action is put together from.
_WANTED = ("_StringPool", "_StringData", "_Columns", "CustomAction", "Property",
           "Registry", "ServiceInstall", "Shortcut", "Directory", "Component", "File",
           "DuplicateFile", "MoveFile", "MsiServiceConfigFailureActions", "ServiceConfig")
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


def _said(tables: dict[str, Any]) -> tuple[Callable[[int], str], int]:
    """What each number stands for, kept with the tables once it is read."""
    if "strings" not in tables:
        tables["strings"] = _strings(tables.get("_StringPool", b""), tables.get("_StringData", b""))
    strings, number = tables["strings"]
    return lambda n: strings[n] if n < len(strings) else "", number


def _columns(table: bytes, widths: list[int]) -> list[list[int]]:
    """A table is kept a column at a time."""
    rows = len(table) // sum(widths)
    out, at = [], 0
    for width in widths:
        out.append([int.from_bytes(table[at + n * width:at + (n + 1) * width], "little")
                    for n in range(rows)])
        at += rows * width
    return out


#: `[\\x]`: that character, whatever it is, and nothing else of what is there.
_ESCAPED = re.compile(r"\[\\(.)[^\]]*\]", re.DOTALL)
_NAMED, _GROUP = re.compile(r"\[([^\[\]]*)\]"), re.compile(r"\{([^{}]*)\}")
_PROPERTY = re.compile(r"[A-Za-z_][\w.]*")
#: Folders every computer has, which a package need not list to use.
_FOLDERS = frozenset(f"{name}Folder" for name in (
    "AdminTools", "AppData", "CommonAppData", "CommonFiles64", "CommonFiles", "Desktop", "Favorites", "Fonts",
    "LocalAppData", "MyPictures", "NetHood", "Personal", "PrintHood", "ProgramFiles64", "ProgramFiles",
    "ProgramMenu", "Recent", "SendTo", "StartMenu", "Startup", "System16", "System64", "System", "Temp",
    "Template", "Windows")) | {"WindowsVolume"}
#: Brackets that are to stay, for as long as others are being replaced.
_HIDE = str.maketrans("[]{}", "\ue0f0\ue0f1\ue0f2\ue0f3")
_SHOW = str.maketrans("\ue0f0\ue0f1\ue0f2\ue0f3", "[]{}")
_MOST_TEXT, _MOST_TEXTS, _MOST_DEPTH, _MOST_WAYS = 1 << 16, 1 << 22, 16, 4


class _Formatted:
    """Text as Windows Installer puts it together.

    A property has the value the package gives it, or one that an action sets
    later. Which of them it has when the text is used depends on what was run
    before, so a text can come out in more than one way. A name that means
    nothing is nothing, as it is to Windows; a folder's name is kept.
    """

    def __init__(self, values: dict[str, list[tuple[bool, str]]], folders: set[str]):
        self._values, self._folders = values, folders
        self._left = _MOST_TEXTS
        #: What each has come to, or is about to: one that needs itself has
        #: nothing to give.
        self._known: dict[tuple[str, int], str] = {}

    def __call__(self, text: str) -> list[str]:
        """Each way it can come out."""
        if "[" not in text or self._left <= 0:
            return [text]
        out: list[str] = []
        for way in range(_MOST_WAYS):
            made = self._put(text, way, 0).translate(_SHOW)
            if made not in out:
                out.append(made)
        return out

    def _put(self, text: str, way: int, depth: int) -> str:
        """With the brackets that are left hidden."""
        text = _ESCAPED.sub(lambda m: m[1].translate(_HIDE), text)
        # Braces hold what is left out when a name in them is nothing.
        text = _GROUP.sub(lambda m: self._group(m[1], way, depth), text)
        made = self._names(text, way, depth)[0]
        self._left -= len(text) + len(made)
        return made

    def _group(self, text: str, way: int, depth: int) -> str:
        if "[" not in text:
            return ("{" + text + "}").translate(_HIDE)
        made, whole = self._names(text, way, depth)
        return made if whole else ""

    def _names(self, text: str, way: int, depth: int) -> tuple[str, bool]:
        """With every name replaced, from the inside out, and whether none of
        them was nothing."""
        whole, size = True, 0

        def replace(match: re.Match) -> str:
            nonlocal whole, size
            made = self._value(match[1].translate(_SHOW), way, depth)
            whole &= bool(made)
            size += len(made)
            return made if size <= _MOST_TEXT else ""
        for _ in range(_MOST_DEPTH):
            text, found = _NAMED.subn(replace, text)
            if not found:
                break
        return text, whole

    def _value(self, name: str, way: int, depth: int) -> str:
        if name[:1] == "%":
            return f"%{name[1:]}%"
        if name == "~":
            return " "
        values = self._values.get(name)
        if not _PROPERTY.fullmatch(name) or (not values and (not self._folders or name in self._folders)):
            return f"[{name}]".translate(_HIDE)
        if not values or depth >= _MOST_DEPTH or self._left <= 0:
            return ""
        if (name, way) not in self._known:
            self._known[name, way] = ""
            # What a table gives is as it is; what an action sets is put together.
            given, value = values[min(way, len(values) - 1)]
            self._known[name, way] = value.translate(_HIDE) if given else self._put(value, way, depth + 1)
        return self._known[name, way]


def _formatted(tables: dict[str, bytes]) -> _Formatted:
    values: dict[str, list[tuple[bool, str]]] = {}
    for row in _rows(tables, "Property", ("Property", "Value")):
        values.setdefault(str(row["Property"]), []).append((True, str(row["Value"])))
    for kind, source, target in _custom_actions(tables):
        if kind == 0x33:
            values.setdefault(source, []).append((False, target))
    try:
        folders = {str(row.get("Directory", "")) for row in _rows(tables, "Directory")}
    except ValueError:
        folders = set()
    return _Formatted(values, folders and folders | _FOLDERS)


def _custom_actions(tables: dict[str, bytes]) -> list[tuple[int, str, str]]:
    """(kind, source, target) of each."""
    say, number = _said(tables)
    named = _columns(tables.get("_Columns", b""), [number, 2, number, 2])
    mine = sum(say(name) == "CustomAction" for name in named[0])
    # The fifth, when there is one, is 32 bits of flags.
    widths = [number, 2, number, number] + [4] * (mine == 5)
    if mine not in (0, 4, 5):
        raise ValueError(f"a table of actions with {mine} columns")
    rows = list(zip(*_columns(tables.get("CustomAction", b""), widths)))[:_MOST_ACTIONS]
    return [((kind ^ 0x8000) & 0x3F, say(source), say(target)) for _, kind, source, target, *_ in rows]


def actions(tables: dict[str, bytes]) -> list[tuple[str, str]]:
    """(file name, text) of what the package runs and has no file for: each
    script by its language, and every command line, one to a line."""
    formatted = _formatted(tables)
    values = {str(row["Property"]): str(row["Value"])
              for row in _rows(tables, "Property", ("Property", "Value"))}
    scripts, commands = [], []
    for kind, source, text in _custom_actions(tables):
        what = kind & 7
        if what in (5, 6) and kind & 0x30 == 0x30:      # the script is a property's value
            text = values.get(source, "")
        elif what in (5, 6) and kind & 0x30 != 0x20:    # a file or a stream of its own
            continue
        if what in (5, 6) and text.strip():
            scripts.append((f"action {len(scripts) + 1}.{'js' if what == 5 else 'vbs'}", text))
        elif kind == 0x33 or what == 2:
            # A property set for a later command to use, or a command: with
            # the program first, where that is a property's value.
            commands += formatted(f"[{source}] {text}" if kind == 0x32 else text)
    lines = "\n".join(line.strip() for line in commands if line.strip())
    return scripts + ([("commands.txt", lines)] if lines else [])


def _rows(tables: dict[str, bytes], wanted: str, known: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """The rows of a table, by the names of its columns: a string for those
    that are one, a number for the rest, by what `_Columns` says they are.
    `known` are the columns, all strings, of one that is always the same, and
    that is read however it ends."""
    body = tables.get(wanted, b"")
    if not body:
        return []
    say, number = _said(tables)
    columns = [(n, name, 0x800) for n, name in enumerate(known)] or sorted(
        (place ^ 0x8000, say(name), kind ^ 0x8000) for table, place, name, kind in
        zip(*_columns(tables.get("_Columns", b""), [number, 2, number, 2])) if say(table) == wanted)
    widths = [number if kind & 0x800 else 4 if kind & 0xFF == 4 else 2 for _, _, kind in columns]
    if not columns or (len(body) % sum(widths) and not known):
        raise ValueError(f"a {wanted} table that is not as its columns are")
    values = [[say(v) for v in found] if kind & 0x800 else
              [v - (0x8000 if width == 2 else 0x80000000) for v in found]
              for found, width, (_, _, kind) in zip(_columns(body, widths), widths, columns)]
    names = [name for _, name, _ in columns]
    return [dict(zip(names, row)) for row in zip(*values)][:_MOST_ROWS]


_MOST_ROWS = 200_000
#: Where a program is named that starts when somebody signs in.
_SIGN_IN = re.compile(r"\\(?:currentversion\\(?:policies\\explorer\\)?run(?:once(?:ex)?|services(?:once)?)?"
                      r"|active setup\\installed components\\[^\\]+)\\?$", re.IGNORECASE)
#: (what it does, the key, the name of the value). Nothing an installer needs:
#: each has Windows start one program in place of another, put a library into
#: every program, or look away.
_TAKES_OVER = tuple((what, re.compile(key, re.IGNORECASE), re.compile(name, re.IGNORECASE)) for what, key, name in (
    ("starts another program in place of one", r"\\image file execution options\\[^\\]+\\?$", r"^debugger$"),
    ("starts a program when another ends", r"\\silentprocessexit\\[^\\]+\\?$", r"^monitorprocess$"),
    ("changes what starts at sign-in in place of Windows' own", r"\\currentversion\\winlogon\\?$",
     r"^(?:shell|userinit|taskman|gpextensions)$"),
    ("puts a library into every program", r"\\currentversion\\windows\\?$", r"^appinit_dlls$"),
    ("has Defender leave something out", r"\\windows defender\\exclusions\\", r""),
    ("turns Defender off", r"\\windows defender(?:\\|$)", r"^disable(?:antispyware|antivirus|realtimemonitoring"
     r"|behaviormonitoring|onaccessprotection|ioavprotection|scanonrealtimeenable)$"),
    ("gives Windows a package of its own for passwords", r"\\control\\lsa\\?$",
     r"^(?:notification|authentication|security) packages$")))


def _startup_folders(tables: dict[str, Any]) -> Callable[[str], bool]:
    """Whether a folder, by its name in the package, is the one of what starts
    at sign-in: by the name Windows gives it, or by where it is."""
    try:
        rows = {str(row["Directory"]): row for row in _rows(tables, "Directory")}
    except (ValueError, KeyError):
        rows = {}

    def is_startup(name: str) -> bool:
        for _ in range(64):
            if name.lower() == "startupfolder":
                return True
            row = rows.get(name)
            if row is None:
                return False
            # `short|long`, and behind a colon where it is on the medium.
            called = str(row.get("DefaultDir", "")).partition(":")[0].rpartition("|")[2]
            parent = str(row.get("Directory_Parent", ""))
            if called != ".":
                above = rows.get(parent, {})
                return called.lower() == "startup" and (
                    parent.lower() == "programmenufolder"
                    or str(above.get("DefaultDir", "")).rpartition("|")[2].lower() == "programs")
            name = parent
        return False
    return is_startup


def starts(tables: dict[str, Any]) -> tuple[dict[str, int], dict[str, int], list[str]]:
    """({what will start by itself: how many}, {what is taken over: how
    many}, the command lines of either)."""
    later: dict[str, int] = {}
    taken: dict[str, int] = {}
    lines: list[str] = []
    formatted, is_startup = _formatted(tables), _startup_folders(tables)

    def count(where: dict[str, int], what: str) -> None:
        where[what] = where.get(what, 0) + 1

    for row in _rows(tables, "ServiceInstall"):
        # 2 with Windows, 0 and 1 before it; 3 is when it is asked for.
        if row.get("StartType") in (0, 1, 2):
            # 1 and 2 are drivers, which run with more rights than any program.
            count(later, "driver" if int(row.get("ServiceType", 0)) & 3 else "service")
        lines += formatted(str(row.get("Arguments", "")))
    for table, column in (("MsiServiceConfigFailureActions", "Command"), ("ServiceConfig", "ProgramCommandLine")):
        for row in _rows(tables, table):
            if row.get(column):
                count(later, "command for when a service fails")
                lines += formatted(str(row[column]))
    for row in _rows(tables, "Shortcut"):
        if is_startup(str(row.get("Directory_", ""))):
            count(later, "shortcut in the startup folder")
        target, given = str(row.get("Target", "")), str(row.get("Arguments", ""))
        if given:
            lines += formatted(f"{target} {given}" if target.startswith("[") else given)
    placed = {str(row.get("Component", "")) for row in _rows(tables, "Component")
              if is_startup(str(row.get("Directory_", "")))}
    for table, column in (("File", "Component_"), ("DuplicateFile", "DestFolder"), ("MoveFile", "DestFolder")):
        for row in _rows(tables, table):
            where = str(row.get(column, ""))
            if where in placed or (table != "File" and is_startup(where)):
                count(later, "file in the startup folder")
    for row in _rows(tables, "Registry"):
        ways = [formatted(str(row.get(column, ""))) for column in ("Key", "Name", "Value")]
        done = ""
        for way in range(max(map(len, ways))):
            key, name, value = (texts[min(way, len(texts) - 1)] for texts in ways)
            # One `#` says that a number follows, or with `%` a text with names
            # of folders in it; two are a text that starts with one.
            value = value[2:] if value.startswith("#%") else value
            what = next((what for what, where, called in _TAKES_OVER
                         if where.search(key) and called.search(name)), None)
            if what == "turns Defender off" and value.lstrip("#").strip() in ("", "0"):
                continue
            if what:
                lines.append(value)
                if not done:
                    count(taken, what)
            elif _SIGN_IN.search(key) and value:
                what = "program at sign-in"
                lines.append(value)
                if not done:
                    count(later, what)
            done = done or what or ""
    return later, taken, [line for line in lines if line.strip()]
