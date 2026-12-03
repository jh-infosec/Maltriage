"""
Compiled HTML Help: the files in a `.chm`, and what its pages ask hh.exe to do.

A help file is a small archive (MS-ITSF): a header, a directory of chunks
listing every file by name, an uncompressed section and one LZX-compressed
section. Windows opens it with hh.exe, which renders its pages with the
browser engine and lets them script ActiveX, so a `.chm` has been a delivery
format for as long as it has existed and still is (T1218.001): a page that
runs VBScript, or an HTML Help ActiveX control told to open a "shortcut" that
is really `cmd.exe` with arguments.

This module reads the directory and both sections and hands each file back,
by name, for `archives.py` to stage as a member. Pages are then analysed as
children like any other file (the script reader decides what language a page
is), and two shapes are read here because only the container sees them:

  * an HTML Help control (`clsid:adb880a6-d8ff-11cf-9377-00aa003b7a11`)
    whose `Command` is `ShortCut`, which runs the program its `Item1`
    names, with no script at all;
  * a program inside the help file.

Nothing is executed and nothing is rendered.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

from . import lzx

MAGIC = b"ITSF"
_CONTENT = "::DataSpace/Storage/MSCompressed/Content"
_CONTROL = "::DataSpace/Storage/MSCompressed/ControlData"
_MAX_ENTRIES = 65536
_MAX_CHUNKS = 65536


@dataclass
class Entry:
    name: str
    section: int
    offset: int
    length: int


class ChmError(ValueError):
    """Not a help file this reader can open."""


def _encint(data: bytes, at: int, end: int) -> tuple[int, int]:
    """A CHM variable-length integer: seven bits a byte, high bit continues."""
    value = 0
    for count in range(10):
        if at >= end:
            raise ChmError("a directory entry runs off its chunk")
        byte = data[at]
        at += 1
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, at
    raise ChmError("a directory number is longer than any file")


def directory(data: bytes, problems: list[str]) -> tuple[list[Entry], int]:
    """Every entry in the directory, and where section 0's data starts."""
    if data[:4] != MAGIC or len(data) < 0x58:
        raise ChmError("no ITSF header")
    version = struct.unpack_from("<I", data, 4)[0]
    header_length = struct.unpack_from("<I", data, 8)[0]
    dir_offset, dir_length = struct.unpack_from("<QQ", data, 0x48)
    if version >= 3 and header_length >= 0x60 and len(data) >= 0x60:
        content_offset = struct.unpack_from("<Q", data, 0x58)[0]
    else:
        content_offset = dir_offset + dir_length
    if dir_offset + 0x54 > len(data) or data[dir_offset:dir_offset + 4] != b"ITSP":
        raise ChmError("no ITSP directory header where the header says")
    itsp_length, _, chunk_size = struct.unpack_from("<III", data, dir_offset + 8)
    chunks = struct.unpack_from("<I", data, dir_offset + 0x2C)[0]
    if chunk_size < 0x20 or chunk_size > 0x100000:
        raise ChmError(f"a directory chunk size of {chunk_size} bytes")
    if chunks > _MAX_CHUNKS:
        problems.append(f"chm: {chunks} directory chunks, only the first {_MAX_CHUNKS} read")
        chunks = _MAX_CHUNKS
    entries: list[Entry] = []
    first = dir_offset + itsp_length
    for index in range(chunks):
        at = first + index * chunk_size
        if at + chunk_size > len(data):
            problems.append("chm: the directory runs past the end of the file")
            break
        if data[at:at + 4] != b"PMGL":
            continue
        free = struct.unpack_from("<I", data, at + 4)[0]
        end = at + chunk_size - min(free, chunk_size - 0x14)
        pos = at + 0x14
        try:
            while pos < end:
                name_length, pos = _encint(data, pos, end)
                if pos + name_length > end:
                    raise ChmError("a name runs off its chunk")
                name = data[pos:pos + name_length].decode("utf-8", "replace")
                pos += name_length
                section, pos = _encint(data, pos, end)
                offset, pos = _encint(data, pos, end)
                length, pos = _encint(data, pos, end)
                entries.append(Entry(name, section, offset, length))
                if len(entries) >= _MAX_ENTRIES:
                    problems.append(f"chm: more than {_MAX_ENTRIES} entries; the rest were not read")
                    return entries, content_offset
        except ChmError as exc:
            problems.append(f"chm: {exc}")
    return entries, content_offset


def _section0(data: bytes, content_offset: int, entry: Entry) -> bytes | None:
    start = content_offset + entry.offset
    if entry.length < 0 or start + entry.length > len(data):
        return None
    return data[start:start + entry.length]


def _control(raw: bytes) -> tuple[int, int]:
    """Window bits and reset interval (in frames) from LZXC control data."""
    if len(raw) < 24 or raw[4:8] != b"LZXC":
        raise ChmError("no LZXC control data")
    version, reset, window = struct.unpack_from("<III", raw, 8)
    if version == 2:
        reset *= lzx.FRAME
        window *= lzx.FRAME
    if window <= 0 or window & (window - 1) or reset % lzx.FRAME:
        raise ChmError("LZX control data that describes no window")
    return window.bit_length() - 1, reset // lzx.FRAME


def _uncompressed_length(entries: dict[str, Entry], data: bytes, content_offset: int) -> int | None:
    """The compressed section's length from its reset table, when there is one."""
    for name, entry in entries.items():
        if name.startswith("::DataSpace/Storage/MSCompressed/Transform/") and name.endswith(
                "/InstanceData/ResetTable"):
            raw = _section0(data, content_offset, entry)
            if raw and len(raw) >= 0x28:
                return struct.unpack_from("<Q", raw, 0x10)[0]
    return None


@dataclass
class Member:
    name: str
    data: bytes


def members(data: bytes, limit: int, problems: list[str]) -> list[Member]:
    """Every user file in the help file, with its bytes as far as `limit`."""
    entries, content_offset = directory(data, problems)
    by_name = {e.name: e for e in entries}
    wanted = [e for e in entries
              if e.name.startswith("/") and not e.name.endswith("/")
              and not e.name.startswith(("/#", "/$")) and e.length > 0]
    compressed = b""
    if any(e.section == 1 for e in wanted):
        content, control = by_name.get(_CONTENT), by_name.get(_CONTROL)
        try:
            if content is None or control is None:
                raise ChmError("files are in the compressed section, which is missing")
            raw = _section0(data, content_offset, content)
            settings = _section0(data, content_offset, control)
            if raw is None or settings is None:
                raise ChmError("the compressed section runs past the end of the file")
            window_bits, reset = _control(settings)
            needed = max(e.offset + e.length for e in wanted if e.section == 1)
            total = _uncompressed_length(by_name, data, content_offset) or needed
            compressed, notes = lzx.decompress(raw, min(total, needed), window_bits, reset, limit)
            problems.extend(f"chm: {note}" for note in notes)
        except (ChmError, lzx.LzxError) as exc:
            problems.append(f"chm: {exc}")
    out = []
    for entry in wanted:
        if entry.section == 0:
            body = _section0(data, content_offset, entry)
        elif entry.section == 1:
            body = compressed[entry.offset:entry.offset + entry.length] if compressed else None
            if body is not None and len(body) < entry.length:
                problems.append("chm: a file is longer than what was decompressed")
        else:
            body = None
        if body is None:
            problems.append(f"chm: a file in section {entry.section} could not be read")
            continue
        out.append(Member(entry.name.lstrip("/"), body))
    return out


#: The HTML Help ActiveX control, which a page can tell to run a program.
_HHCTRL = re.compile(rb"(?is)<object\b[^>]*classid\s*=\s*[\"']?clsid:adb880a6-d8ff-11cf-9377-00aa003b7a11[^>]*>(.*?)</object>")
_PARAM = re.compile(rb"(?is)<param\b[^>]*\bname\s*=\s*[\"']?([\w]+)[\"']?[^>]*\bvalue\s*=\s*[\"']([^\"']*)[\"']")
_PROGRAMS = ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe",
             "regsvr32.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "certutil.exe",
             "bitsadmin.exe", "cmd", "powershell", "mshta", "rundll32", "regsvr32")


def shortcut_commands(page: bytes) -> list[str]:
    """For each HTML Help control in a page told to run a shortcut, the
    program it names if it is a known interpreter, else "a program"."""
    found = []
    for block in _HHCTRL.finditer(page[:4 << 20]):
        params = {name.lower(): value for name, value in _PARAM.findall(block.group(1))}
        if params.get(b"command", b"").strip().lower().startswith(b"shortcut"):
            item = params.get(b"item1", b"").decode("latin-1").split(",")
            program = item[1].strip().strip('"').replace("\\", "/").rsplit("/", 1)[-1].lower() \
                if len(item) > 1 else ""
            found.append(program if program in _PROGRAMS else "a program")
    return found
