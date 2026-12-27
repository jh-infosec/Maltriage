"""
What a self-extracting archive starts by itself once it is unpacked.

Whoever opens one starts a program they were not asked about, unless its maker
chose to ask. Four kinds say what in a place of their own, and all four are
used both by ordinary installers and to give a program one to carry:

  RAR        its comment, a script (`rar.script`)
  ZIP        the same script, in the archive's comment, by WinRAR
  7-Zip      settings as text, which its module looks for in the first 2 MB of
             the file, so not only in front of the archive. The module used by
             most knows more of them, among them `hidcon:`, which hides the
             window. With none at all, both start `setup.exe`
  IExpress   resources of the program: `RUNPROGRAM`, `POSTRUNPROGRAM`

What is found is given as counts, for the finding, and as text, which is
analysed as a member: a PowerShell command in it is read like any other.

7-Zip's part is after the source of its module (`SfxSetup.cpp`) and the
documentation of the modified one. IExpress comes with Windows and its format
is not published; its part is after what others have written about it.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Read = Callable[[int, int], bytes]

#: How far into a file 7-Zip's module looks for its settings, and how much of
#: them it reads.
_LOOKS, _MOST_SETTINGS = 2 << 20, 1 << 20
#: The module has these with a comma, so as not to find itself.
_BEGINS = re.compile(rb";!@Install@!UTF-8(?::Language:\d{1,5})?!")
_NEXT = re.compile(rb"\s{0,64}" + _BEGINS.pattern)
_ENDS = b";!@InstallEnd@!"
_MODULE = b",!@Install@!UTF-8!"
#: A comment, a setting, or anything else, a byte at a time.
_PAIR = re.compile(r';[^\n]*|([A-Za-z0-9_]{1,64})\s*=\s*"((?:[^"\\]|\\.)*)"|.', re.S)
_ESCAPE = re.compile(r'\\(["\\nt])')
#: What can stand in front of a command, in any order.
_PREFIXES = re.compile(r"(?i)(?:(?:hidcon|nowait|forcenowait|waitall|sfxwaitall|sfxelevation|runas|"
                       r"x64|x86|(?:shc|del)\d*|fm[^:\\/\s]{1,40}):)+")
_MOST_BLOCKS = 16


def from_script(script: dict[str, list[str]]) -> dict[str, Any]:
    """Counts for WinRAR's script, in a RAR or a ZIP."""
    starts = [v for k in ("setup", "presetup", "setupcode") for v in script.get(k, []) if v]
    return {"starts": len(starts), "deletes": len(script.get("delete", [])),
            "silent": script.get("silent", ["0"])[-1] not in ("", "0")}


def _settings(text: str) -> list[tuple[str, str]]:
    out = []
    for match in _PAIR.finditer(text):
        if match[1]:
            value = _ESCAPE.sub(lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), match[2])
            out.append((match[1].lower(), value.strip()))
    return out


def seven_zip(read: Read, archive: int) -> tuple[dict[str, Any], bytes, bool]:
    """Counts, the settings as they are, and whether the program is one of
    7-Zip's modules, for a file with a 7z at `archive`."""
    data = read(0, _LOOKS)
    is_module = _MODULE in data
    found = _BEGINS.search(data)
    if not found and archive > _LOOKS:
        # Further than the module looks, but where it is meant to be.
        data = read(max(0, archive - _MOST_SETTINGS), min(archive, _MOST_SETTINGS))
        found = _BEGINS.search(data)
    texts: list[bytes] = []
    while found and len(texts) < _MOST_BLOCKS:
        # One for each language, one behind the other, when there are more.
        end = data.find(_ENDS, found.end(), found.end() + _MOST_SETTINGS)
        if end < 0 or b"\0" in data[found.end():end]:
            break
        texts.append(data[found.end():end])
        found = _NEXT.match(data, end + len(_ENDS))
    said: dict[str, Any] = {"starts": 0, "hidden": False, "silent": False, "deletes": 0}
    for text in texts:
        pairs = _settings(text.decode("utf-8", "replace"))
        first = dict(reversed(pairs))
        commands = [v for k, v in pairs if k in ("runprogram", "executefile") and v]
        before = [_PREFIXES.match(v) for v in commands]
        said["starts"] = max(said["starts"], len(commands))
        said["hidden"] |= any(m and "hidcon:" in m[0].lower() for m in before)
        said["silent"] |= (first.get("guimode") == "2" or first.get("progress", "").lower() == "no") \
            and not first.get("beginprompt")
        said["deletes"] = max(said["deletes"], sum(k == "delete" and bool(v) for k, v in pairs)
                              + (first.get("selfdelete") == "1"))
    whole = b"\r\n".join(text.strip() for text in texts)
    return said, whole, is_module


#: What IExpress keeps the commands in: started once unpacked and after that,
#: and what is started instead when it is told to be quiet.
_COMMANDS = ("RUNPROGRAM", "POSTRUNPROGRAM", "ADMQCMD", "USRQCMD")
IEXPRESS = (*_COMMANDS, "SHOWWINDOW", "CABINET")


def iexpress(values: dict[str, bytes]) -> tuple[dict[str, Any], bytes]:
    """Counts and text for a program with the resources IExpress has."""
    if "CABINET" not in values or "RUNPROGRAM" not in values:
        return {}, b""
    lines = []
    for name in _COMMANDS:
        command = values.get(name, b"").partition(b"\0")[0].strip()
        if command and command.lower() != b"<none>":
            lines.append((name, command))
    return ({"starts": sum(name in _COMMANDS[:2] for name, _ in lines), "deletes": 0, "silent": False,
             "hidden": values.get("SHOWWINDOW", b"")[:4] == b"\x01\0\0\0"},
            b"".join(name.encode() + b"=" + command + b"\r\n" for name, command in lines))


def describe(found: dict[str, Any]) -> str:
    """In words, without what is started."""
    how = ", and shows nothing while it does" if found.get("silent") else \
        ", with its window hidden" if found.get("hidden") else ""
    return f"once unpacked the archive starts {found['starts']} program(s) or command(s) by itself{how}"
