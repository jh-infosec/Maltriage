"""
JavaScript whose strings are kept in a table, put back where they are used.

The obfuscator most used on JavaScript, by libraries and by malware alike,
moves every string into one array, turns the array until a sum comes out
right, and asks for each string by a number: `s[_0x2cfd(0x169)]`. The array
can be in base64 of an alphabet of its own, or encrypted with RC4 under a key
written in each call. Of 60 scripts it made, 15 were held (v0.7.39).

All of that is in the text, and none of it is run here:

  the table       a function returning an array, or an array in a variable
  the reader      a function that takes a number off its argument and looks
                  that up in the table, and what else is another name for it
                  or calls it with a sum
  the turning     some strings start with the digits the sum is made of. The
                  number of turns that puts one under every call that is read
                  as a number is the right one
  the strings     as they are, in base64, or under the key in the call

A script this does not read is left as it is.
"""

from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import unquote

_NAME = r"[\w$]{1,40}"
_NUMBER = r"(?:0x[0-9a-fA-F]{1,8}|\d{1,10})"
_STRING = r"(?:'(?:[^'\\\r\n]|\\.){0,4000}'|\"(?:[^\"\\\r\n]|\\.){0,4000}\")"
_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
_STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_TO_STANDARD = str.maketrans(_ALPHABET, _STANDARD)

#: Tables read, strings in one, calls put back, and bytes decrypted.
_MOST_TABLES, _MOST_STRINGS, _MOST_CALLS, _MOST_DECRYPTED = 8, 50_000, 200_000, 4 << 20

_TABLE = re.compile(rf"function\s+({_NAME})\(\)\s*\{{\s*(?:var|const|let)\s+({_NAME})\s*=\s*\[(?=\s*['\"])"
                    rf"|(?:var|const|let)\s+({_NAME})\s*=\s*\[(?=\s*['\"])")
_ITEM = re.compile(rf"\s*({_STRING})\s*(,|\])")
_READER = re.compile(
    rf"(?:function\s+({_NAME})|({_NAME})\s*=\s*function\s*(?:{_NAME})?)\s*\(\s*({_NAME})\s*(?:,\s*{_NAME}\s*)?\)"
    rf"\s*\{{\s*\3\s*=\s*\3\s*-\s*\(?['\"]?(-?\s?{_NUMBER})['\"]?\)?\s*[;,]")
_OTHER_NAME = re.compile(rf"({_NAME})\s*=\s*({_NAME})\s*[,;)]")
_WRAPPER = re.compile(rf"function\s+({_NAME})\(([\w$,\s]{{0,400}})\)\s*\{{\s*return\s+({_NAME})\(([^(){{}};]{{0,400}})\);?\s*\}}")
_ARGUMENT = re.compile(rf"\s*(?:({_NAME})\s*(?:([-+])\s*\(?\s*(-?)\s*({_NUMBER})\)?)?|(-?)\s*({_NUMBER}))\s*\Z")
_CONSTANT = re.compile(rf"\s*(?:(-?)\s*['\"]?({_NUMBER})['\"]?|({_STRING}))\s*(,|\Z)")
_CALL = re.compile(rf"(?<![\w$.])({_NAME})\(((?:\s*(?:-?\s*{_NUMBER}|{_STRING})\s*,?){{1,12}})\)")
_TURNED_BY = re.compile(rf"\}}\s*\)?\s*\(\s*({_NAME})\s*,\s*({_NUMBER})\s*\)")
_RC4 = re.compile(r"%\s*(?:0x100|256)\b")
_ESCAPED = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))", re.S)
_MEMBER = re.compile(r"(?<=[\w$\])])\[\s*['\"]([A-Za-z_$][\w$]{0,60})['\"]\s*\]")


def _text(literal: str) -> str:
    plain = {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}
    return _ESCAPED.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)) if m.group(1) or m.group(2)
                        else plain.get(m.group(3), m.group(3)), literal[1:-1])


def _int(text: str) -> int:
    text = text.replace(" ", "")
    return int(text, 16) if "x" in text else int(text)


def _unbase64(text: str) -> bytes | None:
    text = text.translate(_TO_STANDARD).rstrip("=")
    if len(text) % 4 == 1:
        return None
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except ValueError:
        return None


def _rc4(data: str, key: str) -> str:
    box, j = list(range(256)), 0
    codes = [ord(c) for c in key]
    for i in range(256):
        j = (j + box[i] + codes[i % len(codes)]) % 256
        box[i], box[j] = box[j], box[i]
    out, i, j = [], 0, 0
    for char in data:
        i = (i + 1) % 256
        j = (j + box[i]) % 256
        box[i], box[j] = box[j], box[i]
        out.append(chr(ord(char) ^ box[(box[i] + box[j]) % 256]))
    return "".join(out)


class _Table:
    def __init__(self, strings: list[str]):
        self.strings, self.turns = strings, 0
        self.known: dict[tuple[int, str | None], str | None] = {}

    def read(self, at: int, key: str | None, encoded: bool, budget: list[int]) -> str | None:
        if not 0 <= at < len(self.strings):
            return None
        at = (at + self.turns) % len(self.strings)
        if (at, key) in self.known:
            return self.known[(at, key)]
        text: str | None = self.strings[at]
        if encoded:
            data = _unbase64(text)
            text = unquote("".join(f"%{b:02x}" for b in data)) if data is not None else None
            if text is not None and key:
                budget[0] -= len(text)
                text = _rc4(text, key) if budget[0] > 0 else None
        self.known[(at, key)] = text
        return text


def _tables(text: str) -> dict[str, _Table]:
    found: dict[str, _Table] = {}
    for match in _TABLE.finditer(text):
        strings, at = [], match.end()
        while len(strings) < _MOST_STRINGS:
            item = _ITEM.match(text, at)
            if not item:
                break
            strings.append(_text(item.group(1)))
            at = item.end()
            if item.group(2) == "]":
                break
        if len(strings) >= 2 and text[at - 1:at] == "]":
            found[match.group(1) or match.group(3)] = _Table(strings)
        if len(found) >= _MOST_TABLES:
            break
    return found


class _Reader:
    """A function that looks a string up, and how to get its number and key
    from what it is called with: (which argument, what is added to it)."""

    def __init__(self, table: str, encoded: bool, number: tuple[int | None, int],
                 key: tuple[int | None, int]):
        self.table, self.encoded, self.number, self.key = table, encoded, number, key

    def called(self, arguments: list[Any]) -> tuple[int, str | None] | None:
        which, added = self.number
        value = arguments[which] if which is not None and which < len(arguments) else 0
        if which is not None and not isinstance(value, int):
            return None
        key = arguments[self.key[0]] if self.key[0] is not None and self.key[0] < len(arguments) else None
        return value + added, key if isinstance(key, str) else None


def _readers(text: str, tables: dict[str, _Table]) -> dict[str, _Reader]:
    found: dict[str, _Reader] = {}
    names = "|".join(map(re.escape, tables))
    uses = re.compile(rf"(?<![\w$])({names})(?:\(\)|\[)")
    for match in _READER.finditer(text):
        used = uses.search(text, match.end(), match.end() + 400)
        if used:
            body = text[match.end():match.end() + 6000]
            found[match.group(1) or match.group(2)] = _Reader(
                used.group(1), _ALPHABET in body, (0, -_int(match.group(4))),
                # A key only where there is something to use it.
                (1 if _RC4.search(body) else None, 0))
    if not found:
        return found
    # Other names and calls through a sum, until there are no more.
    wrappers = list(_WRAPPER.finditer(text))
    names_given = [m.groups() for m in _OTHER_NAME.finditer(text)]
    for _ in range(8):
        before = len(found)
        for name, meant in names_given:
            if meant in found and name not in found:
                found[name] = found[meant]
        for match in wrappers:
            name, parameters, meant, arguments = match.groups()
            inner = found.get(meant)
            if inner is None or name in found:
                continue
            order = [p.strip() for p in parameters.split(",")]
            given: list[tuple[int | None, int] | None] = []
            for argument in arguments.split(","):
                part = _ARGUMENT.match(argument)
                if part and part.group(1) and part.group(1) in order:
                    added = _int(part.group(4)) * (-1 if part.group(3) else 1) if part.group(4) else 0
                    given.append((order.index(part.group(1)), -added if part.group(2) == "-" else added))
                elif part and part.group(6):
                    given.append((None, _int(part.group(6)) * (-1 if part.group(5) else 1)))
                else:
                    given.append(None)
            which, added = inner.number
            number = given[which] if which is not None and which < len(given) else None
            if number is None:
                continue
            key = inner.key[0]
            found[name] = _Reader(inner.table, inner.encoded, (number[0], number[1] + added),
                                  given[key] if key is not None and key < len(given) and given[key]
                                  else (None, 0))
        if len(found) == before:
            break
    return found


def _constants(arguments: str) -> list[Any] | None:
    out, at = [], 0
    while at < len(arguments):
        part = _CONSTANT.match(arguments, at)
        if not part:
            return None
        out.append(_text(part.group(3)) if part.group(3) is not None
                   else _int(part.group(2)) * (-1 if part.group(1) else 1))
        at = part.end()
        if not part.group(4):
            break
    return out


def _turn(text: str, name: str, table: _Table, readers: dict[str, _Reader], budget: list[int]) -> None:
    """Find how far the table is turned before anything is read from it."""
    asked = []
    for match in re.finditer(r"parseInt\(", text):
        call = _CALL.match(text, match.end())
        reader = readers.get(call.group(1)) if call else None
        if reader is None or reader.table != name:
            continue
        arguments = _constants(call.group(2))
        wanted = reader.called(arguments) if arguments else None
        if wanted and wanted not in [a[:2] for a in asked]:
            asked.append((*wanted, reader.encoded))
        if len(asked) >= 12:
            break
    if len(asked) >= 3:
        for turns in range(len(table.strings)):
            table.turns = turns
            if all((table.read(at, key, encoded, budget) or "x")[:1].isdigit()
                   for at, key, encoded in asked):
                return
            if budget[0] <= 0:
                break
        table.turns = 0
        return
    # Older: turned a number of times that is written down.
    for match in _TURNED_BY.finditer(text):
        if match.group(1) == name:
            table.turns = _int(match.group(2)) % len(table.strings)
            return


def restore(text: str) -> tuple[str, int]:
    """`text` with the strings of its tables where they are asked for, and
    how many were put back."""
    tables = _tables(text)
    if not tables:
        return text, 0
    readers = _readers(text, tables)
    if not readers:
        return text, 0
    budget = [_MOST_DECRYPTED]
    for name, table in tables.items():
        _turn(text, name, table, readers, budget)
    count = [0]

    def put(match: re.Match) -> str:
        reader = readers.get(match.group(1))
        if reader is None or count[0] >= _MOST_CALLS:
            return match.group()
        arguments = _constants(match.group(2))
        wanted = reader.called(arguments) if arguments else None
        found = tables[reader.table].read(*wanted, reader.encoded, budget) if wanted else None
        if found is None:
            return match.group()
        count[0] += 1
        return "'" + found.replace("\r", " ").replace("\n", " ").replace("'", '"') + "'"

    text = _CALL.sub(put, text)
    return _MEMBER.sub(r".\1", text) if count[0] else text, count[0]
