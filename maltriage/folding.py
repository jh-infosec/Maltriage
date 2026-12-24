"""
What a script says once its strings are put back together.

An obfuscator changes how a command is written and not what it is: `IEX`
becomes `'I'+'EX'`, `I`E`X`, `[char]73+[char]69+[char]88` or
`"{1}{0}" -f 'EX','I'`, and no line of the script has a word anybody looks
for. Each of those has one meaning, which can be worked out from the text.
Until v0.7.38 none was: of 36 test scripts written these ways, 10 were held.

This is reading, not running. Nothing is evaluated: each spelling is a
pattern with a fixed rewriting, tried a few times over because they are used
on top of each other, on a text of bounded length. What a script works out
from its surroundings, or with arithmetic, is not found.

The folded text is never reported. It is read by the same rules as the text
itself, and what matters is what is in it and not in the text: a command
somebody took apart so that it would not be seen.
"""

from __future__ import annotations

import base64
import binascii
import re

from . import tables

#: Of the text folded, and of what a round may add to it.
_MOST, _MOST_ADDED = 2 << 20, 1 << 20
_ROUNDS = 3

_QUOTE = r"[\"']"
#: `'a' + 'b'`, `"a" & _` and a new line, `'a'` and `$x += 'b'` or `x = x & "b"`.
#: A `&` that starts a line is PowerShell calling something.
_JOINED = re.compile(rf"{_QUOTE}(?:\s{{0,80}}\+|[ \t]{{0,80}}&)\s{{0,80}}(?:_\s{{0,80}})?{_QUOTE}")
_ADDED = re.compile(
    rf"{_QUOTE}[ \t;]{{0,20}}[\r\n]\s{{0,80}}([$\w.]{{1,64}})\s{{0,8}}"
    rf"(?:[+.]=|=\s{{0,8}}\1\s{{0,8}}[+&.])\s{{0,8}}{_QUOTE}", re.I)
_LISTED = re.compile(rf"(?<=[A-Za-z0-9+/=_-]){_QUOTE}\s{{0,80}},\s{{0,80}}{_QUOTE}(?=[A-Za-z0-9+/=_-])")

_CHAR = re.compile(r"\[char\]\s{0,4}\(?\s{0,4}(0x[0-9a-f]{1,4}|\d{1,5})\b\s{0,4}\)?"
                   r"|\bchr[wb]?\$?\s{0,4}\(\s{0,4}(&h[0-9a-f]{1,4}|\d{1,5})&?\s{0,4}\)", re.I)
_CODES = re.compile(r"\bfromCharCode\s{0,4}\(([\sx0-9a-f,]{1,1000000})\)", re.I)
_LIST = re.compile(r"(?<![\d.])\d{1,3}(?:\s{0,4},\s{0,4}\d{1,3}){7,}(?![\d.])")
_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\([01][0-7]{2})|%u([0-9a-fA-F]{4})")
_TICK = re.compile(r"(?<=\w)`(?=\w)")
_CARET = re.compile(r"(?<=[A-Za-z0-9])\^(?=[A-Za-z0-9])")
_CARETS = re.compile(r"(?:[A-Za-z]\^){3}")
_FORMAT = re.compile(
    r"([\"'])((?:\{\d{1,2}\}[^\"'{}\r\n]{0,40}){1,64})\1\s{0,8}-f\s{0,8}"
    r"((?:'[^'\r\n]{0,400}'|\"[^\"\r\n]{0,400}\")(?:\s{0,8},\s{0,8}(?:'[^'\r\n]{0,400}'|\"[^\"\r\n]{0,400}\")){0,64})",
    re.I)
#: `&('IEX')`, `& 'IEX'` and `.('DownloadString')`: a name in quotes, called.
_CALLED = re.compile(r"([&.])\s{0,4}\(\s{0,4}[\"']([\w.-]{2,60})[\"']\s{0,4}\)|&\s{0,4}[\"']([\w.-]{2,60})[\"']")
_LITERAL = re.compile(r"'((?:[^'\r\n]|''){0,4000})'|\"((?:[^\"\r\n]|\"\"){0,4000})\"")
_PS_SET = re.compile(r"(?:^|[;{(\r\n])\s{0,80}\$(\w{1,40})\s{0,8}=\s{0,8}(?:'([^'\r\n]{1,400})'|\"([^\"$\r\n]{1,400})\")"
                     r"(?=\s{0,8}(?:[;\r\n)}]|\Z))")
_PS_USE = re.compile(r"\$(?:\{(\w{1,40})\}|(\w{1,40})\b)(?!\s{0,8}=)")
_BAT_SET = re.compile(r"(?:^|[\r\n&(])[ \t@]{0,20}set\s{1,8}\"?(\w{1,40})=([^\r\n\"&]{0,400})", re.I)
_BAT_PART = re.compile(r"%(\w{1,40}):~(-?\d{1,4})(?:,(-?\d{1,4}))?%")
_BAT_USE = re.compile(r"%(\w{1,40})%")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,65536}={0,2}")
_REPLACE = re.compile(
    r"\.replace\s{0,4}\(\s{0,4}(?:/((?:\\?[^/\\\r\n]){1,8})/g?i?|[\"']([^\"'\r\n]{1,8})[\"'])\s{0,4},\s{0,4}[\"']([^\"'\r\n]{0,8})[\"']"
    r"|-c?replace\s{0,4}\(?[\"']([^\"'\r\n]{1,8})[\"']\s{0,4},\s{0,4}[\"']([^\"'\r\n]{0,8})[\"']"
    r"|\breplace\s{0,4}\(\s{0,4}\w{1,40}\s{0,4},\s{0,4}[\"']([^\"'\r\n]{1,8})[\"']\s{0,4},\s{0,4}[\"']([^\"'\r\n]{0,8})[\"']",
    re.I)

#: Read backwards, one of these has to be there for it to be worth it.
_BACKWARDS = tuple(word[::-1] for word in (
    "wscript", "powershell", "download", "invoke-", "iex", "http://", "https://",
    "frombase64", "createobject", "activexobject", "cmd.exe", "cmd /c"))

#: A text with none of these is as it was: most are, and cost only the look.
_HINTS = ("[char]", "chr", "fromcharcode", "\\x", "\\u", "\\1", "\\0", "%u", "`", "^", "-f", "+", "&",
          "set ", "replace", "('", '("', "*", "-", "xor", "[")


#: A sum of plain numbers, on its own: nothing that binds tighter beside it.
_NUM = r"(?:0x[0-9a-f]{1,8}|\d{1,10})"
_SUM = re.compile(rf"(?:(?<![\w.$\])'\"%/*+-])(?<![-+*/%]\s)(?<!\s\s)"
                  # A minus that takes away from something is not the sum's.
                  rf"|(?<![\w.$\])'\"%/*+-])(?<![-+*/%\w$\])'\"]\s)(?<!\s\s)-\s?){_NUM}(?:\s{{0,4}}[-+*/]\s{{0,4}}-?\s?{_NUM}){{1,64}}"
                  r"(?![\w.\[(])(?!\s{0,4}[*/%])", re.I)
_TERM = re.compile(rf"([-+*/])?\s*(-?)\s*({_NUM})", re.I)
_XOR = re.compile(rf"(?<![\w.])({_NUM})\s{{0,4}}(?:-bxor|\bxor\b)\s{{0,4}}({_NUM})(?![\w.])", re.I)
_ALONE = re.compile(rf"(?<![\w$\])])\(\s{{0,4}}({_NUM}|\(-{_NUM}\))\s{{0,4}}\)", re.I)
_SUMS = re.compile(rf"{_NUM}\s{{0,4}}(?:[-+*/]|-?b?xor)\s{{0,4}}-?\s?{_NUM}", re.I)

#: What PowerShell holds in these on every Windows: a letter at a time, they
#: spell `iex` with no letter of it in the script.
#: Only where letters are picked out of them: `& $env:ComSpec /c` hides nothing.
_EVERYWHERE = tuple((re.compile(name + r"(?=\s{0,4}\)?\s{0,4}\[)", re.I), f"'{value}'") for name, value in (
    (r"\$env:comspec\b", r"C:\WINDOWS\system32\cmd.exe"),
    (r"\$pshome\b", r"C:\Windows\System32\WindowsPowerShell\v1.0"),
    (r"\$shellid\b", "Microsoft.PowerShell"),
    (r"\$verbosepreference(?:\.tostring\(\))?", "SilentlyContinue")))
_INDEXED = re.compile(r"\(?'([^'\r\n]{1,400})'\)?\s{0,4}\[\s{0,4}(-?\d{1,4}(?:\s{0,4},\s{0,4}-?\d{1,4}){0,200})\s{0,4}\]"
                      r"(\s{0,4}-join\s{0,4}(?:''|\"\"))?", re.I)
_JOIN = re.compile(r"(?:-join|\[string\]::join)", re.I)


def _worked_out(match: re.Match) -> str:
    """The sum, if it comes out whole."""
    total, term, first = 0, None, True
    for sign, minus, number in _TERM.findall(match.group()):
        value = int(number, 16) if number[:2].lower() == "0x" else int(number)
        value = -value if minus else value
        if first or sign in "+-":
            total += term or 0
            term, first = (-value if sign == "-" else value), False
        elif sign == "*":
            term *= value
        elif value and term % value == 0:
            term //= value
        else:
            return match.group()
        if abs(term) > 1 << 53:
            return match.group()
    total += term
    return str(total) if total >= 0 else f"({total})"


def sums(text: str) -> str:
    """`text` with the sums of plain numbers in it worked out."""
    for _ in range(4):
        before = text
        text = _ALONE.sub(r"\1", _SUM.sub(_worked_out, text))
        if text == before:
            break
    return text


def _picked(match: re.Match) -> str:
    text = match.group(1)
    try:
        return _quoted("".join(text[int(n)] for n in match.group(2).split(",")))
    except IndexError:
        return match.group()


def _printable(code: int) -> str:
    return chr(code) if code in (9, 10, 13) or 32 <= code < 127 else ""


def _number(text: str) -> int:
    text = text.strip().lower().replace("&h", "0x")
    return int(text, 16) if text.startswith("0x") else int(text)


def _quoted(text: str) -> str:
    return f'"{text}"' if "'" in text else f"'{text}'"


def _codes(match: re.Match) -> str:
    out = []
    for item in match.group(1).split(","):
        try:
            out.append(_printable(_number(item)))
        except ValueError:
            return match.group()
    return _quoted("".join(out))


def _format(match: re.Match) -> str:
    parts = [a if a else b for a, b in re.findall(r"'([^']*)'|\"([^\"]*)\"", match.group(3))]
    try:
        text = re.sub(r"\{(\d{1,2})\}", lambda m: parts[int(m.group(1))], match.group(2))
    except IndexError:
        return match.group()
    return _quoted(text)


def _constants(text: str, assigned: re.Pattern, used: re.Pattern, quote,
               part: re.Pattern | None = None) -> str:
    """The names given one constant, once, where they are used."""
    values: dict[str, str | None] = {}
    for match in assigned.finditer(text):
        name = match.group(1).lower()
        value = next((g for g in match.groups()[1:] if g is not None), "")
        values[name] = value if name not in values or values[name] == value else None
        if len(values) > 2000:
            return text
    if not values:
        return text
    budget = [_MOST_ADDED]

    def put(match: re.Match) -> str:
        name = next(g for g in match.groups() if g).lower()
        value = values.get(name)
        if value is None or budget[0] <= 0:
            return match.group()
        budget[0] -= len(value)
        return quote(value)
    if part is not None:
        text = part.sub(lambda m: _part(values, m), text)
    return used.sub(put, text)


def _part(values: dict[str, str | None], match: re.Match) -> str:
    """`%name:~3,2%`, as batch reads it."""
    value = values.get(match.group(1).lower())
    if value is None:
        return match.group()
    start, length = int(match.group(2)), match.group(3)
    start = max(0, start + len(value)) if start < 0 else start
    end = None if length is None else int(length) if int(length) < 0 else start + int(length)
    return value[start:end]


def _once(text: str, folded: str, javascript: bool, notes: dict[str, int] | None) -> str:
    if _SUMS.search(text):
        if "xor" in folded:
            text = _XOR.sub(lambda m: str(_number(m.group(1)) ^ _number(m.group(2))), text)
        text = sums(text)
    if javascript or "parseint" in folded:
        text, restored = tables.restore(text)
        if notes is not None:
            notes["from_a_table"] = notes.get("from_a_table", 0) + restored
    if "fromcharcode" in folded:
        text = _CODES.sub(_codes, text)
    if "\\" in text or "%u" in text:
        text = _ESCAPE.sub(lambda m: _printable(
            int(m.group(3), 8) if m.group(3) else int(m.group(1) or m.group(2) or m.group(4), 16))
            or m.group(), text)
    if javascript:
        # None of what follows is written in it, and most texts are.
        return _ADDED.sub("", _JOINED.sub("", text))
    if "[char]" in folded or "chr" in folded:
        text = _CHAR.sub(lambda m: _quoted(_printable(_number(m.group(1) or m.group(2)))), text)
    if "`" in text:
        text = _TICK.sub("", text)
    if "^" in text and _CARETS.search(text):
        text = _CARET.sub("", text)
    if "-f" in folded:
        text = _FORMAT.sub(_format, text)
    if "$" in text:
        for name, value in _EVERYWHERE:
            text = name.sub(lambda _, value=value: value, text)
        text = _constants(text, _PS_SET, _PS_USE, _quoted)
        text = _INDEXED.sub(_picked, text)
    if "set " in folded and "%" in text:
        text = _constants(text, _BAT_SET, _BAT_USE, str, _BAT_PART)
    text = _ADDED.sub("", _JOINED.sub("", text))
    return _CALLED.sub(lambda m: (m.group(1) or "&").replace("&", " ") + (m.group(2) or m.group(3)), text)


def _written(text: str, folded: str) -> list[str]:
    """Commands written in full some other way: as a list of codes, backwards
    or in base64."""
    out, left = [], _MOST_ADDED
    for match in _LIST.finditer(text):
        codes = [int(n) for n in re.findall(r"\d{1,3}", match.group())]
        read = "".join(map(_printable, codes))
        if len(read) == len(codes) and left > 0:
            out.append(read)
            left -= len(read)
    if any(word in folded for word in _BACKWARDS):
        for match in _LITERAL.finditer(text):
            literal = (match.group(1) or "").replace("''", "'") or (match.group(2) or "").replace('""', '"')
            if len(literal) >= 8 and left > 0 and any(w in literal.casefold() for w in _BACKWARDS):
                out.append(literal[::-1])
                left -= len(literal)
    for count, match in enumerate(_BASE64.finditer(text)):
        if count >= 256 or left <= 0:
            break
        token = match.group().rstrip("=")
        try:
            data = base64.b64decode(token[:len(token) // 4 * 4] if len(token) % 4 == 1
                                    else token + "=" * (-len(token) % 4))
        except (binascii.Error, ValueError):
            continue
        read = data.decode("utf-16-le", "replace") if data[1:64:2].count(0) > 24 or (
            len(data) < 64 and data[1::2].count(0) > 0.9 * len(data[1::2])) else data.decode("latin-1")
        head = read[:512]
        if " " in head and sum(1 for ch in head if _printable(ord(ch))) >= 0.98 * len(head):
            out.append(read)
            left -= len(read)
    return out


def fold(text: str, javascript: bool = False, notes: dict[str, int] | None = None) -> str:
    """`text` with its strings put together, or `text` itself if there was
    nothing to do."""
    text = start = text[:_MOST]
    for _ in range(_ROUNDS):
        before = text
        folded = text.casefold()
        if any(hint in folded for hint in _HINTS):
            text = _once(text, folded, javascript, notes)
        if text != before:
            folded = text.casefold()
        added = [read for read in _written(text, folded) if read not in text]
        if added:
            text = "\n".join([text, *added])
        if text == before or len(text) > 2 * _MOST:
            break
    return text if text != start else start


#: 16 or more letters in a row written by their numbers.
_ESCAPED = re.compile(r"(?:\\x[0-9a-fA-F]{2}){16,}|(?:\\u00[0-9a-fA-F]{2}){16,}")
_MOST_TOGETHER = 8 << 20


def _unescaped(match: re.Match) -> str:
    text = match.group()
    return bytes.fromhex(text.replace("\\x", "").replace("\\u00", "")).decode("latin-1")


def together(text: str) -> list[str]:
    """`text` with every list of strings made one string, for a payload cut
    into them: once as it is, and once with the replacing it asks for done."""
    text = start = text[:_MOST_TOGETHER]
    folded = text.casefold()
    if "[char]" in folded or "chr" in folded:
        text = _CHAR.sub(lambda m: _quoted(_printable(_number(m.group(1) or m.group(2)))), text)
    if "\\" in text:
        text = _ESCAPED.sub(_unescaped, text)
    joined = _LISTED.sub("", _ADDED.sub("", _JOINED.sub("", text)))
    out = [joined] if joined != start else []
    pairs = []
    for match in _REPLACE.finditer(text):
        found = [g for g in match.groups() if g is not None]
        old, new = found
        if match.group(1):
            old = re.sub(r"\\(.)", r"\1", old)
        if (old, new) not in pairs:
            pairs.append((old, new))
        if len(pairs) >= 8:
            break
    if pairs:
        replaced = joined
        for old, new in pairs:
            replaced = replaced.replace(old, new)
        if replaced != joined:
            out.append(replaced)
    return out
