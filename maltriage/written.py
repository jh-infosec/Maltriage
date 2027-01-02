"""
A file written as text inside a script, a web page or a document part.

Most of what is mailed today is a script or a page that carries the next
stage with it, as base64 or a list of numbers, and puts it back together when
opened. Until v0.7.37 that text was read only inside programs: of 140 test
files, a program or random bytes written ten ways in fourteen kinds of file,
14 were held, all by one YARA rule for one spelling.

What the text stands for is read back and asked what it is:

  a program             held in any kind of file. None of 42,616 ordinary
                        scripts, pages and data files carries one. Looked for
                        as it is, reversed, compressed, and XOR-ed
  a container, a        unpacked and analysed as a member, so that what it
  document, a script    does is said about it and not about the text
  random-looking data   held where it has no other use: in a script Windows
                        runs, and in a page that builds a download from it.
                        In other text it is `low`: JavaScript libraries carry
                        tables that look like it
  a picture, a font,    nothing: this is what base64 in a page is for
  WebAssembly, sound

Not found: strings of under 48 letters, lists of under 1,000 numbers, an
encryption other than a repeating XOR except as random-looking data, and
anything past `written_max_bytes`.
"""

from __future__ import annotations

import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

from . import encoded, folding, scripts
from .base import StreamExtractor
from .config import config_int, config_list
from .models import mk_finding

#: Further apart in a script than in a program: `" & _`, a new line and the
#: name of a long variable come between two strings of one text.
_APART = 64
_TOKEN = re.compile(rb"[A-Za-z0-9+/_-]{48,}={0,2}")
_SHORT = re.compile(rb"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,47}(?![A-Za-z0-9+/_-])")
_MANY = 12
_PADDING = re.compile(rb"={1,2}(?![A-Za-z0-9+/_=-])")
#: 12 or more numbers in a row, which is one line of a longer list.
_NUMBERS = re.compile(rb"(?:(?:0[xX]|&[hH]|\\x)?[0-9A-Fa-f]{1,3}[hH]?[,;:\s-]{1,3}){12,}"
                      rb"(?:(?:0[xX]|&[hH]|\\x)?[0-9A-Fa-f]{1,3})?"
                      rb"|(?:\\x[0-9A-Fa-f]{2}){12,}")
#: Letters that are too few to say anything, and enough to look random.
_LEAST, _LEAST_RANDOM = 400, 5400
_LONG = re.compile(rb"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{%d,}={0,2}" % _LEAST)

#: How a text writes the characters of base64 that mean something to it.
_ESCAPES = ((b"\\/", b"/"), (b"\\r", b""), (b"\\n", b""), (b"\\u002b", b"+"), (b"\\u002B", b"+"),
            (b"\\u002f", b"/"), (b"\\u002F", b"/"), (b"\\u003d", b"="), (b"\\u003D", b"="),
            (b"%2B", b"+"), (b"%2b", b"+"), (b"%2F", b"/"), (b"%2f", b"/"), (b"%3D", b"="),
            (b"%3d", b"="), (b"&#43;", b"+"), (b"&#x2B;", b"+"), (b"&#47;", b"/"), (b"&#61;", b"="))

#: Not `ActiveXObject` alone: libraries ask for one to talk to a server where
#: an old browser has nothing else.
_WINDOWS_ONLY = re.compile(r"\bWScript\.|ActiveXObject\s*\(\s*[\"'](?:WScript|Scripting|ADODB|Shell)\b")

#: What starts with these is opened as a member, under a name that says so.
_FILES = ((b"PK\x03\x04", "zip"), (b"MSCF\x00\x00\x00\x00", "cab"), (b"\xd0\xcf\x11\xe0", "ole"),
          (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\xfd7zXZ\x00", "xz"), (b"BZh91AY&SY", "bz2"),
           (b"%PDF", "pdf"),
          (b"{\\rt", "rtf"), (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"), (b"ITSF\x03\x00\x00\x00", "chm"),
          (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "one"), (b"\x7fELF", "elf"),
          (b"conectix", "vhd"), (b"vhdxfile", "vhdx"))
#: What pages and scripts carry as text and nobody wrote as a disguise.
_ORDINARY = (b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"wOFF", b"wOF2", b"OTTO", b"true", b"ttcf",
             b"\x00\x01\x00\x00", b"RIFF", b"\x00asm", b"OggS", b"ID3", b"\xff\xfb", b"\xff\xf3",
             b"fLaC", b"\x00\x00\x01\x00", b"BM", b"0\x82", b"0\x80", b"\x1aE\xdf\xa3")

#: Markup, and what a page needs to turn text into a file on the reader's
#: disk. All of it: two of 1,540 ordinary pages have the shape, and neither
#: carries anything.
_MARKUP = re.compile(rb"(?i)<(?:!doctype\s+html|html|svg|script|body|a\s)")
_PAGES = (".html", ".htm", ".xhtml", ".shtml", ".svg", ".hta", ".mht", ".mhtml")
_SMUGGLING = tuple(re.compile(p) for p in (
    rb"(?i)\batob\b|Uint8Array|fromCharCode|charCodeAt|base64",
    rb"(?i)\bnew\s+(?:Blob|File)\b|msSave(?:OrOpen)?Blob|\[\s*[\"']Blob[\"']\s*\]",
    rb"(?i)createObjectURL|msSave(?:OrOpen)?Blob",
    rb"(?i)\bdownload\b|msSave(?:OrOpen)?Blob"))
#: The same without a script: a link to text that is a file.
_DATA_LINK = re.compile(rb"(?i)\bdata:[\w.+-]{0,80}/?[\w.+-]{0,80}(?:;[\w=.-]{0,40}){0,3};base64,\s*\Z")


_KINDS = ("program", "file", "script", "random", "claimed")


def _whole(data: bytes) -> bool:
    """Whether what starts like something ordinary is that to its end: four
    letters in front of a payload do not make it a picture."""
    size = len(data)
    if data[:1] == b"0" and size > 4:
        # Certificates and signatures: DER says its length, or 0x80 for one
        # that ends with a mark.
        at = 0
        while at + 4 < size and data[at:at + 1] == b"0" and data[at + 1] in (0x82, 0x83):
            count = data[at + 1] & 15
            at += 2 + count + int.from_bytes(data[at + 2:at + 2 + count], "big")
        return abs(size - at) <= 48 or data[1] == 0x80
    if data[:4] in (b"wOFF", b"wOF2"):
        return abs(size - int.from_bytes(data[8:12], "big")) <= 16
    if data[:4] == b"RIFF":
        return abs(size - 8 - int.from_bytes(data[4:8], "little")) <= 16
    if data[:4] in (b"OTTO", b"true", b"\x00\x01\x00\x00"):
        tables = int.from_bytes(data[4:6], "big")
        ends = [sum(struct.unpack_from(">II", data, 12 + 16 * i + 8)) for i in range(tables)
                if 28 + 16 * i <= size]
        return bool(ends) and abs(size - max(ends)) <= 16
    if data[:4] == b"\x00asm":
        at = 8
        while at < size and data[at] <= 13:
            length = shift = 0
            at += 1
            while at < size:
                length |= (data[at] & 127) << shift
                shift, at = shift + 7, at + 1
                if data[at - 1] < 128:
                    break
            at += length
        return abs(size - at) <= 16
    return encoded._picture(data, 0.94)


def identify(data: bytes, inside: bool = False) -> tuple[str, str, bytes]:
    """What `data` is: (program, file, script, ordinary, claimed for what
    starts like something ordinary and is not that, random or nothing),
    the extension to open it under, and the bytes to open."""
    if encoded.is_program(data):
        return "program", "exe", data
    for magic, kind in _FILES:
        if data.startswith(magic):
            return ("program" if kind == "elf" else "file"), kind, data
    if data[32769:32774] == b"CD001":
        return "file", "iso", data
    if data.startswith(_ORDINARY):
        return ("ordinary" if _whole(data) or not encoded._hot(data) else "claimed"), "", data
    hidden = encoded.hidden_program(data)
    if hidden:
        return "program", "exe", hidden
    if not inside:
        inner = encoded.inflated(data)
        if inner is not None:
            kind = identify(inner, inside=True)
            return kind if kind[0] in ("program", "file", "script") else ("ordinary", "", data)
    text = scripts.decode(data)
    if text is not None:
        language = scripts.language(text)
        if language and (language != "jscript" or _runs_on_windows(language, text)):
            return "script", "txt", data
        # Letters that are themselves something written out: the member's own
        # reading goes on from there.
        if _TOKEN.search(data) and max(map(len, _TOKEN.findall(data))) >= _LEAST:
            return "script", "txt", data
        return "nothing", "", data
    return ("random" if len(data) >= 4096 and encoded._hot(data) else "nothing"), "", data


def _runs_on_windows(language: str | None, text: str) -> bool:
    """Whether opening it runs it: `jscript` is any JavaScript until it asks
    for something only Windows has."""
    if language == "jscript":
        return bool(_WINDOWS_ONLY.search(text))
    return language in ("powershell", "vbscript", "batch", "hta", "wsf")


def _segments(text: bytes) -> Iterator[tuple[int, int, list[bytes]]]:
    """Strings that are one text, by how close they are, cut where one starts
    a file of its own: the pictures of a page are not one text."""
    parts: list[bytes] = []
    spans: list[tuple[int, int]] = []
    start = end = 0
    for match in _TOKEN.finditer(text):
        token = match.group()
        # `=` ends a text, unless every string of it was written on its own.
        if parts and (match.start() - end > _APART or _starts_a_file(token)
                      or (parts[-1][-1:] == b"=" and parts[0][-1:] != b"=")
                      or _ends_before(text, spans, match.start())):
            yield start, end, parts + _last_line(text, spans)
            parts = []
        if not parts:
            start = match.start()
            spans = []
        parts.append(token)
        spans.append(match.span())
        end = match.end()
    if parts:
        yield start, end, parts + _last_line(text, spans)


def _plain(raw: bytes) -> bytes:
    for written, meant in _ESCAPES:
        if written in raw:
            raw = raw.replace(written, meant)
    return raw


def _put_together(text: bytes, before: bytes) -> Iterator[tuple[int, int, list[bytes]]]:
    """The long runs of letters in `text` that are not in it as it came.
    Where one starts is not known to better than its first string."""
    known: set[int] | None = None
    for match in _LONG.finditer(text):
        if known is None:
            known = {hash(m.group()) for m in _LONG.finditer(before)}
        run = match.group()
        if hash(run) not in known:
            at = max(0, before.find(run[:8]))
            yield at, at, [run]


def _cut_short(text: bytes) -> Iterator[tuple[int, int, list[bytes]]]:
    """Strings too short to be taken for pieces of a text, but many of them,
    one after another and all of one length: a line of a batch file each."""
    group: list[re.Match] = []
    for match in _SHORT.finditer(text):
        if group and (len(match.group()) != len(group[-1].group())
                      or match.start() - group[-1].end() > _APART):
            if len(group) >= _MANY:
                last = [match] if match.start() - group[-1].end() <= _APART and \
                    len(match.group()) < len(group[-1].group()) else []
                yield group[0].start(), group[-1].end(), [m.group() for m in group + last]
            group = []
        group.append(match)
    if len(group) >= _MANY:
        yield group[0].start(), group[-1].end(), [m.group() for m in group]


def _ends_before(text: bytes, spans: list[tuple[int, int]], at: int) -> bool:
    """Whether the text ends, by its `=`, in a last line of under 48 letters
    that lies before `at`."""
    last = encoded.last_piece(text, spans[-2:])
    if not last or last[0][1] >= at:
        return False
    low, high = last[0]
    padding = _PADDING.match(text, high)
    return bool(padding) and (sum(b - a for a, b in spans) + padding.end() - low) % 4 == 0


def _last_line(text: bytes, spans: list[tuple[int, int]]) -> list[bytes]:
    if text[spans[-1][1] - 1:spans[-1][1]] == b"=":
        return []
    return [text[low:high] for low, high in encoded.last_piece(text, spans[-2:])]


def _starts_a_file(token: bytes) -> bool:
    head = encoded._decode(token[:32].translate(encoded._STANDARD))
    return head.startswith(_ORDINARY[:10]) or head.startswith((b"0\x82", b"0\x80")) or head.startswith(tuple(magic for magic, _ in _FILES)) \
        or head[:2] == b"MZ"


def _lists(text: bytes) -> Iterator[tuple[int, bytes]]:
    """Lists of numbers, whole or a line at a time."""
    parts: list[bytes] = []
    start = end = 0
    for match in _NUMBERS.finditer(text):
        if parts and match.start() - end > _APART:
            yield start, encoded._numbers(b",".join(parts))
            parts = []
        if not parts:
            start = match.start()
        parts.append(match.group())
        end = match.end()
    if parts:
        yield start, encoded._numbers(b",".join(parts))


def _read(parts: list[bytes]) -> tuple[str, bytes, bytes]:
    """What the strings stand for, and the one text they make, if they do."""
    if any(part.endswith(b"=") for part in parts[:-1]):
        # Each was written on its own.
        return *encoded.read_pieces([part.rstrip(b"=") for part in parts], True), b""
    whole = b"".join(parts) if len(parts) > 1 else parts[0]
    if whole[-1:] == b"=":
        whole = whole.rstrip(b"=")
    return *encoded._read(whole), whole


class WrittenFileExtractor(StreamExtractor):
    """Text of any kind, read for the files written in it.

    Publishes them to `ctx` for the archive extractor to open as members. A
    file is kept whole up to `written_max_bytes`, and only when its first
    4 KiB are text, or it is a shortcut, which can have text after it.
    """

    name = "written"

    def applies_to(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> bool:
        return ctx.get("family") in config_list(config, "written_families", [])

    def begin(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> None:
        self._most = config_int(config, "written_max_bytes", 33554432)
        self._buffer = bytearray()
        self._seen = 0
        # A script runs whatever else is in it, and carries files this way.
        self._text: bool | None = ctx.get("family") == "lnk" or scripts.by_name(path) or None

    def feed(self, chunk: bytes) -> None:
        self._seen += len(chunk)
        if self._text is False:
            return
        self._buffer += chunk[:max(0, self._most - len(self._buffer))]
        if self._text is None and len(self._buffer) >= 4096:
            self._decide()

    def _decide(self) -> None:
        self._text = scripts.decode(bytes(self._buffer[:4096])) is not None
        if not self._text:
            self._buffer = bytearray()

    def _found(self, raw: bytes) -> list[tuple]:
        """Every file written in `raw`, and random-looking data."""
        found = self._judged(_segments(raw), raw)
        for start, data in _lists(raw):
            if len(data) < _LEAST // 2:
                continue
            kind, extension, data = identify(data)
            if kind == "random" and not encoded._hot(encoded._steps(data)):
                continue
            found.append((kind, extension, data, encoded._LIST, start, False))

        return [f for f in found if f[0] in _KINDS]

    @staticmethod
    def _judged(segments, raw: bytes) -> list[tuple]:
        found = []
        for start, end, parts in segments:
            size = sum(map(len, parts))
            if size < _LEAST:
                continue
            form, data, whole = _read(parts)
            kind, extension, data = identify(data)
            if kind in ("random", "nothing") and whole:
                backwards = identify(encoded._read(whole[::-1])[1])
                if backwards[0] in ("program", "file"):
                    kind, extension, data = backwards
            if kind == "random" and size < _LEAST_RANDOM:
                continue
            linked = bool(_DATA_LINK.search(raw[max(0, start - 200):start]))
            found.append((kind, extension, data, form + (" in pieces" if len(parts) > 1 else ""),
                          start, linked))
        return [f for f in found if f[0] in _KINDS]

    def finish(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        if self._text is None:
            self._decide()
        for start, length in ctx.get("opened_spans") or ():
            # What a message has attached, which is opened as that (v0.7.54).
            end = min(start + length, len(self._buffer))
            if start < end:
                self._buffer[start:end] = b"\n" * (end - start)
        raw = scripts.unpadded(bytes(self._buffer))
        self._buffer = bytearray()
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or raw[1:4096:2].count(0) > 0.9 * len(raw[1:4096:2]):
            # UTF-16. What is read here is ASCII, so the other half of each
            # letter can go.
            raw = raw[1::2] if raw[:2] == b"\xfe\xff" else raw[::2]
        came, raw = raw, _plain(raw)

        found = self._found(raw)
        # And once more with strings that were cut short put together. What is
        # found in both is one thing (v0.7.38).
        seen = {hash(data[:4096]) for _, _, data, *_ in found}
        apart = []
        for text in folding.together(came.decode("latin-1")):
            for item in self._judged(_put_together(_plain(text.encode("latin-1", "replace")), raw), raw):
                if hash(item[2][:4096]) not in seen:
                    seen.add(hash(item[2][:4096]))
                    apart.append(item)
        for item in self._judged(_cut_short(raw), raw):
            if hash(item[2][:4096]) not in seen:
                seen.add(hash(item[2][:4096]))
                apart.append(item)
        page = windows = False
        if found or apart:
            text = raw.decode("utf-8", "replace")
            windows = _runs_on_windows(scripts.language(text), text)
            page = (ctx.get("extension") in _PAGES or raw[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")[:1] == b"<"
                    ) and bool(_MARKUP.search(raw)) and (
                all(pattern.search(raw) for pattern in _SMUGGLING)
                or (b"download" in raw.lower() and any(linked for *_, linked in found)))
        # A picture with something behind it is a page's own business until the
        # page does something with it: then it is what it looks like.
        found = [("random", *f[1:]) if f[0] == "claimed" else f for f in found
                 if f[0] != "claimed" or windows or page]
        # Random-looking when joined is how lists of names and hashes can come
        # out too, so there it counts only in what Windows runs.
        found += [("random", *f[1:]) if f[0] == "claimed" else f for f in apart
                  if f[0] not in ("random", "claimed") or windows]
        listed = config_int(config, "embedded_max_listed", 64)
        out: dict[str, Any] = {
            "files": [{"kind": kind, "type": extension, "size": len(data), "form": form,
                       "offset": start}
                      for kind, extension, data, form, start, _ in found[:listed]],
            "counts": dict(Counter(f[0] for f in found)),
            "page_builds_a_download": page, "windows_script": windows}
        if self._seen > self._most:
            out["parse_errors"] = [f"written: read the first {self._most} bytes of a longer file"]
        if found:
            opened = [(f"text {number}.{extension}", data)
                      for number, (kind, extension, data, *_) in enumerate(found, start=1)
                      if kind != "random"][:listed]
            if opened:
                ctx["written_files"] = opened
        return out

    def findings(self, data: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        counts, out = data["counts"], []

        def say(key: str, kind: str, detail: str, severity: str) -> None:
            first = next((f for f in data["files"] if f["kind"] == kind), None)
            out.append(mk_finding(self.name, key, detail, severity, evidence=[
                {"name": "count", "value": counts[kind]}]
                + ([{"name": "form", "value": first["form"]},
                    {"name": "size", "value": first["size"]},
                    {"name": "offset", "value": first["offset"]}] if first else [])))

        if counts.get("program"):
            say("program_as_text", "program",
                f"{counts['program']} program(s) written out as text in this file. Ordinary "
                "files do not carry one; a script or page that drops one does", "medium")
        others = counts.get("file", 0) + counts.get("script", 0)
        if others:
            types = sorted({f["type"] if f["kind"] == "file" else "script" for f in data["files"]
                            if f["kind"] in ("file", "script")})
            say("file_as_text", "file" if counts.get("file") else "script",
                f"{others} file(s) written out as text in this one ({', '.join(types)}), each "
                "analysed as a member", "info")
        if data["page_builds_a_download"] and (counts.get("program") or others or counts.get("random")):
            out.append(mk_finding(self.name, "html_smuggling",
                "a page that turns text inside it into a download, so that no file is seen "
                "crossing the network", "medium"))
        if counts.get("random"):
            held = data["windows_script"] or data["page_builds_a_download"]
            say("encoded_data", "random",
                f"{counts['random']} run(s) of text that stand for random-looking data of no "
                "format known here" + (": how a script carries an encrypted payload" if held
                                       else ""), "medium" if held else "low")
        return out
