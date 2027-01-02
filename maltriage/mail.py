"""
Mail kept as text (`.eml`), web pages saved in one file (`.mht`), and what is
attached to them.

Most of what is sent to somebody to be opened comes in one of these, and until
v0.7.54 they were read as any other text. An attachment was found when it was
base64 and looked like something, without its name, and not at all when it was
written in another way. Each part is a member now, under the name it is saved
by.

Programs that read mail do not agree on what is broken, and a message can be
made to show one thing to a scanner and another to its reader. Where they
differ, this takes what any of them would open: two encodings are both tried,
a boundary that is not the one announced is found, parts after the last one are
parts, and of several names the one that Windows runs is the one that counts.

Also here: a mailbox of several messages, a message signed in one piece
(S/MIME), and `ActiveMime`, in which Word and Excel put the macros of a document
saved as a web page. What Outlook sends as `winmail.dat` is in `tnef.py`.

Not read: messages that are encrypted, and those sent in several pieces.
"""

from __future__ import annotations

import binascii
import re
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator
from urllib.parse import unquote_to_bytes

from . import images

#: Headers a message has. Two of them in a row of headers make one, or one
#: where the name of the file says what it is.
_KNOWN = frozenset((
    "from", "to", "cc", "subject", "date", "message-id", "received", "return-path", "delivered-to", "reply-to",
    "mime-version", "content-type", "content-transfer-encoding", "content-disposition", "x-mailer", "x-received",
    "dkim-signature", "authentication-results", "received-spf", "arc-seal", "sender", "references", "in-reply-to",
    "envelope-to", "x-originating-ip", "x-unsent", "x-mimeole", "content-location", "snapshot-content-location"))
#: Of those, what no other kind of text begins with.
_MAIL_ONLY = _KNOWN - {"from", "to", "cc", "subject", "date", "references", "sender"}
SUFFIXES = (".eml", ".emlx", ".mht", ".mhtml", ".mbox", ".nws")
#: Word and Excel open a saved page whatever it is called, and look for where
#: it starts.
_OFFICE = (".doc", ".dot", ".rtf", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".mso")
_HEADER = re.compile(rb"([!-9;-~]{1,100})[ \t]*:")
_START = re.compile(rb"(?im)^[ \t]*(?:mime-version|content-type)[ \t]*:")
_FROM_LINE = re.compile(rb"(?:\A|(?<=\n\n)|(?<=\n\r\n))From [^\r\n]{1,200}\d\d:\d\d[^\r\n]{0,60}\r?\n")
#: The `;` between is left out by some, and read by others all the same.
_KIND = re.compile(r"(?s)\s*([^\s;]*)[\s;]*(.*)")
_BLANK = re.compile(rb"\r\n[ \t]*\r\n|\n[ \t]*\r?\n|\r[ \t]*\r")
_LINE_END = re.compile(rb"\r\n|\r|\n")
_FOLDED = re.compile(rb"(?:\r\n|\r|\n)(?=[ \t])")
_PARAMETER = re.compile(r';\s*([^\s=;"]{1,60})\s*=\s*("(?:\\.|[^"\\]){0,4096}"|[^;]{0,4096})')
_WORD = re.compile(r"=\?([^?\s]{1,40})\?([bBqQ])\?([^?]{0,2000})\?=")
_BETWEEN_WORDS = re.compile(r"(?<=\?=)\s+(?==\?)")
_ENCODING = re.compile(r"base64|quoted-printable|(?:x-)?uu(?:e|en|encode)\w*")
_GUESSED = re.compile(rb"(?:\A|[\r\n])--([^\r\n]{1,200}?)[ \t]*(?:\r\n|\r|\n)(?=[Cc]ontent-[\w-]{2,40}[ \t]*:)")
_UU_BEGIN = re.compile(rb"(?:\A|(?<=[\r\n]))begin(?:-base64)? [0-7]{3,4} ([^\r\n]{1,255})(?:\r\n|\r|\n)")
#: Text whose letters are not where ASCII has them: put into UTF-8, for what
#: reads the member looks for those.
_WIDE = re.compile(r"(?i)^(?:utf-?(?:7|16|32)|ucs-?[24]|unicode|cp(?:037|500|1026|1140)|ibm-?(?:037|500)|iso-2022|hz)")
#: What a wrong name is not taken for: these codecs take long over long text.
_CODEC = re.compile(r"(?i)^(?:utf|ucs|us-ascii|ascii|iso|latin|windows|cp|ibm|koi8|big5|gb|hz|euc|shift|sjis|mac|ks_c|tis)[\w.:-]{0,30}$")

_MOST_HEADER, _MOST_PARTS, _MOST_DEPTH, _MOST_MESSAGES = 1 << 20, 4096, 24, 1000
_MOST_CHUNKS = 10_000
_RUNS_ON = re.compile(rb"[^A-Za-z0-9+/=]+")
_EXTENSIONS = {"text/html": ".html", "application/xhtml+xml": ".html", "text/plain": ".txt", "message/rfc822": ".eml",
               "message/global": ".eml", "application/ms-tnef": ".dat", "application/zip": ".zip", "application/pdf": ".pdf",
               "image/svg+xml": ".svg", "text/calendar": ".ics", "application/msword": ".doc"}
_SIGNED, _DATA, _ENVELOPED = (b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07" + bytes([n]) for n in (2, 1, 3))


@dataclass
class Part:
    """One part: its name, what it is to the message, and where it is."""

    name: str
    what: str                   # attachment, page, text, picture, part, message
    kind: str                   # as it says it is: image/png
    content: bytes
    places: list[tuple[int, int]] = field(default_factory=list)
    names: int = 1              # how many different ones it goes by


def begins(header: bytes, suffix: str) -> int | None:
    """Where a message starts in a file that begins like this, if one does."""
    at = 3 if header.startswith(b"\xef\xbb\xbf") else 0
    while header[at:at + 1] in (b"\r", b"\n", b" ", b"\t") and at < len(header):
        at += 1
    if header.startswith(b"From ", at):
        line = _LINE_END.search(header, at)
        at = line.end() if line else at
    known: set[str] = set()
    place = at
    for line in _LINE_END.split(header[at:]):
        if line[:1] in (b" ", b"\t") and place > at:
            continue
        name = _HEADER.match(line)
        if not name:
            break
        known.add(name[1].decode("latin-1").lower())
        place = at + 1
    found = known & _KNOWN
    if found and (suffix in SUFFIXES or len(found) > 1 and found & _MAIL_ONLY):
        return at
    if suffix in SUFFIXES or suffix in _OFFICE:
        start = _START.search(header)
        if start and not header.startswith((b"PK", b"{\\rt", b"\xd0\xcf\x11\xe0")):
            return start.start()
    return None


def headers(data, start: int, end: int) -> tuple[dict[str, list[str]], int]:
    """(each header's values by its name in small letters, where the body
    starts) of the message or part from `start` to `end`."""
    first = _LINE_END.match(data, start, end)
    if first:
        return {}, first.end()
    limit = min(end, start + _MOST_HEADER)
    blank = _BLANK.search(data, start, limit)
    stop, body = (blank.start(), blank.end()) if blank else (limit, limit)
    out: dict[str, list[str]] = {}
    for line in _LINE_END.split(_FOLDED.sub(b"", bytes(data[start:stop]))):
        name = _HEADER.match(line)
        if name:
            out.setdefault(name[1].decode("latin-1").lower(), []).append(_readable(line[name.end():]).strip())
    return out, body


def _readable(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _in(raw: bytes, charset: str) -> str:
    if _CODEC.match(charset):
        try:
            return raw.decode(charset, "replace")
        except (LookupError, UnicodeError):
            pass
    return _readable(raw)


def words(text: str) -> str:
    """`=?utf-8?B?...?=` as what it stands for."""
    def one(match: re.Match) -> str:
        charset, how, body = match[1].partition("*")[0], match[2].lower(), match[3]
        raw = (_base64(body.encode("latin-1", "replace")) if how == "b"
               else binascii.a2b_qp(body.encode("latin-1", "replace"), header=True))
        return _in(raw, charset)
    return _WORD.sub(one, _BETWEEN_WORDS.sub("", text)) if "=?" in text else text


def parameters(value: str) -> dict[str, list[str]]:
    """`name="a.zip"; boundary=x` of a header, each with every value it has:
    one may be given twice, or in numbered pieces, or both ways."""
    out: dict[str, list[str]] = {}
    pieces: dict[str, dict[int, tuple[bool, str]]] = {}
    for match in _PARAMETER.finditer(value):
        name, said = match[1].lower(), match[2].strip()
        if len(said) > 1 and said[0] == said[-1] == '"':
            said = re.sub(r"\\(.)", r"\1", said[1:-1]) if not re.match(r'"(?:[A-Za-z]:)?\\', said) else said[1:-1]
        else:
            said = said.strip('"')
        base, star, rest = name.partition("*")
        number = rest.rstrip("*")
        if star and re.fullmatch(r"[0-9]{1,4}", number):
            pieces.setdefault(base, {}).setdefault(int(number), (rest.endswith("*"), said))
        elif star and not rest:
            pieces.setdefault(base + " ", {})[0] = (True, said)
        else:
            out.setdefault(name, []).append(words(said))
    for base, numbered in pieces.items():
        charset, raw = "", b""
        for number, (escaped, said) in sorted(numbered.items()):
            if escaped and number == min(numbered) and said.count("'") >= 2:
                charset, _, said = said.split("'", 2)
            raw += unquote_to_bytes(said) if escaped else said.encode("utf-8", "replace")
        out.setdefault(base.strip(), []).append(_in(raw, charset))
    return out


def _base64(raw: bytes) -> bytes:
    """What base64 stands for, with anything else among it left out, and begun
    again behind each end there is in it."""
    clean = _RUNS_ON.sub(b"", raw)
    chunks = [chunk for chunk in re.split(rb"=+", clean) if chunk]
    if len(chunks) > _MOST_CHUNKS:
        chunks = [b"".join(chunks)]
    out = []
    for chunk in chunks:
        over = len(chunk) % 4
        out.append(binascii.a2b_base64(chunk + b"==="[:4 - over] if over > 1 else chunk[:len(chunk) - over]))
    return b"".join(out)


def _uu(raw: bytes) -> bytes:
    """The lines of uuencoded text, up to the one that ends it."""
    out = []
    for line in _LINE_END.split(raw):
        if line == b"end":
            break
        if not line or line.startswith(b"begin "):
            continue
        size = ((line[0] - 32) & 63) * 4 + 5
        try:
            out.append(binascii.a2b_uu(line))
        except binascii.Error:
            try:                # with more at its end than its length says
                out.append(binascii.a2b_uu(line[:size // 3]))
            except binascii.Error:
                continue
    return b"".join(out)


def _decoded(raw: bytes, how: str) -> bytes:
    if how == "base64":
        return _base64(raw)
    if how == "quoted-printable":
        return binascii.a2b_qp(raw)
    return _uu(raw) if "uu" in how else raw


def _called(types: dict[str, list[str]], disposition: dict[str, list[str]]) -> list[str]:
    """The names an attachment goes by, without folders, as somebody who saves
    it would see them."""
    said = [*disposition.get("filename", ()), *types.get("name", ()), *disposition.get("name", ()),
            *types.get("filename", ())]
    return list(dict.fromkeys(name for one in said if (name := last_of(one))))


def last_of(name: str) -> str:
    """What is left of a name without the folders in front of it. Two of these
    are a backslash in Japan and in Korea."""
    name = re.split(r"[\\/:\u00a5\u20a9]", name.replace("\0", ""))[-1].strip()
    return name if name.strip(". ") else ""


class Mail:
    """A message, read from `start`. `parts` gives what is in it, one by one."""

    def __init__(self, data, start: int = 0, end: int | None = None):
        self.data, self.start, self.end = data, start, len(data) if end is None else end
        self.problems: list[str] = []
        self.encrypted = 0
        #: What the message says to whoever reads it, for the passwords in it.
        self.said: list[str] = []
        self._seen = 0

    def _say(self, what: str) -> None:
        if what not in self.problems:
            self.problems.append(what)

    def messages(self) -> list[tuple[int, int]]:
        """Where each message of a mailbox is, or nothing when it is one."""
        found = []
        for match in _FROM_LINE.finditer(self.data, 0, self.end):
            found.append((match.start(), match.end()))
            if len(found) > _MOST_MESSAGES:
                self._say(f"a mailbox of over {_MOST_MESSAGES} messages, and no more than those are read")
                break
        if len(found) < 2:
            return []
        return [(after, found[n + 1][0] if n + 1 < len(found) else self.end)
                for n, (_, after) in enumerate(found[:_MOST_MESSAGES])]

    def parts(self) -> Iterator[Part]:
        whole = self.messages() if self.data[:5] == b"From " else []
        if whole:
            for number, (start, end) in enumerate(whole, start=1):
                yield Part(f"message {number}.eml", "message", "message/rfc822", bytes(self.data[start:end]),
                           [(start, end - start)])
            return
        yield from self._part(self.data, self.start, self.end, None, 0, False)

    def _part(self, data, start: int, end: int, place: tuple[int, int] | None, depth: int,
              inner: bool, parent: str = "") -> Iterator[Part]:
        """The parts from `start` to `end` of `data`, which is the file unless
        `place` says where in the file it was decoded from."""
        self._seen += 1
        if self._seen > _MOST_PARTS:
            self._say(f"over {_MOST_PARTS} parts, and no more are read")
            return
        found, body = headers(data, start, end)
        if depth == 0:
            self.said += [words(one) for name in ("subject", "date") for one in found.get(name, ())]
        said = [_KIND.match(value) for value in found.get("content-type", ())]
        types = [parameters(";" + one[2]) for one in said if one]
        kinds = [one[1].lower() for one in said if one]
        kind = next((one for one in kinds if "/" in one), "message/rfc822" if parent == "multipart/digest" else "text/plain")
        ways = list(dict.fromkeys(match[0] for value in found.get("content-transfer-encoding", ())
                                  if (match := _ENCODING.search(value.lower()))))
        if any(one.startswith("multipart/") for one in kinds):
            kind = next(one for one in kinds if one.startswith("multipart/"))
            marks = [mark for one in types for mark in one.get("boundary", ())]
            yield from self._multipart(data, body, end, place, depth, kind, marks, ways)
            return
        merged: dict[str, list[str]] = {}
        for one in types:
            for name, values in one.items():
                merged.setdefault(name, []).extend(values)
        shown = ";".join(found.get("content-disposition", ()))
        names = _called(merged, parameters(";" + shown))
        where = place or (body, end - body)
        raw = bytes(data[body:end])
        done: list[bytes] = []
        for way in ways or [""]:
            content = _decoded(raw, way)
            if content and content not in done:
                done.append(content)
                yield from self._told(content, kind, names, where, bool(ways), found, merged, shown, inner)
        if kind.startswith("text/") and not ways or kind == "text/plain" and not names:
            # In the text itself, as programs did before there was MIME, and as
            # some still read it.
            for match in _UU_BEGIN.finditer(raw):
                name = _readable(match[1]).strip().strip('"')
                inside = raw[match.end():]
                content = _base64(inside.partition(b"====")[0]) if match[0].startswith(b"begin-") else _uu(inside)
                self._seen += 1
                if self._seen > _MOST_PARTS:
                    break
                if len(content) > 16:
                    yield Part(last_of(name) or "attachment", "attachment", "", content,
                               [place or (body + match.start(), end - body - match.start())])

    def _told(self, content: bytes, kind: str, names: list[str], where: tuple[int, int], encoded: bool,
              found, types, shown: str, inner: bool) -> Iterator[Part]:
        """One decoded part, with what it is to the message."""
        from .archives import _RUNNABLE_EXTENSIONS

        name = next((n for n in names if n.lower().rstrip(". ").endswith(_RUNNABLE_EXTENSIONS)), names[0] if names else "")
        what = "attachment" if names or "attachment" in shown.lower() else "part"
        if kind in ("application/pkcs7-mime", "application/x-pkcs7-mime") or name.lower().endswith(".p7m"):
            signed = _signed(content)
            if signed is None:
                self.encrypted += _ENVELOPED in content[:64]
            elif signed:
                yield Part("signed message.eml", "message", kind, signed, [where])
                return
        named = ""
        if what == "part":
            location = (found.get("content-location") or [""])[0]
            named = last_of(re.split(r"[?#]", location)[0]) if inner else ""
            if kind in ("text/html", "application/xhtml+xml"):
                what = "page"
            elif kind.startswith("text/") and not named:
                what = "text"
            elif kind.startswith("message/"):
                what = "message"
        if not name:
            name = (named if what != "attachment" else "") or what
            if "." not in name:
                name += _EXTENSIONS.get(kind, "")
        if kind.startswith("text/"):
            charset = (types.get("charset") or [""])[0]
            if _WIDE.match(charset) and not content.startswith((b"\xff\xfe", b"\xfe\xff")):
                content = _in(content, charset).encode("utf-8", "replace")
                encoded = True
        for family, mark in (("png", b"\x89PNG"), ("gif", b"GIF8"), ("jpeg", b"\xff\xd8\xff")):
            if content.startswith(mark) and (images.end_of(family, content) or 0) >= len(content) - 2:
                what = "picture"
        if what in ("text", "page") and len(self.said) < 64:
            self.said.append(_in(content[:1 << 20], (types.get("charset") or [""])[0] or "utf-8"))
        if what == "text" and not encoded:
            what = "readable"       # in the file as it is, and read there
        yield Part(name, what, kind, content, [where], max(len(names), 1))

    def _multipart(self, data, body: int, end: int, place, depth: int, kind: str, said: list[str],
                   ways: list[str]) -> Iterator[Part]:
        if depth >= _MOST_DEPTH:
            self._say(f"parts in parts over {_MOST_DEPTH} deep, and those are not read")
            return
        marks: list[tuple[int, int, bool]] = []
        for mark in dict.fromkeys(said):
            if mark.strip():
                marks = self._marks(data, body, end, mark.rstrip().encode("utf-8", "replace"))
                if any(not last for *_, last in marks):
                    break
                marks = []
        if not marks and "base64" in ways and place is None:
            # Not allowed, and decoded by some all the same.
            inside = _base64(bytes(data[body:end]))
            if b"--" in inside[:_MOST_HEADER]:
                yield from self._multipart(inside, 0, len(inside), (body, end - body), depth + 1, kind, said, [])
                return
        if not marks:
            guessed = _GUESSED.search(data, body, end)
            if not guessed:
                return
            self._say("the mark between its parts is not the one it says it has")
            marks = self._marks(data, body, end, guessed[1])
        for number, (_, after, last) in enumerate(marks):
            stop = marks[number + 1][0] if number + 1 < len(marks) else end
            if not last and after < stop:
                yield from self._part(data, after, stop, place, depth + 1, True, kind)

    @staticmethod
    def _marks(data, body: int, end: int, mark: bytes) -> list[tuple[int, int, bool]]:
        """(where the line before it ends, where the next begins, whether it
        is the last) of each line that parts are divided by."""
        line = re.compile(rb"(?:\A|\r\n|\r|\n|(?<=[\r\n]))--" + re.escape(mark) + rb"(--)?[ \t]*(?:\r\n|\r|\n|\Z)")
        out: list[tuple[int, int, bool]] = []
        at = body
        while len(out) <= _MOST_PARTS:
            match = line.search(data, at, end)
            if not match:
                break
            out.append((match.start(), match.end(), bool(match[1])))
            # The end of one line may be the start of the next.
            at = match.end()
        return out


def _signed(data: bytes) -> bytes | None:
    """The message in one that is signed in one piece, "" for a signature
    without one, or nothing when it is no such thing."""
    if data[:1] != b"0" or _SIGNED not in data[:64]:
        return None
    at = data.find(_DATA, 0, 256)
    if at < 0:
        return b""
    at += len(_DATA)
    got: list[bytes] = []
    for _ in range(1 << 20):
        if at + 2 > len(data):
            break
        tag, size = data[at], data[at + 1]
        at += 2
        if size > 0x80:
            count = size & 127
            if count > 8:
                break
            size = int.from_bytes(data[at:at + count], "big")
            at += count
        elif size == 0x80 and tag != 4:
            size = 0
        if tag in (0xA0, 0x24) and not got:
            continue                # goes into it
        if tag != 4:
            break
        got.append(data[at:at + size])
        at += size
    return b"".join(got)


def active(data: bytes, most: int = 64 << 20) -> bytes | None:
    """The document in `ActiveMime`, which begins at a place that varies."""
    if not data.startswith(b"ActiveMime"):
        return None
    at = data.find(b"\x78", 10, 2048)
    while at >= 0:
        try:
            unpacked = zlib.decompressobj().decompress(bytes(data[at:]), most)
        except zlib.error:
            unpacked = b""
        if len(unpacked) > 512:
            return unpacked
        at = data.find(b"\x78", at + 1, 2048)
    return None


#: How much of what is found is kept for whoever opens it. More than that is
#: read again then.
_KEPT = 16 << 20


@dataclass
class Outline:
    """What there is to open and where, and how to get it again."""

    again: Callable[[Any, list[str]], Iterator[Part]]
    kept: list[Part] | None = field(default_factory=list)
    places: list[tuple[int, int]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    size: int = 0               # how much of the file was read
    said: list[str] = field(default_factory=list)
    shut = ""


def read_again(family: str, start: int = 0, said: list[str] | None = None) -> Callable[[Any, list[str]], Iterator[Part]]:
    """What gives the parts of a file of this kind."""
    def message(data, problems: list[str]) -> Iterator[Part]:
        whole = Mail(data, start)
        yield from whole.parts()
        problems += whole.problems
        if said is not None:
            said.extend(whole.said)
        if whole.encrypted:
            problems.append("encrypted, and stays shut")

    def document(data, problems: list[str]) -> Iterator[Part]:
        inside = active(data[:])
        if inside is None:
            problems.append("no document in it that could be unpacked")
        else:
            yield Part("document.ole", "document", "", inside, [(0, len(data))])

    def attachments(data, problems: list[str]) -> Iterator[Part]:
        from . import tnef          # which needs what is above

        yield from tnef.parts(data, problems)
    return {"mail": message, "activemime": document, "tnef": attachments}[family]


def outline(data, family: str, start: int = 0) -> Outline:
    said: list[str] = []
    out = Outline(read_again(family, start, said), size=len(data), said=said)
    size = 0
    for one in out.again(data, out.problems):
        out.counts[one.what] = out.counts.get(one.what, 0) + 1
        if one.what in ("picture", "readable"):
            continue                # whole, and nothing else; read where it is
        out.places += one.places
        size += len(one.content)
        if size > _KEPT:
            out.kept = None
        if out.kept is not None:
            out.kept.append(one)
    return out
