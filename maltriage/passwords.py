"""
Passwords that come with what they lock.

An archive with a password cannot be looked into by a mail filter, and the
person it is for has to be told the password, so it is in the message. It is
also in the page that builds the archive, in the name of a file, in a text or a
batch file beside it, or in the archive's comment. All of those are read before
what they came with is opened, and every word near one that means "password" is
tried, in some thirty languages, and then every other word, while there is time.

Also tried: what a user gives with `--password`, and a few that are in general
use, `infected` first, which is what samples are passed on with.

Which one it was is not in any report, only where it was found. A password in a
picture is not found: that would take reading the picture.
"""

from __future__ import annotations

import html
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Iterator

#: What is tried on everything.
USUAL = ("infected", "1234", "12345", "123456", "password", "malware", "virus", "123", "111", "777", "0000", "1111",
         "2468", "123123", "12345678", "123456789", "qwerty", "admin", "test")

#: "password" and what stands for it, as it is written in a message.
_CUE = re.compile(
    r"(?i)(?:pass(?:[\s_-]?(?:word|code|wort|phrase|key|wd))?|(?<![a-z])(?:p/w|pwd?|psw|pw|pin|psswrd)(?![a-z])|"
    r"(?:access|unlock|security|zip|archive|open(?:ing)?)[\s_-]?(?:code|key)|"
    r"contrase(?:\u00f1|n)a|clave|c(?:\u00f3|o)digo|senha|palavra[\s-]passe|mots?[\s-]de[\s-]passe|mdp|"
    r"kennwort|losungswort|wachtwoord|toegangscode|parol[ae]?|\u015fifre|sifre|has(?:\u0142|l)o|heslo|jelsz(?:\u00f3|o)|"
    r"l(?:\u00f6|o)senord|adgangskode|kodeord|passord|salasana|\u03ba\u03c9\u03b4\u03b9\u03ba|lozinka|geslo|slapta\u017eodis|"
    r"\u043f\u0430\u0440\u043e\u043b|\u043a\u043e\u0434\s|m\u1eadt\s?kh\u1ea9u|mat\s?khau|kata\s?sandi|sandi|"
    r"\u5bc6\u7801|\u5bc6\u78bc|\u53e3\u4ee4|\u30d1\u30b9\u30ef\u30fc\u30c9|\u30d1\u30b9|\uc554\ud638|\ube44\ubc00\ubc88\ud638|"
    r"\u0643\u0644\u0645\u0629|\u05e1\u05d9\u05e1\u05de|\u0e23\u0e2b\u0e31\u0e2a|\u092a\u093e\u0938\u0935\u0930\u094d\u0921)"
    r"[^\W\d_]{0,12}")
#: How a batch file and a shortcut give one to an unpacker.
_SWITCH = re.compile(r"""(?i)(?:^|[\s"'])[-/](?:h?p|password[:=\s]|pass[:=])\s?("[^"\r\n]{1,64}"|'[^'\r\n]{1,64}'|[^\s"']{1,64})""")
_QUOTED = re.compile("[\"'\u201c\u201d\u201e\u00ab\u00bb\u2018\u2019\u300c\u300e`\\[(<]([^\"'\u201c\u201d\u201e\u00ab\u00bb\u2018\u2019\u300d\u300f`\\])>\r\n]{2,64})"
                     "[\"'\u201c\u201d\u201e\u00ab\u00bb\u2018\u2019\u300d\u300f`\\])>]")
_PRINTED = re.compile(r"[!-~]{2,64}")
_LONG = re.compile(r"[A-Za-z0-9+/=_-]{100,}")
_AROUND = " \t\"'\u201c\u201d\u201e\u00ab\u00bb\u2018\u2019`<>()[]{}.,;:!?*_=-|/\\\u3001\u3002\uff1a\uff0c\u300c\u300d\u300e\u300f\u2013\u2014\u2022"
_MOST_TEXT, _MOST_NEAR, _MOST_FAR, _MOST_CUES = 1 << 20, 256, 5000, 64
_LONGEST = 64


def _shown(text: str) -> list[str]:
    """What a page shows: the text between its tags, in pieces. What ends
    nowhere is looked for once."""
    out, at, low = [], 0, text.lower()
    ends = {"<!--": "-->", "<style": "</style", "<script": "</script"}
    while True:
        begins = text.find("<", at)
        out.append(text[at:begins] if begins >= 0 else text[at:])
        if begins < 0:
            return out
        at = begins
        for mark in [mark for mark in ends if low.startswith(mark, begins)]:
            stop = low.find(ends[mark], begins)
            if stop < 0:
                del ends[mark]
            else:
                at = stop
        if text[at + 1:at + 2].isalpha() or text[at + 1:at + 2] in ("/", "!", "?") or at > begins:
            stop = text.find(">", at)
            if stop < 0:
                return out
            at = stop + 1
        else:
            out.append("<")
            at += 1


MESSAGE, PAGE, NAME, BESIDE, COMMENT = (
    "in the message", "in the page that carries it", "in a file's name", "in a file beside it", "in the archive's comment")
GIVEN, GENERAL = "given with --password", "one in general use"


@dataclass
class Keys:
    """The words found so far, each with where it was, the likely ones apart."""

    given: tuple[str, ...] = ()
    near: dict[str, str] = field(default_factory=dict)
    far: dict[str, str] = field(default_factory=dict)
    #: Whether what is looked at came in a message or was built by a page.
    sent: bool = False

    def _likely(self, word: str, where: str) -> None:
        if 0 < len(word) <= _LONGEST and len(self.near) < _MOST_NEAR:
            self.near.setdefault(word, where)

    def _token(self, word: str, where: str) -> None:
        """A word as it is and without what is written around words: which of
        that belongs to it is not known."""
        bare = word.strip(_AROUND)
        for one in (bare, word, word.rstrip(".,;:!?)\"'"), word.strip("\"'<>()[]")):
            self._likely(one, where)

    def text(self, text: str, where: str) -> None:
        """Every word that may be one, in what somebody reads."""
        text = text[:_MOST_TEXT]
        if "<" in text and re.search(r"(?i)<(?:html|body|div|p|br|span|td|b|a)\b", text):
            # With the tags out of it, once with a space in their place and once
            # with nothing: a word may be cut by them to hide it.
            shown = _shown(text)
            self._read(html.unescape(" ".join(shown)), where)
            self._read(html.unescape("".join(shown)), where, far=False)
            return
        self._read(text, where)

    def _read(self, text: str, where: str, far: bool = True) -> None:
        text = _LONG.sub(" ", text.replace("\u00a0", " ").replace("\u200b", "").replace("\ufeff", "").replace("\u00ad", ""))
        for number, cue in enumerate(_CUE.finditer(text)):
            if number >= _MOST_CUES:
                break
            after = text[cue.end():cue.end() + 160]
            before = text[max(0, cue.start() - 80):cue.start()]
            first = re.split(r"[:=\uff1a]|\bis\b|\bist\b|\bes\b|\best\b|\b\u00e8\b|\b\u00e9\b|\u306f|\u662f", after, maxsplit=1)
            told = first[1] if len(first) > 1 and len(first[0]) < 60 else after
            # The rest of its line, for one of several words.
            line = told.strip("\r\n\t ").split("\n")[0].strip()
            for word in told.split()[:3]:
                self._token(word, where)
            for word in _QUOTED.findall(after)[:3]:
                self._likely(word.strip(), where)
            if " " in line:
                self._likely(line, where)
                self._likely(line.strip(_AROUND), where)
            for word in [*after.split()[:10], *_PRINTED.findall(after)[:10], *before.split()[-3:][::-1]]:
                self._token(word, where)
        for word in _SWITCH.findall(text)[:_MOST_CUES]:
            self._likely(word.strip("\"'"), where)
            self._likely(word, where)
        if far:
            for word in _PRINTED.findall(text):
                if len(self.far) >= _MOST_FAR:
                    break
                bare = word.strip(_AROUND)
                for one in (bare, word):
                    if 2 < len(one) <= 40:
                        self.far.setdefault(one, where)

    def name(self, name: str, where: str = NAME) -> None:
        """A file's name, which may be all the message there is."""
        stem = re.split(r"[\\/]", name)[-1]
        stem = re.sub(r"(?i)(?:\.[a-z0-9]{1,5}){1,2}$", "", stem)
        self._read(stem.replace("_", " "), where)
        for word in re.split(r"[\s_()\[\]{}=,;-]+", stem):
            if 2 < len(word) <= 40 and len(self.far) < _MOST_FAR:
                self.far.setdefault(word, where)

    def year(self, text: str) -> None:
        """A message that says "this year" as its password is as good as one
        that gives it."""
        for found in re.findall(r"\b(20\d\d)\b", text)[:2]:
            self._likely(found, MESSAGE)
            self._likely(found * 2, MESSAGE)

    def words(self) -> Iterator[tuple[str, str]]:
        """(a password, where it was), the likely ones first."""
        seen: set[str] = set()
        for group in (((word, GIVEN) for word in self.given), list(self.near.items()),
                      ((word, GENERAL) for word in USUAL), list(self.far.items())):
            for word, where in group:
                if word not in seen:
                    seen.add(word)
                    yield word, where


@dataclass
class Finder:
    """What tries them on one file, for as long as there is time to. `left` is
    how many seconds there are for all files together, in a list that the
    finders of one scan share."""

    keys: Keys
    left: list[float]
    stop: Callable[[], bool] = lambda: False
    #: What opened something, and where it was found.
    found: dict[str, str] = field(default_factory=dict)
    gave_up: bool = False

    def find(self, opens: Callable[[str], bool]) -> str | None:
        """The password for which `opens` says so."""
        started = time.monotonic()
        try:
            for word in self.found:
                if opens(word):
                    return word
            for word, where in self.keys.words():
                if word in self.found:
                    continue
                if time.monotonic() - started > self.left[0] or self.stop():
                    self.gave_up = True
                    return None
                if opens(word):
                    self.found[word] = where
                    return word
        finally:
            self.left[0] -= time.monotonic() - started
        return None
