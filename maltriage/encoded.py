"""
A long run of base64 in a program that decodes to random-looking data.

Text is how a loader keeps a payload quiet. Base64 of encrypted bytes is only
three quarters as random as the bytes, so the entropy pass, which would hold
the bytes, says nothing about the text; and until v0.7.34 the most this tool
said was `secret_candidate`, at `low`.

Decoded, the run is judged as the bytes it stands for. Measured on 1,955
distinct programs in Program Files, base64 is common and is nearly always
certificates, pictures, text and tables: 2 programs carried a run that decoded
to 4 KiB or more of data as random as an encrypted payload, of no format known
here. Of 59 in a Downloads folder, none did.

A program in base64 is not hot, and is the `base64_encoded_pe_header` rule's
business. Not found here: the URL-safe and any other alphabet, a payload cut
into pieces shorter than the limit, and one that is not hot once decoded.
"""

from __future__ import annotations

import base64
import re
import struct
from pathlib import Path
from typing import Any

from . import icon, images
from .base import StreamExtractor
from .config import config_int, config_list, config_ratio
from .entropy import ratio, shannon
from .models import mk_finding

_LETTERS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_TEXT = _LETTERS + b"\r\n"
_BLOCK = 1 << 20
#: The longest run waited for whole. A longer one is judged in pieces.
_MAX_RUN = 8 << 20
#: A look this wide, this often, finds any run worth reading: the shortest is
#: longer than two steps.
_STEP, _LOOK = 1024, 32

_PICTURES = ((b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8", "gif"), (b"\xff\xd8\xff", "jpeg"))


def _picture(data: bytes, threshold: float) -> bool:
    """Whether `data` is a picture, walked to its end by its own structure:
    what its first bytes claim is not taken for it."""
    for magic, name in _PICTURES:
        if data.startswith(magic):
            try:
                end = images._WALKERS[name](data)
            except (IndexError, struct.error):
                return False
            return bool(end) and end >= len(data) - 16
    # An icon is its frames, one after the other: a hot one has to be a PNG,
    # and anything between or after them is not the icon's.
    at = 0
    frames = sorted(icon.frames(data, len(data)) or [])
    for start, size in frames:
        frame = data[start:start + size]
        if start - at > (6 + 16 * len(frames) if not at else 16) or (
                ratio(shannon(frame), size) >= threshold and images._png(frame) != size):
            return False
        at = max(at, start + size)
    return bool(frames) and at >= len(data) - 16


def _decode(text: bytes) -> bytes:
    """`text` with the `=` that ends it put back: it is not in the run, and
    the bytes it stands for are a picture's last ones."""
    text = text[:-1] if len(text) % 4 == 1 else text + b"=" * (-len(text) % 4)
    return base64.b64decode(text)


class EncodedDataExtractor(StreamExtractor):
    """Long base64 runs in a program, ASCII or UTF-16, line breaks allowed.

    Most of a program is not text, so it is looked at every `_STEP` bytes and
    read in full only where a look lands in something that could be a run.
    """

    name = "encoded"

    def applies_to(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> bool:
        return ctx.get("family") in config_list(config, "embedded_program_families", [])

    def begin(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> None:
        self._least = max(4096, config_int(config, "base64_min_decoded_bytes", 4096))
        self._threshold = config_ratio(config, "entropy_window_ratio", 0.94)
        shortest = self._least * 4 // 3
        self._ascii = re.compile(rb"[A-Za-z0-9+/\r\n]{%d,}" % shortest)
        self._wide = re.compile(rb"(?:[A-Za-z0-9+/\r\n]\x00){%d,}" % shortest)
        #: Kept from one block to the next, so that a run across them is seen
        #: at its shortest in one of the two.
        self._keep = 4 * shortest
        self._buffer = bytearray()
        self._base = 0
        self._next = _BLOCK
        self._spans: list[list[int]] = []

    def feed(self, chunk: bytes) -> None:
        self._buffer += chunk
        if len(self._buffer) >= self._next:
            self._search(last=False)
            # Not before another block of it, however much a run left waiting.
            self._next = len(self._buffer) + _BLOCK

    def _worth_reading(self, data: bytes) -> bool:
        for at in range(0, len(data), _STEP):
            look = data[at:at + _LOOK]
            if not look.strip(_TEXT):
                return True
            even, odd = look[::2], look[1::2]
            if (not odd.strip(b"\x00") and not even.strip(_TEXT)) or \
                    (not even.strip(b"\x00") and not odd.strip(_TEXT)):
                return True
        return False

    def _search(self, last: bool) -> None:
        data = bytes(self._buffer)
        keep = min(self._keep, len(data))
        if self._worth_reading(data):
            for pattern in (self._ascii, self._wide):
                for match in pattern.finditer(data):
                    low, high = match.span()
                    if high == len(data) and not last and high - low < _MAX_RUN:
                        # It goes on in the next block: wait for the rest.
                        keep = max(keep, high - low)
                        continue
                    self._judge(match.group(), self._base + low, self._base + high)
        drop = len(data) - keep
        del self._buffer[:drop]
        self._base += drop

    def _judge(self, run: bytes, low: int, high: int) -> None:
        text = run.translate(None, b"\r\n\x00")
        if len(text) * 3 // 4 < self._least:
            return
        decoded = _decode(text)
        if ratio(shannon(decoded), len(decoded)) < self._threshold:
            return
        # The byte before a string can be a letter too: .NET writes a string's
        # length there, and the run then starts one early (v0.7.35).
        if any(_picture(_decode(text[early:]), self._threshold) for early in range(4)):
            return
        for span in reversed(self._spans):
            if span[1] < self._base:
                break
            if low <= span[1] and high >= span[0]:
                # The rest of a run judged in pieces.
                span[0], span[1] = min(low, span[0]), max(high, span[1])
                span[2] = max(span[2], len(decoded))
                return
        self._spans.append([low, high, len(decoded)])

    def finish(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        self._search(last=True)
        self._buffer = bytearray()
        listed = config_int(config, "embedded_max_listed", 64)
        return {"base64_payloads": len(self._spans),
                "largest_decoded_bytes": max((s[2] for s in self._spans), default=0),
                "spans": [{"offset": low, "length": high - low, "decoded_bytes": size}
                          for low, high, size in sorted(self._spans)[:listed]]}

    def findings(self, data: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        if not data["base64_payloads"]:
            return []
        return [mk_finding(self.name, "encoded_data",
            f"{data['base64_payloads']} run(s) of base64 that decode to random-looking data "
            f"of no picture's structure, the largest {data['largest_decoded_bytes']} bytes "
            f"decoded, the first at offset {data['spans'][0]['offset']}: how a program "
            "carries an encrypted payload as text", "medium",
            evidence=[{"name": "base64_payloads", "value": data["base64_payloads"]},
                      {"name": "largest_decoded_bytes",
                       "value": data["largest_decoded_bytes"]},
                      {"name": "offset", "value": data["spans"][0]["offset"]}])]
