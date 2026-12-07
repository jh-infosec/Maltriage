"""
A PDF's streams: where its compressed data is, and which of it is a file.

A PDF is text structure around streams, and nearly every stream is
compressed: page content, fonts, images, object streams. So a PDF of plain
text with one embedded font or picture was "a hot window in an otherwise
low-entropy file", `medium`, and on the documents corpus that held 15 of
161 PDFs at the gate, every one of them by that alone.

A stream's bytes are the PDF's own business, as an image's pixels are the
image's. This module finds each stream (the `stream` keyword after a
dictionary, to the first `endstream` after it) and returns its byte range
for the file type extractor to publish as a region the format declares.
Bytes outside every stream, such as data appended after `%%EOF`, are still
scored as before.

One kind of stream is not the PDF's business: an embedded file, which is
somebody else's file carried inside, and which PDF delivers as attachments.
Those are left out of the regions, so a hot one is still `medium`, and are
counted for a finding of their own. A stream is an embedded file if its
dictionary says `/Type /EmbeddedFile`, or if a file specification's `/EF`
names its object; a file specification inside a compressed object stream
cannot be seen, which is the gap.

Searching for `endstream` rather than trusting `/Length` can only end a
region early, never late, which is the safe direction: what a region does
not cover is scored.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_STREAM = re.compile(rb">>\s*stream(?:\r\n|\n|\r)")
_OBJ = re.compile(rb"(\d+)\s+(\d+)\s+obj\b")
_EMBEDDED_TYPE = re.compile(rb"/Type\s*/EmbeddedFile\b")
_EF = re.compile(rb"/EF\s*<<(.*?)>>", re.S)
_REF = re.compile(rb"(\d+)\s+\d+\s+R\b")
_MAX_STREAMS = 200_000
_LOOKBACK = 8192


@dataclass
class Stream:
    start: int
    end: int
    embedded: bool


def streams(data: bytes) -> list[Stream] | None:
    """Every stream's data range, or `None` if this is not a PDF."""
    if not data.startswith(b"%PDF"):
        return None
    embedded_objects = {int(ref) for match in _EF.finditer(data)
                        for ref in _REF.findall(match.group(1))}
    out: list[Stream] = []
    for count, match in enumerate(_STREAM.finditer(data)):
        if count >= _MAX_STREAMS:
            break
        start = match.end()
        stop = data.find(b"endstream", start)
        if stop < 0:
            stop = len(data)
        end = stop
        # The end-of-line before `endstream` is not the stream's.
        if end > start and data[end - 1:end] == b"\n":
            end -= 1
        if end > start and data[end - 1:end] == b"\r":
            end -= 1
        header_from = max(0, match.start() - _LOOKBACK)
        header = data[header_from:match.start()]
        objects = list(_OBJ.finditer(header))
        dictionary = header[objects[-1].end():] if objects else header
        number = int(objects[-1].group(1)) if objects else None
        embedded = bool(_EMBEDDED_TYPE.search(dictionary)) or number in embedded_objects
        out.append(Stream(start, max(start, end), embedded))
    return out


def regions(path: Path, size: int, limit: int) -> tuple[list[tuple[int, int]], int] | None:
    """The (offset, length) of every stream that is not an embedded file,
    and how many are, or `None` for a file this does not read."""
    if size <= 0 or size > limit:
        return None
    try:
        with path.open("rb") as handle:
            data = handle.read(size)
    except OSError:
        return None
    found = streams(data)
    if found is None:
        return None
    return ([(s.start, s.end - s.start) for s in found if not s.embedded and s.end > s.start],
            sum(1 for s in found if s.embedded))
