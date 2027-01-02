"""
Where a PNG, GIF or JPEG ends, by its own structure.

An image is compressed data in a thin wrapper: a PNG's IDAT chunks are
deflate, a GIF's image blocks are LZW, a JPEG's scans are Huffman-coded.
A small image is a little header and palette, which are quiet, and a few
kilobytes of that compressed data, which are not, so the entropy pass saw
"one hot window in an otherwise low-entropy file" and said `medium`. On 94
help files in v0.7.16 that was every file held at the gate: 406 GIFs and 4
JPEGs inside them.

The image's bytes are its own business; bytes after where the image ends
are not. This module walks each format's structure to its end (a PNG's
IEND chunk, a GIF's trailer, a JPEG's end-of-image marker after its last
scan) and returns that offset, which the file type extractor publishes as
the region the format declares. A hot window inside it is the image; one
past it, an appended payload, is still `medium`.

Every walk is bounded and checks each length against the file; any
structure that does not hold returns `None`, and the entropy pass then
treats every byte as before, which is the safe direction to fail in.
"""

from __future__ import annotations

import struct
from pathlib import Path

_MAX_CHUNKS = 100_000


def _png(data: bytes) -> int | None:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    at = 8
    for index in range(_MAX_CHUNKS):
        if at + 12 > len(data):
            return None
        length = struct.unpack_from(">I", data, at)[0]
        kind = data[at + 4:at + 8]
        if not kind.isalpha() or length > 0x7FFFFFFF:
            return None
        if index == 0 and kind != b"IHDR":
            return None
        end = at + 12 + length
        if end > len(data):
            return None
        if kind == b"IEND":
            return end
        at = end
    return None


def _sub_blocks(data: bytes, at: int) -> int | None:
    """Past a chain of GIF data sub-blocks and its zero terminator."""
    while True:
        if at >= len(data):
            return None
        size = data[at]
        at += 1
        if size == 0:
            return at
        at += size


def _gif(data: bytes) -> int | None:
    if data[:6] not in (b"GIF87a", b"GIF89a") or len(data) < 13:
        return None
    flags = data[10]
    at = 13 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
    for _ in range(_MAX_CHUNKS):
        if at >= len(data):
            return None
        block = data[at]
        if block == 0x3B:
            return at + 1
        if block == 0x21:
            if at + 2 > len(data):
                return None
            at = _sub_blocks(data, at + 2)
        elif block == 0x2C:
            if at + 10 > len(data):
                return None
            local = data[at + 9]
            at += 10 + (3 << ((local & 7) + 1) if local & 0x80 else 0)
            at = _sub_blocks(data, at + 1)      # the LZW code size, then the data
        else:
            return None
        if at is None:
            return None
    return None


def _jpeg(data: bytes) -> int | None:
    if data[:2] != b"\xff\xd8":
        return None
    at = 2
    for _ in range(_MAX_CHUNKS):
        # Fill bytes before a marker are allowed.
        while at < len(data) and data[at] == 0xFF and at + 1 < len(data) and data[at + 1] == 0xFF:
            at += 1
        if at + 2 > len(data) or data[at] != 0xFF:
            return None
        marker = data[at + 1]
        if marker == 0xD9:
            return at + 2
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            at += 2
            continue
        if at + 4 > len(data):
            return None
        length = struct.unpack_from(">H", data, at + 2)[0]
        if length < 2 or at + 2 + length > len(data):
            return None
        at += 2 + length
        if marker == 0xDA:
            # Entropy-coded data: runs to the next marker that is neither a
            # stuffed zero nor a restart.
            while True:
                at = data.find(b"\xff", at)
                if at < 0 or at + 1 >= len(data):
                    return None
                following = data[at + 1]
                if following == 0x00 or 0xD0 <= following <= 0xD7 or following == 0xFF:
                    at += 1 if following == 0xFF else 2
                    continue
                break
    return None


_WALKERS = {"png": _png, "gif": _gif, "jpeg": _jpeg}


def end(path: Path, family: str, size: int, limit: int) -> int | None:
    """Where the image in `path` ends, or `None` if its structure does not hold.

    Files larger than `limit` are not walked, and so get no region.
    """
    walker = _WALKERS.get(family)
    if walker is None or size <= 0 or size > limit:
        return None
    try:
        with path.open("rb") as handle:
            data = handle.read(size)
    except OSError:
        return None
    return end_of(family, data)


def end_of(family: str, data: bytes) -> int | None:
    """The same for one that is held already."""
    try:
        found = _WALKERS[family](data)
    except (IndexError, struct.error):
        return None
    return found if found is not None and 0 < found <= len(data) else None
