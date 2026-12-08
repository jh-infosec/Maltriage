"""
A PDF's streams: where its compressed data is, and which of it is a file.

A PDF is text structure around streams, and nearly every stream is
compressed: page content, fonts, images, object streams. So a PDF of plain
text with one embedded font or picture was "a hot window in an otherwise
low-entropy file", `medium`, and on the documents corpus that held 15 of
161 PDFs at the gate, every one of them by that alone.

A stream's bytes are the PDF's own business, as an image's pixels are the
image's, and this module returns their byte ranges for the file type
extractor to publish as regions the format declares. That makes a region
something an attacker would like to have, because a hot window inside one
is `low`. Until v0.7.21 a region was any `>> stream` to the next
`endstream` anywhere in the file, so a few bytes of text either side of a
payload appended after `%%EOF` made it "a PDF stream". A stream now has to
be the PDF's in three ways before its bytes are a region:

  - It is an object the PDF's own cross-reference lists: the newest
    `startxref`, then every section its `/Prev` and `/XRefStm` name,
    tables and cross-reference streams alike, and the object found at the
    listed offset carries the listed number. Stream syntax anywhere else,
    inside another stream's data or appended after the end, is not an
    object of this document.
  - It is whole: `N G obj`, a dictionary read with its strings, comments
    and nesting, `stream`, data to `/Length` (or to the first `endstream`
    when the length is missing or wrong, which can only end it early),
    `endstream`, `endobj`; and it ends before the last `%%EOF`.
  - Its bytes decode as the filter its dictionary declares, and only as
    far as they do: `/FlateDecode` to where the deflate data ends,
    `/DCTDecode` to the JPEG's end of image, `/JPXDecode` through its boxes
    and tile parts. Random bytes do not inflate, so a payload cannot become
    a region by claiming to be compressed. A stream with no filter, with a
    filter that carries no structure to check (CCITT and JBIG2 among them),
    or in an encrypted document decodes as nothing here, and is scored.

What this does not judge is what a stream that does decode decodes to.
Deflate can carry bytes stored rather than compressed, so a payload wrapped
in stored blocks inside a listed object is still a region; the same is true
of a PNG's image data, and it is said here rather than implied. How many
streams decode to no smaller than they are is counted, so a corpus can
say how often that shape is ordinary.

A file whose cross-reference cannot be read gets no regions at all and is
scored as before v0.7.19, which is the safe direction to fail in. Its
streams are still found, by reading objects in order from the start, so its
attachments are still counted.

One kind of stream is not the PDF's business however it decodes: an
embedded file, which is somebody else's file carried inside, and which PDF
delivers as attachments. Those are never regions, so a hot one is still
`medium`, and are counted for a finding of their own. A stream is an
embedded file if its dictionary says `/Type /EmbeddedFile`, or if a file
specification's `/EF` names its object, in the file's text or inside one of
its compressed object streams. Names are read with their `#xx` escapes
decoded, so `/Embedded#46ile` is `/EmbeddedFile`.
"""

from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from . import images

_WS = rb"[\x00\t\n\x0c\r ]"
_OBJ_AT = re.compile(_WS + rb"*(\d{1,10})" + _WS + rb"+(\d{1,5})" + _WS +
                     rb"+obj(?![A-Za-z0-9])")
#: An object header where one could start, for the walk that does not
#: trust the cross-reference: at the start of the file or after white space.
_OBJ_ANYWHERE = re.compile(rb"(?:(?<=[\x00\t\n\x0c\r ])|^)(\d{1,10})" + _WS + rb"+(\d{1,5})"
                           + _WS + rb"+obj(?![A-Za-z0-9])")
_SPACE = re.compile(rb"(?:[\x00\t\n\x0c\r ]|%[^\r\n]*)*")
_SPECIAL = re.compile(rb"[()<>%]")
_STARTXREF = re.compile(rb"startxref" + _WS + rb"+(\d{1,12})")
_SUBSECTION = re.compile(_WS + rb"*(\d{1,10})" + _WS + rb"+(\d{1,10})(?=" + _WS + rb")")
_ENTRY = re.compile(_WS + rb"*(\d{10})" + _WS + rb"+(\d{5})" + _WS + rb"+([nf])")
_INTEGER_OBJECT = re.compile(_WS + rb"*(\d{1,12})" + _WS + rb"+endobj")
_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_EF = re.compile(rb"/EF\s*<<")
_REF = re.compile(rb"(\d+)\s+\d+\s+R\b")
_LENGTH = re.compile(rb"/Length\s+(\d{1,12})(?:\s+(\d{1,5})\s+R\b)?")
_FILTER = re.compile(rb"/Filter\s*(?:\[\s*)?/([A-Za-z0-9]+)")
_TYPE = re.compile(rb"/Type\s*/([A-Za-z0-9]+)")
_W = re.compile(rb"/W\s*\[\s*(\d{1,2})\s+(\d{1,2})\s+(\d{1,2})\s*\]")
_INDEX = re.compile(rb"/Index\s*\[([\d\s]*)\]")
_SIZE = re.compile(rb"/Size\s+(\d{1,10})")
_PREV = re.compile(rb"/Prev\s+(\d{1,12})")
_XREFSTM = re.compile(rb"/XRefStm\s+(\d{1,12})")
_PREDICTOR = re.compile(rb"/Predictor\s+(\d{1,3})")
_COLUMNS = re.compile(rb"/Columns\s+(\d{1,6})")

_MAX_STREAMS = 200_000
_MAX_SECTIONS = 64
_MAX_ENTRIES = 1_000_000
_MAX_DICTIONARY = 1 << 20
#: Bytes inflated across the whole file, to check filters and to read
#: cross-reference and object streams. Streams past it are scored.
_MAX_INFLATE = 512 << 20
_MAX_KEPT = 16 << 20
_MAX_UNPREDICT = 8 << 20
#: Below this, deflate's own few bytes of overhead make any short stream
#: decode to no more than it holds; that is not the shape being counted.
_NOT_COMPRESSING_FLOOR = 1024
_MIN_SCAN = 64 << 20
_SCAN_PER_BYTE = 4
_FLATE = {b"FlateDecode", b"Fl"}
_DCT = {b"DCTDecode", b"DCT"}
_JPX = {b"JPXDecode"}


@dataclass
class Stream:
    start: int
    end: int
    embedded: bool = False
    #: Where the bytes stop decoding as the declared filter, or `None` if
    #: they do not decode at all. Only `start` to here can be a region.
    decoded_to: int | None = None
    number: int | None = None
    #: Where the object's header starts, and its dictionary as written.
    offset: int = 0
    raw_dictionary: bytes = b""
    #: The dictionary's top level, name escapes decoded: each string and
    #: nested dictionary stands as an empty `()` or `<<>>`, so a value is
    #: never read past one, and comments are gone.
    dictionary: bytes = b""
    listed: bool = False
    #: A deflate stream of 1 KiB or more that decodes to no more bytes than
    #: it holds: stored rather than compressed.
    not_compressing: bool = False


@dataclass
class Walk:
    """What `regions` found, for the file type extractor to publish."""
    regions: list[tuple[int, int]] = field(default_factory=list)
    embedded: int = 0
    streams: int = 0
    cross_reference: bool = False
    encrypted: bool = False
    not_compressing: int = 0


class _State:
    """What one file's walk may spend, and what it has learned.

    Every bound is per file, because the work is driven by what the file
    says: a hundred thousand object headers whose dictionaries never close
    would otherwise each be read to the dictionary limit, and a hundred
    thousand streams with no `endstream` would each search to the end.
    """

    def __init__(self, size: int = 0) -> None:
        self.inflate = _MAX_INFLATE
        self.encrypted = False
        #: Bytes of dictionary text read, across every attempt.
        self.scan = max(_MIN_SCAN, _SCAN_PER_BYTE * size)
        #: Bytes of cross-reference stream rows undone, in a Python loop.
        self.unpredict = _MAX_UNPREDICT
        #: The last `endstream` search: from where, and what it found.
        self.endstream = (-1, -1)

    def next_endstream(self, data: bytes, start: int) -> int:
        searched, found = self.endstream
        if 0 <= searched <= start and (found < 0 or found >= start):
            return found
        found = data.find(b"endstream", start)
        self.endstream = (start, found)
        return found


def _names(text: bytes) -> bytes:
    return _ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), text)


def _space(data: bytes, at: int) -> int:
    return _SPACE.match(data, at).end()


def _dictionary(data: bytes, at: int, state: _State) -> tuple[int, bytes] | None:
    """The end of the dictionary that opens at `at`, and its top level, or
    `None` if it does not close or the file's reading budget is spent."""
    if data[at:at + 2] != b"<<" or state.scan <= 0:
        return None
    limit = min(len(data), at + _MAX_DICTIONARY, at + state.scan)
    found = _read_dictionary(data, at, limit)
    state.scan -= (found[0] if found else limit) - at
    return found


def _read_dictionary(data: bytes, at: int, limit: int) -> tuple[int, bytes] | None:
    depth, i, flat = 0, at, bytearray()
    while i < limit:
        match = _SPECIAL.search(data, i, limit)
        if match is None:
            return None
        j = match.start()
        if depth == 1:
            flat += data[i:j]
        c = data[j]
        if c == 0x28:                      # ( a string: nested, with escapes
            level, k = 1, j + 1
            while k < limit and level:
                b = data[k]
                if b == 0x5C:
                    k += 2
                    continue
                level += (b == 0x28) - (b == 0x29)
                k += 1
            if level:
                return None
            i = k
            if depth == 1:
                flat += b" () "
        elif c == 0x25:                    # % a comment, to the end of the line
            k = j
            while k < limit and data[k] not in b"\r\n":
                k += 1
            i = k
        elif c == 0x3C:
            if data[j + 1:j + 2] == b"<":  # << a dictionary
                depth += 1
                i = j + 2
                if depth == 2:
                    flat += b" <<>> "
            else:                          # < a hex string
                k = data.find(b">", j + 1, limit)
                if k < 0:
                    return None
                i = k + 1
                if depth == 1:
                    flat += b" <> "
        elif data[j + 1:j + 2] == b">":    # >>
            depth -= 1
            i = j + 2
            if depth == 0:
                return i, _names(bytes(flat))
        else:                              # a stray >
            i = j + 1
    return None


def _object(data: bytes, at: int, number: int | None, state: _State) -> Stream | None:
    """The stream object whose header is at `at`, up to its data, if it is
    one and carries `number`."""
    header = _OBJ_AT.match(data, at)
    if header is None or (number is not None and int(header.group(1)) != number):
        return None
    opening = _space(data, header.end())
    found = _dictionary(data, opening, state)
    if found is None:
        return None
    closing, flat = found
    keyword = _space(data, closing)
    if data[keyword:keyword + 6] != b"stream":
        return None
    start = keyword + 6
    if data[start:start + 2] == b"\r\n":
        start += 2
    elif data[start:start + 1] in (b"\n", b"\r"):
        start += 1
    else:
        return None
    return Stream(start, start, number=int(header.group(1)), offset=header.start(1),
                  raw_dictionary=data[opening:closing], dictionary=flat)


def _finish(data: bytes, stream: Stream, length: int | None, state: _State) -> int | None:
    """Set where the stream's data ends; return where its object ends, or
    `None` if the object is not whole."""
    start, stop, after = stream.start, None, None
    if length is not None and start + length <= len(data):
        tail = _space(data, start + length)
        if data[tail:tail + 9] == b"endstream":
            stop, after = start + length, tail + 9
    if stop is None:
        found = state.next_endstream(data, start)
        if found < 0:
            return None
        stop, after = found, found + 9
        if stop > start and data[stop - 1:stop] == b"\n":
            stop -= 1
        if stop > start and data[stop - 1:stop] == b"\r":
            stop -= 1
    closing = _space(data, after)
    if data[closing:closing + 6] != b"endobj":
        return None
    stream.end = max(start, stop)
    return closing + 6


def _length(data: bytes, flat: bytes, offsets: dict[int, list[int]]) -> int | None:
    """`/Length`, direct or through the object it refers to."""
    match = _LENGTH.search(flat)
    if match is None:
        return None
    if match.group(2) is None:
        return int(match.group(1))
    number = int(match.group(1))
    for at in offsets.get(number, []):
        header = _OBJ_AT.match(data, at)
        if header is not None and int(header.group(1)) == number:
            value = _INTEGER_OBJECT.match(data, header.end())
            if value:
                return int(value.group(1))
    return None


def _inflate(blob: bytes, state: _State, keep: int = 0) -> tuple[int, int, bytes] | None:
    """How many bytes of `blob` are deflate data that decodes, how many
    bytes they decode to, and up to `keep` of those; `None` if they do not
    decode, or the file's inflate budget runs out first."""
    inflater = zlib.decompressobj()
    kept, produced, pending = bytearray(), 0, blob
    try:
        while pending and not inflater.eof:
            if state.inflate <= 0:
                return None
            out = inflater.decompress(pending, min(state.inflate, 1 << 20))
            state.inflate -= len(out)
            produced += len(out)
            if len(kept) < keep:
                kept += out[:keep - len(kept)]
            if inflater.unconsumed_tail == pending and not out:
                break
            pending = inflater.unconsumed_tail
    except zlib.error:
        return None
    used = len(blob) - len(inflater.unused_data) if inflater.eof else len(blob) - len(pending)
    return (used, produced, bytes(kept)) if used > 2 and produced else None


def _codestream(blob: bytes, at: int) -> int | None:
    """Where a JPEG 2000 codestream starting at `at` ends, walked through
    its marker segments and tile parts."""
    if blob[at:at + 4] != b"\xff\x4f\xff\x51":
        return None
    at += 2
    for _ in range(100_000):
        if at + 2 > len(blob) or blob[at] != 0xFF:
            return None
        marker = blob[at + 1]
        if marker == 0xD9:
            return at + 2
        if at + 4 > len(blob):
            return None
        length = struct.unpack_from(">H", blob, at + 2)[0]
        if marker == 0x90:                 # SOT: the tile part's own length
            if length != 10 or at + 12 > len(blob):
                return None
            whole = struct.unpack_from(">I", blob, at + 6)[0]
            if whole == 0:
                return len(blob) if blob.endswith(b"\xff\xd9") else None
            if whole < 14:
                return None
            at += whole
        else:
            if length < 2:
                return None
            at += 2 + length
    return None


def _jpx(blob: bytes) -> int | None:
    """Where a JPEG 2000 file or bare codestream ends."""
    if blob.startswith(b"\xff\x4f"):
        return _codestream(blob, 0)
    if not blob.startswith(b"\x00\x00\x00\x0cjP  \r\n\x87\n"):
        return None
    at = 0
    for _ in range(10_000):
        if at + 8 > len(blob):
            return None
        length, kind = struct.unpack_from(">I4s", blob, at)
        header = 8
        if length == 1:
            if at + 16 > len(blob):
                return None
            length, header = struct.unpack_from(">Q", blob, at + 8)[0], 16
        elif length == 0:
            length = len(blob) - at
        if length < header or at + length > len(blob):
            return None
        if kind == b"jp2c":
            end = _codestream(blob[:at + length], at + header)
            return end if end == at + length else None
        at += length
    return None


def _decode(data: bytes, stream: Stream, state: _State, keep: int = 0) -> bytes:
    """Set how far the stream's bytes decode as its declared filter, and
    return up to `keep` bytes of what a deflate stream decodes to."""
    match = _FILTER.search(stream.dictionary)
    if match is None or stream.end <= stream.start:
        return b""
    name, blob = match.group(1), data[stream.start:stream.end]
    end = None
    if name in _FLATE:
        found = _inflate(blob, state, keep)
        if found:
            end, produced, kept = found
            stream.not_compressing = end >= _NOT_COMPRESSING_FLOOR and produced <= end
            stream.decoded_to = stream.start + end
            return kept
    elif name in _DCT:
        try:
            end = images._WALKERS["jpeg"](blob)
        except Exception:
            end = None
    elif name in _JPX:
        end = _jpx(blob)
    if end:
        stream.decoded_to = stream.start + end
    return b""


def _unpredict(raw: bytes, predictor: int, columns: int, state: _State) -> bytes | None:
    """A cross-reference stream's rows with their PNG predictors undone."""
    if predictor < 10:
        return raw if predictor <= 1 else None
    if len(raw) > state.unpredict:
        return None
    state.unpredict -= len(raw)
    width = columns + 1
    out, previous = bytearray(), bytearray(columns)
    for at in range(0, len(raw) - width + 1, width):
        kind, row = raw[at], bytearray(raw[at + 1:at + width])
        for i in range(columns):
            left = row[i - 1] if i else 0
            up, corner = previous[i], previous[i - 1] if i else 0
            if kind == 1:
                row[i] = (row[i] + left) & 0xFF
            elif kind == 2:
                row[i] = (row[i] + up) & 0xFF
            elif kind == 3:
                row[i] = (row[i] + (left + up) // 2) & 0xFF
            elif kind == 4:
                p = left + up - corner
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
                row[i] = (row[i] + (left if pa <= pb and pa <= pc
                                    else up if pb <= pc else corner)) & 0xFF
            elif kind != 0:
                return None
        out += row
        previous = row
    return bytes(out)


def _table(data: bytes, at: int, entries: set[tuple[int, int]],
           state: _State) -> bytes | None:
    """A classic `xref` table and its trailer, or `None`."""
    at += 4
    while True:
        sub = _SUBSECTION.match(data, at)
        if sub is None:
            break
        first, count = int(sub.group(1)), int(sub.group(2))
        at = sub.end()
        for n in range(count):
            entry = _ENTRY.match(data, at)
            if entry is None or len(entries) >= _MAX_ENTRIES:
                return None
            at = entry.end()
            if entry.group(3) == b"n":
                entries.add((first + n, int(entry.group(1))))
    at = _space(data, at)
    if data[at:at + 7] != b"trailer":
        return None
    found = _dictionary(data, _space(data, at + 7), state)
    return found[1] if found else None


def _xref_stream(data: bytes, at: int, entries: set[tuple[int, int]],
                 state: _State) -> bytes | None:
    """A cross-reference stream, or `None`."""
    stream = _object(data, at, None, state)
    if stream is None or _finish(data, stream, _length(data, stream.dictionary, {}),
                                 state) is None:
        return None
    flat = stream.dictionary
    kind, widths = _TYPE.search(flat), _W.search(flat)
    if kind is None or kind.group(1) != b"XRef" or widths is None:
        return None
    w = [int(x) for x in widths.groups()]
    raw = data[stream.start:stream.end]
    filtered = _FILTER.search(flat)
    if filtered is not None:
        if filtered.group(1) not in _FLATE:
            return None
        found = _inflate(raw, state, _MAX_KEPT)
        if found is None:
            return None
        raw = found[2]
    parameters = _names(stream.raw_dictionary)
    predictor, columns = _PREDICTOR.search(parameters), _COLUMNS.search(parameters)
    raw = _unpredict(raw, int(predictor.group(1)) if predictor else 1,
                     int(columns.group(1)) if columns else 1, state)
    width = sum(w)
    if raw is None or width == 0:
        return None
    index, size = _INDEX.search(flat), _SIZE.search(flat)
    bounds = [int(x) for x in index.group(1).split()] if index else \
        [0, int(size.group(1)) if size else 0]
    at = 0
    for first, count in zip(bounds[0::2], bounds[1::2]):
        for n in range(count):
            if at + width > len(raw) or len(entries) >= _MAX_ENTRIES:
                return flat
            fields, pos = [], at
            for size_ in w:
                fields.append(int.from_bytes(raw[pos:pos + size_], "big"))
                pos += size_
            if (fields[0] if w[0] else 1) == 1:
                entries.add((first + n, fields[1]))
            at += width
    return flat


def cross_reference(data: bytes, state: _State | None = None) -> set[tuple[int, int]] | None:
    """Every (object number, offset) the file's cross-reference lists as in
    use, from the last `startxref` through `/Prev` and `/XRefStm`; `None`
    if the newest section does not read."""
    state = state or _State(len(data))
    starts = list(_STARTXREF.finditer(data))
    if not starts:
        return None
    entries: set[tuple[int, int]] = set()
    queue, seen = [int(starts[-1].group(1))], set()
    while queue and len(seen) < _MAX_SECTIONS:
        at = queue.pop(0)
        if at in seen:
            continue
        seen.add(at)
        begin = _space(data, at) if at < len(data) else at
        flat = (_table(data, begin, entries, state) if data[begin:begin + 4] == b"xref"
                else _xref_stream(data, begin, entries, state))
        if flat is None:
            if len(seen) == 1:
                return None
            continue
        if b"/Encrypt" in flat:
            state.encrypted = True
        for pattern in (_PREV, _XREFSTM):
            queue.extend(int(match.group(1)) for match in pattern.finditer(flat))
    return entries


def _attachments(blob: bytes) -> set[int]:
    """The objects every `/EF << ... >>` in `blob` refers to. Each entry is
    looked for in the next 4 KiB only, so a file of open entries costs one
    short search apiece rather than a search to the end."""
    out = set()
    for match in _EF.finditer(blob):
        close = blob.find(b">>", match.end(), match.end() + 4096)
        if close >= 0:
            out.update(int(ref) for ref in _REF.findall(blob, match.end(), close))
    return out


def _in_order(data: bytes, state: _State) -> list[Stream]:
    """Stream objects read from the start, each skipped whole, for a file
    whose cross-reference does not read. Never regions."""
    out, at = [], 0
    while len(out) < _MAX_STREAMS:
        header = _OBJ_ANYWHERE.search(data, at)
        if header is None:
            break
        stream = _object(data, header.start(), None, state)
        after = (_finish(data, stream, _length(data, stream.dictionary, {}), state)
                 if stream else None)
        if after is None:
            at = header.end()
            continue
        out.append(stream)
        at = after
    return out


def _listed(data: bytes, entries: set[tuple[int, int]], state: _State) -> list[Stream]:
    offsets: dict[int, list[int]] = {}
    for number, offset in entries:
        offsets.setdefault(number, []).append(offset)
    out, reach = [], 0
    for number, offset in sorted(entries, key=lambda item: item[1]):
        if len(out) >= _MAX_STREAMS:
            break
        stream = _object(data, offset, number, state)
        if stream is None or _finish(data, stream, _length(data, stream.dictionary, offsets),
                                     state) is None:
            continue
        # An object whose header is inside another stream's data is that
        # stream's bytes, whatever the cross-reference says.
        if stream.offset < reach:
            continue
        reach = max(reach, stream.end)
        stream.listed = True
        out.append(stream)
    return out


def streams(data: bytes, state: _State | None = None) -> list[Stream] | None:
    """Every stream object, or `None` if this is not a PDF. A stream the
    cross-reference lists is `listed`; one whose bytes decode as its filter
    and may be a region has `decoded_to`."""
    if not data.startswith(b"%PDF"):
        return None
    state = state or _State(len(data))
    entries = cross_reference(data, state)
    out = _listed(data, entries, state) if entries is not None else []
    if not out:
        # Nothing the cross-reference lists is a stream: read the objects in
        # order instead, for the attachments. None of these is a region.
        out = _in_order(data, state)

    text = [data]
    for stream in out:
        kind = _TYPE.search(stream.dictionary)
        object_stream = kind is not None and kind.group(1) == b"ObjStm"
        inside = _decode(data, stream, state, _MAX_KEPT if object_stream else 0)
        if inside:
            text.append(inside)
    # Attachments named by a file specification, in the file's text or in
    # an object stream, where a modern writer puts every dictionary it can.
    named = {ref for blob in text for ref in _attachments(_names(blob))}
    last = data.rfind(b"%%EOF")
    for stream in out:
        kind = _TYPE.search(stream.dictionary)
        stream.embedded = (kind is not None and kind.group(1) == b"EmbeddedFile") or \
            stream.number in named
        if not stream.listed or state.encrypted or (stream.decoded_to or 0) > last:
            stream.decoded_to = None
    return out


def regions(path: Path, size: int, limit: int) -> Walk | None:
    """Every stream that is the PDF's own compressed data, as (offset,
    length), with counts, or `None` for a file this does not read."""
    if size <= 0 or size > limit:
        return None
    try:
        with path.open("rb") as handle:
            data = handle.read(size)
    except OSError:
        return None
    state = _State(len(data))
    found = streams(data, state)
    if found is None:
        return None
    walk = Walk(streams=len(found), cross_reference=any(s.listed for s in found),
                encrypted=state.encrypted,
                embedded=sum(1 for s in found if s.embedded),
                not_compressing=sum(1 for s in found if s.not_compressing))
    for s in found:
        if not s.embedded and s.decoded_to is not None and s.decoded_to > s.start:
            walk.regions.append((s.start, s.decoded_to - s.start))
    return walk
