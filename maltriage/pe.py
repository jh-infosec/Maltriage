"""
PE structure: sections, imports, exports, debug data, overlay and signature.

The first extractor to need the random-access phase, and the only one that
takes an optional dependency for parsing rather than for speed. `pefile` is
absent-tolerant: its absence is reported, never silently absorbed.

`certificate_range` is the exception to this module's shape. It reads the
security directory from the header alone, because that is the one data
directory entry holding a file offset rather than an RVA, and `filetype.py`
calls it in phase 1 so the entropy stream can skip a signature it would
otherwise score as a hot region.
"""

from __future__ import annotations
import logging
import mmap
import struct
import zlib
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

from . import apis
from . import images, installers, resources
from .base import (ParserUnavailable, RandomAccessExtractor, _share_budget,
                   region_entropy, safe_text)
from .entropy import byte_counts, entropy_from_counts, ratio as _ratio
from .config import config_int, config_list, config_ratio
from .models import mk_finding

log = logging.getLogger(__name__)


# PE

#: Index of the certificate table in the optional header's data directory.
SECURITY_DIRECTORY = 4


def certificate_range(header: bytes, size: int) -> tuple[int, int] | None:
    """Where a PE keeps its Authenticode signature, from the header alone.

    Returns `(offset, length)` as a byte range in the file, or `None` if this
    is not a PE, is truncated, carries no signature, or claims one that cannot
    be believed.

    This is the one data directory entry that holds a *file offset* rather than
    an RVA, which is what makes it readable without the section table - and
    therefore without the random-access phase. `FileTypeExtractor` publishes it
    into `ctx` in phase 1 so the entropy pass, which is phase 2 and cannot
    seek, knows which bytes are the file's own content and which are its
    signature.

    Measured over 291 files of `C:\\Windows\\System32`: signed files produced an
    `entropy_hotspot` six to a hundred times more often than unsigned files of
    the same size, and every signed file under 32 KB produced one. A DER-encoded
    certificate cannot be anything but high entropy, it is not part of the
    mapped image, and it is not the sample's content in the sense that finding
    means. Scoring it as a hot region inside an otherwise quiet file is scoring
    the envelope rather than the letter.

    **Three checks, because a sample controls this field and the range decides
    which bytes are never looked at.** The first draft required only that the
    range end at the end of the file, and a directory rewritten to say
    "offset 64, length everything" silenced the entropy scan over an entire
    packed binary - an exclusion a sample can aim is an evasion, not a
    refinement. So the range must:

    - lie past the last section's raw data. A certificate that overlaps the
      mapped image is not a certificate; this is the same boundary the overlay
      logic already uses, and it is knowable from the section table, which sits
      in the header beside the directory that makes the claim.
    - end exactly at the end of the file, which Authenticode requires and every
      real signed binary honours.
    - be non-empty and start inside the file.

    A range failing any of them is no range, and the entropy pass then scores
    every byte - which is the safe direction to fail in.
    """
    try:
        if header[:2] != b"MZ":
            return None
        pe_at = int.from_bytes(header[0x3C:0x40], "little")
        if not pe_at or header[pe_at:pe_at + 4] != b"PE\x00\x00":
            return None

        section_count = int.from_bytes(header[pe_at + 6:pe_at + 8], "little")
        optional_size = int.from_bytes(header[pe_at + 20:pe_at + 22], "little")
        optional_at = pe_at + 24
        magic = int.from_bytes(header[optional_at:optional_at + 2], "little")
        if magic == 0x10B:      # PE32
            count_at, directories_at = optional_at + 92, optional_at + 96
        elif magic == 0x20B:    # PE32+
            count_at, directories_at = optional_at + 108, optional_at + 112
        else:
            return None

        if int.from_bytes(header[count_at:count_at + 4], "little") <= SECURITY_DIRECTORY:
            return None
        entry_at = directories_at + SECURITY_DIRECTORY * 8
        entry = header[entry_at:entry_at + 8]
        if len(entry) < 8:
            # The header read stopped short of the directory. Say nothing
            # rather than guess: a wrong range excludes real bytes from the
            # scan, which is worse than excluding none.
            return None
        offset = int.from_bytes(entry[:4], "little")
        length = int.from_bytes(entry[4:], "little")
        if offset <= 0 or length <= 0 or offset >= size or offset + length != size:
            return None

        # Where the mapped image stops. A signature begins after it.
        sections_at = optional_at + optional_size
        image_end = 0
        for index in range(section_count):
            at = sections_at + index * 40
            record = header[at:at + 40]
            if len(record) < 40:
                # The section table was cut off by the header read, so the
                # last section's end is unknown and the check cannot be made.
                return None
            raw_size = int.from_bytes(record[16:20], "little")
            raw_pointer = int.from_bytes(record[20:24], "little")
            if raw_size and raw_pointer:
                image_end = max(image_end, raw_pointer + raw_size)
        if offset < image_end:
            return None

        return offset, length
    except (IndexError, ValueError):
        return None



def image_length(header: bytes, available: int) -> int | None:
    """How long the program starting with `header` is, by its own section
    table: to the end of the last section's bytes, and on to the end of its
    certificate table when it has one inside `available` (v0.7.33).

    For a program found inside another file, where nothing else says where it
    ends. What an unsigned program carries after its sections cannot be told
    from what the outer file keeps next, so it is not counted. `None` when
    the headers do not say.
    """
    try:
        pe_at = struct.unpack_from("<I", header, 0x3C)[0]
        count, optional_size = (struct.unpack_from("<H", header, pe_at + 6)[0],
                                struct.unpack_from("<H", header, pe_at + 20)[0])
        optional_at = pe_at + 24
        magic = struct.unpack_from("<H", header, optional_at)[0]
        end = struct.unpack_from("<I", header, optional_at + 60)[0]      # SizeOfHeaders
        for index in range(count):
            raw_size, raw_at = struct.unpack_from(
                "<II", header, optional_at + optional_size + index * 40 + 16)
            if raw_size and raw_at:
                end = max(end, raw_at + raw_size)
        directories = optional_at + {0x10B: 96, 0x20B: 112}[magic]
        if struct.unpack_from("<I", header, directories - 4)[0] > SECURITY_DIRECTORY:
            at, size = struct.unpack_from("<II", header, directories + SECURITY_DIRECTORY * 8)
            if size and end <= at and at + size <= available:
                end = at + size
    except (struct.error, KeyError):
        return None
    return end or None


def is_library(header: bytes) -> bool:
    """Whether the program starting with `header` says it is a DLL."""
    pe_at = struct.unpack_from("<I", header, 0x3C)[0]
    return bool(struct.unpack_from("<H", header, pe_at + 22)[0] & FILE_DLL)


def signature_extent(read, offset: int, length: int) -> int | None:
    """How many bytes at the start of a certificate table are the signature:
    the first WIN_CERTIFICATE entry's 8-byte header and the DER-encoded
    PKCS#7 it carries, as long as the DER's own length says (v0.7.31).

    The table's length is a header field, and the signature inside it has a
    length of its own. Bytes between the two are inside the table and so,
    until v0.7.31, were never scored: a payload stuffed after a real
    signature was invisible to the entropy pass. Windows' strict signature
    check (EnableCertPaddingCheck) rejects a file with such bytes; by
    default it does not.

    `None` when the entry or its DER cannot be read: an indefinite length, a
    header that is not a SEQUENCE, or a length past the entry. The caller
    then excludes nothing, so a malformed signature is scored rather than
    skipped.
    """
    if length < 12:
        return None
    head = read(offset, 14)
    if len(head) < 12:
        return None
    entry_length = struct.unpack_from("<I", head, 0)[0]
    if entry_length < 10 or entry_length > length or head[8] != 0x30:
        return None
    first = head[9]
    if first < 0x80:
        header, content = 2, first
    elif 0x81 <= first <= 0x84:
        count = first & 0x7F
        if len(head) < 10 + count:
            head = read(offset, 10 + count)
            if len(head) < 10 + count:
                return None
        header, content = 2 + count, int.from_bytes(head[10:10 + count], "big")
    else:
        return None
    extent = 8 + header + content
    if extent > entry_length:
        return None
    return extent


#: The granularity the loader maps a section's file bytes in.
_PAGE = 4096


def mapped_length(raw_size: int, virtual_size: int) -> int:
    """How many of a section's raw bytes the loader maps: no more than its
    virtual size, rounded up to a page, or all of them when the virtual
    size is zero, because the loader then takes the raw size.

    The page, not the file's own SectionAlignment, is the rounding: the
    alignment is a header field the sample sets, and a large one would
    stretch "mapped" over whatever the sample hid past its virtual size.
    """
    if not virtual_size:
        return raw_size
    return min(raw_size, (virtual_size + _PAGE - 1) // _PAGE * _PAGE)


def section_spans(header: bytes, size: int) -> list[tuple[str, int, int]] | None:
    """Each section's name and the range of its raw data the loader maps,
    from the header alone.

    For the entropy pass, which runs in the stream phase and cannot ask
    pefile: whether a hot window lies in the program's own sections, and in
    which. Names are lowercased, NUL padding dropped, and ranges clipped to
    the file; an empty range is left out. `None` when this is not a PE or
    the section table was cut off by the header read, so a caller can tell
    "no sections" from "could not say".

    The table is the sample's, and nothing here trusts it for more than it
    states: a section that claims the overlay as its raw data has made the
    overlay part of the mapped image, which is what the loader would do too.
    Bytes past a section's virtual size are on disk but never mapped, so
    they are not in its range (v0.7.30): like an overlay, they are read by
    a program from its own file, and a hot window there is not a compiler's
    constants.
    """
    try:
        if header[:2] != b"MZ":
            return None
        pe_at = int.from_bytes(header[0x3C:0x40], "little")
        if not pe_at or header[pe_at:pe_at + 4] != b"PE\x00\x00":
            return None
        section_count = int.from_bytes(header[pe_at + 6:pe_at + 8], "little")
        optional_size = int.from_bytes(header[pe_at + 20:pe_at + 22], "little")
        sections_at = pe_at + 24 + optional_size
        out = []
        for index in range(section_count):
            record = header[sections_at + index * 40:sections_at + index * 40 + 40]
            if len(record) < 40:
                return None
            name = record[:8].split(b"\x00", 1)[0].decode("latin-1").lower()
            virtual_size = int.from_bytes(record[8:12], "little")
            raw_size = int.from_bytes(record[16:20], "little")
            raw_pointer = int.from_bytes(record[20:24], "little")
            start = min(raw_pointer, size)
            end = min(raw_pointer + mapped_length(raw_size, virtual_size), size)
            if end > start:
                out.append((name, start, end))
        return out
    except (IndexError, ValueError):
        return None


try:  # optional, and staying that way: see architecture.md, "Dependencies"
    import pefile as _pefile

    HAVE_PEFILE = True
except ImportError:
    _pefile = None
    HAVE_PEFILE = False


# Section characteristics, as the format defines them.
SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED = 0x00000040
SCN_CNT_UNINITIALIZED = 0x00000080
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

# COFF characteristics.
FILE_DLL = 0x2000
FILE_SYSTEM = 0x1000

SUBSYSTEM_NATIVE = 1
MAGIC_PE32_PLUS = 0x20B

DIRECTORY_IMPORT = 1
DIRECTORY_RESOURCE = 2
# The certificate table's data directory entry holds a file offset rather
# than an RVA, which is the one exception in the table and a standing trap.
DIRECTORY_SECURITY = 4
DIRECTORY_DEBUG = 6
DIRECTORY_CLR = 14
COR20_HEADER_SIZE = 72

DEBUG_ENTRY_SIZE = 28
DEBUG_TYPE_CODEVIEW = 2
# CodeView record layouts: the path follows a signature, a GUID or offset,
# and an age.
CODEVIEW_PATH_OFFSET = {b"RSDS": 24, b"NB10": 16}

# OBJECT IDENTIFIER 2.5.4.3, id-at-commonName.
CN_OID = bytes.fromhex("0603550403")



def certificate_common_names(blob: bytes, limit: int = 16) -> list[str]:
    """Scan a PKCS#7 certificate blob for X.509 commonName strings.

    This is a scan, not a parse, and the shallowness is the point. It answers
    "whose name is written inside this signature", which is a triage question.
    It refuses to answer "is this signature valid", which is not a question
    v0.2 can answer: that needs a chain, a trust store and a clock, and none
    of those are dependencies this tool has taken.

    So: the blob carries the whole chain, the names returned therefore include
    issuing CAs as well as the signer, the order is the order they appear in
    the file, and none of it is verified. A crafted file can put any string
    here. Treat the result as an attribution hint to check, never as an
    identity to trust.
    """
    names: list[str] = []
    cursor = 0
    while len(names) < limit:
        found = blob.find(CN_OID, cursor)
        if found < 0:
            break
        cursor = found + len(CN_OID)
        if cursor + 2 > len(blob):
            break
        tag, length = blob[cursor], blob[cursor + 1]
        # Short-form lengths only. A CN longer than 127 bytes is not a name
        # worth chasing into multi-byte length decoding.
        if tag not in (0x0C, 0x13, 0x16, 0x1E) or length > 0x7F:
            continue
        raw = blob[cursor + 2: cursor + 2 + length]
        if len(raw) < length:
            break
        try:
            text = safe_text(
                raw.decode("utf-16-be" if tag == 0x1E else "ascii"), 256).strip()
        except (UnicodeDecodeError, ValueError):
            continue
        if text and text not in names:
            names.append(text)
    return names


def _lookup(table, value: int) -> str:
    """Read pefile's two-way enum tables without trusting them to be populated.

    The constant names carry the format's `IMAGE_FILE_MACHINE_` and
    `IMAGE_SUBSYSTEM_` prefixes, which say nothing a reader of a field called
    `machine_label` does not already know, so they come off.
    """
    try:
        label = table[value]
    except (KeyError, IndexError, TypeError):
        return "unknown"
    if not isinstance(label, str):
        return "unknown"
    for prefix in ("IMAGE_FILE_MACHINE_", "IMAGE_SUBSYSTEM_", "IMAGE_DEBUG_TYPE_"):
        if label.startswith(prefix):
            return label[len(prefix):]
    return label


class PEExtractor(RandomAccessExtractor):
    """Portable Executable structure, parsed with pefile.

    The first extractor that could not have been written as a forward pass.
    An import table lives at an RVA that resolves, through the section table,
    to a file offset nobody knows until the section table has been read, so
    this kind opens the sample and addresses it. pefile maps the file with
    `mmap`, and every figure derived here is computed over a bounded region of
    that mapping rather than over a copy of the sample.

    Extraction only. Every list this produces is data; the judgements about
    that data live in `findings`, and the judgements about import *names* are
    not here at all, because the roadmap puts them in v0.4 and a release
    boundary is not a reason to smuggle a heuristic into a parser.

    Directories are parsed one at a time rather than in a single call. On a
    file built to break a parser, an import table that throws should not also
    cost the export table, the debug directory and the TLS callbacks, and this
    is the same isolation the pipeline gives extractors, applied one level
    further in.
    """

    name = "pe"
    ceiling = "pe_max_parse_bytes"

    def applies_to(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> bool:
        return ctx.get("family") == "pe"

    def parse(self, path: Path, ctx: dict[str, Any],
              config: dict[str, Any]) -> dict[str, Any]:
        if not HAVE_PEFILE:
            raise ParserUnavailable(
                "pefile is not installed, so this file was identified as a PE "
                "but not parsed; install it with 'pip install pefile'")

        # Both ceilings exist because the input is hostile by assumption.
        # pefile's defaults are generous enough that a crafted export table
        # can keep it busy for a long time on a file that is not large.
        pe = _pefile.PE(
            name=str(path),
            fast_load=True,
            max_symbol_exports=config_int(config, "pe_max_symbol_exports", 4096),
            max_repeated_symbol=config_int(config, "pe_max_repeated_symbol", 64),
        )
        try:
            return self._parse(pe, ctx, config)
        finally:
            _closed(pe)

    # extraction

    def _parse(self, pe, ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        problems: list[str] = []

        def attempt(label, fn, default):
            """Run one piece of extraction. Partial data beats no data."""
            try:
                return fn()
            except Exception as exc:
                log.debug("pe %s failed: %s", label, exc)
                problems.append(f"{label}: {type(exc).__name__}: {exc}")
                return default

        coff, optional = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        size = ctx["size"]

        data: dict[str, Any] = {
            "pe_type": "PE32+" if optional.Magic == MAGIC_PE32_PLUS else "PE32",
            "machine": coff.Machine,
            "machine_label": _lookup(_pefile.MACHINE_TYPE, coff.Machine),
            "subsystem": optional.Subsystem,
            "subsystem_label": _lookup(_pefile.SUBSYSTEM_TYPE, optional.Subsystem),
            "characteristics": coff.Characteristics,
            "is_dll": bool(coff.Characteristics & FILE_DLL),
            "is_system": bool(coff.Characteristics & FILE_SYSTEM),
            "is_driver": optional.Subsystem == SUBSYSTEM_NATIVE,
            "image_base": optional.ImageBase,
            "timestamp": coff.TimeDateStamp,
            "timestamp_iso": _iso_timestamp(coff.TimeDateStamp),
            "entry_point": optional.AddressOfEntryPoint,
        }

        data["sections"] = attempt("sections", lambda: self._sections(pe, ctx, config), [])
        starved = [s["name"] for s in data["sections"]
                   if s.get("entropy_skipped") == "budget_exhausted"]
        if starved:
            problems.append(
                "sections: the entropy budget ran out, so "
                f"{len(starved)} section(s) were not scored: {', '.join(starved[:8])}")
        attempt("resource images", lambda: _explain_resources(
            pe, data["sections"], config, ctx.get("appended_spans")), None)
        data["entry_point_section"] = _section_for_rva(
            data["sections"], optional.AddressOfEntryPoint)

        # `imports_parsed` defaults to False here on purpose. If reading the
        # import table failed outright, the one thing that is certainly not
        # known is that the file has no imports.
        data.update(attempt("imports", lambda: self._imports(pe, config),
                            {"imports": {}, "import_count": 0, "imphash": None,
                             "imports_truncated": False, "imports_parsed": False,
                             "api_names": [], "api_capabilities": {}}))
        data.update(attempt("exports", lambda: self._exports(pe, config),
                            {"exports": [], "export_count": 0,
                             "exports_truncated": False}))
        data["managed"] = attempt("clr", lambda: _managed(pe), False)
        data["tls_callbacks"] = attempt("tls", lambda: self._tls(pe, config), [])
        data["debug"] = attempt("debug", lambda: self._debug(pe, config), [])
        data["pdb_path"] = next((e["pdb_path"] for e in data["debug"] if e.get("pdb_path")),
                                None)
        data["certificate"] = attempt(
            "certificate", lambda: self._certificate(pe, size, config),
            {"present": False, "common_names": [], "validated": False})
        data["overlay"] = attempt(
            "overlay",
            lambda: self._overlay(pe, ctx, config, data["certificate"]), None)

        # pefile records a warning and carries on where it would otherwise
        # have to give up: an import directory at an impossible RVA, a
        # structure that overlaps another. Discarding those leaves the report
        # asserting an absence that was really a failure to look.
        warnings = attempt("warnings", pe.get_warnings, [])
        limit = config_int(config, "pe_max_listed_symbols", 256)
        if warnings:
            data["warnings"] = warnings[:limit]

        if problems:
            # Recorded inside the data rather than raised, so a file that
            # defeats one directory still yields the others. The pipeline's
            # `report.errors` is for an extractor that produced nothing, and
            # the CLI renders both, because either one means a report is
            # thinner than it looks.
            data["parse_errors"] = problems
        return data

    def _sections(self, pe, ctx: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        """The section table, with entropy scored inside a shared budget.

        The per-region cap alone is not a bound. A section table is 40 bytes
        per entry and pefile will parse thousands of them, so a header under
        100 KB can ask for a cap's worth of histogram work several thousand
        times over. The budget is therefore spent across the whole table.

        How it is divided matters as much as that it exists. Spending it in
        table order lets a file starve a section by putting it last, and
        section order has no effect on loading, so that would be a free
        evasion: move the packed section to the end and it is never scored.
        `_share_budget` allocates by size instead, which no reordering
        changes.

        A section granted less than the entropy floor is not scored at all.
        Scoring 64 bytes of a 16 MB section produces a ratio above 1.0 - the
        reference model is out of range below about 128 bytes - and that is a
        `medium` finding bought with a forged size field.
        """
        cap = config_int(config, "pe_region_entropy_bytes", 16777216)
        floor = config_int(config, "entropy_min_window_bytes", 256)
        size = ctx["size"]

        lengths = []
        for section in pe.sections:
            start = section.PointerToRawData
            # A section table may claim raw data that runs past the end of the
            # file. Score what is actually there, not what it says is there.
            lengths.append(
                max(0, min(section.SizeOfRawData, size - start)) if start < size else 0)
        grants = _share_budget([min(length, cap) for length in lengths],
                               config_int(config, "pe_entropy_budget_bytes", 67108864))

        out = []
        for section, length, grant in zip(pe.sections, lengths, grants):
            name = safe_text(section.Name.rstrip(b"\x00"), 64)
            characteristics = section.Characteristics
            skipped = None
            if length < floor:
                skipped = "too_short" if length else "no_bytes"
            elif grant < floor:
                skipped = "budget_exhausted"
            if skipped:
                entropy, ratio, sampled, scored = None, None, False, 0
            else:
                entropy, ratio, sampled, scored = region_entropy(
                    pe.__data__, section.PointerToRawData, length, grant)
                if not scored:
                    skipped = "unreadable"
            # On disk past what the loader maps (v0.7.30): read only by a
            # program opening its own file, like an overlay. Scored over its
            # first MiB, which says whether it is padding, data or random.
            mapped = mapped_length(length, section.Misc_VirtualSize)
            unmapped = length - mapped
            unmapped_ratio = None
            if unmapped >= floor:
                _, unmapped_ratio, _, _ = region_entropy(
                    pe.__data__, section.PointerToRawData + mapped, unmapped, 1 << 20)
            out.append({
                "name": name,
                "virtual_address": section.VirtualAddress,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "raw_pointer": section.PointerToRawData,
                "scored_bytes": scored,
                "characteristics": characteristics,
                "readable": bool(characteristics & SCN_MEM_READ),
                "writable": bool(characteristics & SCN_MEM_WRITE),
                "executable": bool(characteristics & SCN_MEM_EXECUTE),
                "code": bool(characteristics & SCN_CNT_CODE),
                "uninitialised": bool(characteristics & SCN_CNT_UNINITIALIZED),
                "entropy": entropy,
                "entropy_ratio": ratio,
                "entropy_sampled": sampled,
                # Why there is no figure, when there is none. "the section was
                # empty", "the section pointed past the end of the file" and
                # "there was no budget left to read it" are three different
                # facts, and a null with no reason attached is the shape of a
                # report that looks clean because nobody looked.
                "entropy_skipped": skipped,
                "unmapped_bytes": unmapped,
                "unmapped_entropy_ratio": unmapped_ratio,
            })
        return out

    def _imports(self, pe, config: dict[str, Any]) -> dict[str, Any]:
        """The import table, and whether it was actually read.

        "No imports" and "an import table this parser could not follow" are
        different facts about a file, and only the first is evidence that the
        binary resolves its API at runtime. pefile signals the second by
        recording a warning and defining no `DIRECTORY_ENTRY_IMPORT`, which
        looks identical to the first unless the directory entry is consulted.
        A forged import RVA would otherwise earn a medium finding, and the
        gate exits non-zero on a medium.
        """
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        claimed = (len(directory) > DIRECTORY_IMPORT
                   and bool(directory[DIRECTORY_IMPORT].VirtualAddress))
        pe.parse_data_directories(
            directories=[_pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", None)
        listed: Any = ((entry.dll, entry.imports) for entry in entries or [])
        if entries and any("Excessive number of imports" in w for w in getattr(pe, "get_warnings", list)()):
            # `pefile` stops at 8,192 symbols, and every library after that
            # was not reported: 8,192 imports of nothing hid the rest (v0.7.39).
            listed = _every_import(pe, directory[DIRECTORY_IMPORT].VirtualAddress)
        limit = config_int(config, "pe_max_listed_symbols", 256)
        imports: dict[str, list[str]] = {}
        total, truncated = 0, False
        matched: set[str] = set()
        for library, symbols in listed:
            dll = safe_text(library or b"", 256)
            names = []
            for imported in symbols:
                total += 1
                symbol = (safe_text(imported.name, 256) if imported.name
                          else f"#{imported.ordinal}")
                # Matched before the display cap is applied, for the reason
                # the strings extractor matches before its retained cap: a
                # binary with three thousand imports is exactly the one whose
                # interesting symbol sits past entry 256, and a capability
                # that depends on how long the list was allowed to get is not
                # a fact about the file.
                canonical, _categories = apis.match_symbol(symbol)
                if canonical is not None:
                    matched.add(canonical)
                if len(names) >= limit:
                    truncated = True
                    continue
                names.append(symbol)
            imports.setdefault(dll, []).extend(names)
        # imphash is computed over the import table pefile parsed, so it is
        # unaffected by the display cap above.
        imphash = pe.get_imphash() if imports else None
        return {
            "imports": imports,
            "import_count": total,
            "imphash": imphash or None,
            "imports_truncated": truncated,
            "imports_parsed": bool(entries) or not claimed,
            "api_names": sorted(apis.display(n) for n in matched),
            "api_capabilities": apis.categorise(matched, view="import"),
        }

    def _exports(self, pe, config: dict[str, Any]) -> dict[str, Any]:
        pe.parse_data_directories(
            directories=[_pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        symbols = getattr(directory, "symbols", []) if directory else []
        limit = config_int(config, "pe_max_listed_symbols", 256)
        names = [safe_text(s.name, 256) if s.name else f"#{s.ordinal}"
                 for s in symbols[:limit]]
        return {
            "exports": names,
            "export_count": _export_count(pe, directory, len(symbols)),
            "exports_truncated": len(symbols) > limit,
        }

    def _tls(self, pe, config: dict[str, Any]) -> list[int]:
        """Walk the TLS callback array.

        pefile parses the TLS directory but not the callback list it points
        at, and the list is worth having: a TLS callback runs before the entry
        point, which is exactly why it is used to defeat a debugger set to
        break there.

        Two bounds, both because the file supplies the numbers. The walk is
        capped, since the array ends at a terminator a hostile file can
        decline to provide. And the address must resolve into a real section
        before it is followed.

        That second test is stronger than it first looks like it needs to be,
        because `pefile.get_data` resolves an address three ways and only one
        of them is the array. A negative RVA, from `AddressOfCallBacks` below
        `ImageBase`, slices backwards from the header buffer and returns DOS
        stub and section-table bytes. An RVA inside the declared image but
        covered by no section falls through to being treated as a raw file
        offset, which on a file with an overlay returns the overlay. Both
        produce plausible-looking addresses, and each one earns a finding on
        the way out: invented structure filed as extracted data. Checking the
        RVA against `SizeOfImage` does not catch either, because `SizeOfImage`
        is also a field in the file. Landing in a section does.
        """
        pe.parse_data_directories(
            directories=[_pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]])
        directory = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if not directory or not getattr(directory, "struct", None):
            return []
        address = getattr(directory.struct, "AddressOfCallBacks", 0)
        optional = pe.OPTIONAL_HEADER
        rva = address - optional.ImageBase
        if not address or not _in_a_section(pe, rva):
            return []

        width = 8 if optional.Magic == MAGIC_PE32_PLUS else 4
        callbacks: list[int] = []
        for _ in range(config_int(config, "pe_max_tls_callbacks", 64)):
            if not _in_a_section(pe, rva):
                break
            raw = _safe_data(pe, rva, width)
            if len(raw) < width:
                break
            value = int.from_bytes(raw, "little")
            if not value:
                break
            callbacks.append(value)
            rva += width
        return callbacks

    def _debug(self, pe, config: dict[str, Any]) -> list[dict[str, Any]]:
        """Walk the debug directory without letting pefile size the read.

        pefile parses a CodeView record by slicing `SizeOfData` bytes out of
        the mapping and packing whatever is left over into `PdbFileName`.
        `SizeOfData` is a field in the file, so a one-DWORD edit turns a PDB
        path into a copy of the whole sample: a 40 MB file produced a 40 MB
        string, a 200 MB peak and an 84 MB JSON report, with no error raised.
        That is the bounded-memory invariant lost to a single forged number,
        so the directory is walked here and every read is given a length.
        """
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directory) <= DIRECTORY_DEBUG:
            return []
        rva, size = directory[DIRECTORY_DEBUG].VirtualAddress, directory[DIRECTORY_DEBUG].Size
        if not rva or not size:
            return []

        limit = config_int(config, "pe_max_pdb_bytes", 1024)
        out = []
        for index in range(min(size // DEBUG_ENTRY_SIZE,
                               config_int(config, "pe_max_debug_entries", 32))):
            raw = _safe_data(pe, rva + index * DEBUG_ENTRY_SIZE, DEBUG_ENTRY_SIZE)
            if len(raw) < DEBUG_ENTRY_SIZE:
                break
            _, stamp, _, _, kind, data_size, data_rva, data_pointer = struct.unpack(
                "<IIHHIIII", raw)
            out.append({
                "type": kind,
                "type_label": _lookup(_pefile.DEBUG_TYPE, kind),
                "timestamp": stamp,
                "pdb_path": (self._pdb_path(pe, data_rva, data_pointer, data_size, limit)
                             if kind == DEBUG_TYPE_CODEVIEW else None),
            })
        return out

    @staticmethod
    def _pdb_path(pe, rva: int, pointer: int, size: int, limit: int) -> str | None:
        """Read the CodeView record by RVA, or by file pointer if that fails.

        The entry carries both, and a debug record is not required to be
        mapped: some linkers leave `AddressOfRawData` zero and only the file
        pointer valid. Reading the RVA alone also hands an attacker a
        one-DWORD eraser for the build path, which is one of the few
        attributable strings a stripped binary has.
        """
        if not size:
            return None
        take = min(size, limit)
        for record in (_safe_data(pe, rva, take), _file_data(pe, pointer, take)):
            offset = CODEVIEW_PATH_OFFSET.get(record[:4])
            if offset is None:
                continue
            path = safe_text(record[offset:].split(b"\x00")[0], 1024)
            if path:
                return path
        return None

    def _certificate(self, pe, size: int, config: dict[str, Any]) -> dict[str, Any] | None:
        """Presence and embedded names. Never validity: see
        `certificate_common_names` for why that line is drawn here."""
        absent = {"present": False, "common_names": [], "validated": False}
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directories) <= DIRECTORY_SECURITY:
            return absent
        entry = directories[DIRECTORY_SECURITY]
        # This one entry holds a file offset, not an RVA.
        offset, length = entry.VirtualAddress, entry.Size
        if not offset or not length or offset >= size:
            return absent
        scanned = min(length, size - offset,
                      config_int(config, "pe_max_certificate_bytes", 1048576))
        blob = bytes(pe.__data__[offset: offset + scanned])
        # What the table carries after the signature itself (v0.7.31):
        # alignment padding, a download tag, or something stuffed there.
        table = min(length, size - offset)
        extent = signature_extent(resources.bytes_reader(pe.__data__), offset, table)
        after = table - extent if extent is not None else None
        after_ratio = None
        if after and after >= config_int(config, "entropy_min_window_bytes", 256):
            _, after_ratio, _, _ = region_entropy(pe.__data__, offset + extent, after, 1 << 20)
        after_zero = bool(after) and not any(
            bytes(pe.__data__[offset + extent: offset + extent + min(after, 1 << 20)]))
        return {
            "present": True,
            "offset": offset,
            "size": entry.Size,
            "signature_bytes": extent,
            "after_signature_bytes": after,
            "after_signature_zero": after_zero,
            "after_signature_entropy_ratio": after_ratio,
            "scanned_bytes": len(blob),
            # A name past the ceiling is a name this scan did not look for,
            # and a report that says so is the difference between "no other
            # signer" and "no other signer that I read far enough to see".
            "scan_truncated": len(blob) < entry.Size,
            "common_names": certificate_common_names(blob),
            "validated": False,
        }

    def _overlay(self, pe, ctx: dict[str, Any], config: dict[str, Any],
                 certificate: dict[str, Any] | None) -> dict[str, Any] | None:
        """Bytes past the last section that no loader maps.

        The certificate table lives out here too, because that is where the
        format puts it, and counting it as an overlay would report every
        signed binary as carrying an appended payload. It is subtracted when
        it sits at the tail, which is the only place it is allowed to sit,
        *and* begins at or after the overlay does. Without that second test a
        forged security directory covering most of the file erases the
        overlay from the report entirely, which hides a dropper's payload for
        the price of two DWORDs.

        What an installer's own format, or a program carried whole and opened
        on its own, accounts for is taken out before what is left is looked
        at for random-looking data (v0.7.35).
        """
        size = ctx["size"]
        start = pe.get_overlay_data_start_offset()
        if start is None:
            return None
        end = size
        if certificate and certificate.get("present"):
            offset = certificate["offset"]
            tail = offset + certificate["size"]
            if offset >= start and tail >= size - 8:  # alignment padding is permitted
                end = offset
        if start >= end:
            return None
        length = end - start
        cap = config_int(config, "pe_region_entropy_bytes", 16777216)
        floor = config_int(config, "entropy_min_window_bytes", 256)
        entropy, ratio, sampled, _ = (region_entropy(pe.__data__, start, length, cap)
                                      if length >= floor else (None, None, False, 0))
        explained = [(kind, max(lo, start), min(hi, end))
                     for kind, lo, hi in _overlay_spans(pe, ctx, start, end)
                     if lo < end and hi > start]
        rest = _outside(_merge([(lo, hi) for _, lo, hi in explained]), start, end)
        hot, first_hot = _hot_bytes(
            pe.__data__, rest, config_int(config, "pe_unexplained_overlay_bytes", 65536),
            config_int(config, "entropy_window_bytes", 8192),
            config_ratio(config, "entropy_window_ratio", 0.94),
            config_int(config, "pe_entropy_budget_bytes", 67108864))
        return {
            "formats": sorted({kind for kind, _, _ in explained}),
            "unexplained_bytes": sum(hi - lo for lo, hi in rest),
            #: Stops counting at `pe_unexplained_overlay_bytes`.
            "unexplained_hot_bytes": hot,
            "first_hot_offset": first_hot,
            "offset": start,
            "size": length,
            "fraction_of_file": round(length / size, 4) if size else 0.0,
            "excludes_certificate": end != size,
            "entropy": entropy,
            "entropy_ratio": ratio,
            "entropy_sampled": sampled,
        }

    # findings

    def findings(self, data: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        """Turn PE structure into things worth a human's attention.

        Nothing here is `high`. `extension_mismatch` earns high because PE
        content under a `.pdf` extension is near-unambiguous deception;
        packing is not deception, it is the normal state of most installers.
        And `GATE_SEVERITY` is medium, so every medium below is a new reason
        for this tool to exit non-zero in somebody's CI. A finding sits at
        medium only if a file deserves a human because of it alone.
        """
        out: list[dict[str, Any]] = []
        sections = data.get("sections") or []
        out.extend(self._section_findings(sections, data, config))
        out.extend(self._import_findings(data, config))
        out.extend(self._other_findings(data, config))
        return out

    def _section_findings(self, sections, data, config):
        out = []
        threshold = config_ratio(config, "pe_section_entropy_ratio", 0.94)
        percent = config_int(config, "pe_virtual_size_percent", 200, minimum=100)
        packers = {p.lower() for p in config_list(config, "pe_packer_sections", [])}
        standard = {s.lower() for s in config_list(config, "pe_standard_sections", [])}

        hot = [s for s in sections
               if s.get("entropy_ratio") is not None and s["entropy_ratio"] >= threshold]
        explained = [s for s in hot if s.get("entropy_ratio_without_declared") is not None
                     and s["entropy_ratio_without_declared"] < threshold]
        if hot and len(explained) == len(hot):
            # The resource section of an ordinary program, hot because of
            # the pictures in it: 8 of the 19 Program Files programs held by
            # a hot `.rsrc` alone were below 0.80 of random without their
            # images. What its directory does not declare as a picture is
            # still judged, so a payload beside the pictures, or one with no
            # directory around it, keeps this `medium`.
            out.append(mk_finding(self.name, "section_entropy_high",
                "high-entropy section(s): " + ", ".join(
                    f"{s['name']} at {s['entropy_ratio']} of random"
                    + (f" over the first {s['scored_bytes']:,} bytes it was scored on"
                       if s.get("entropy_sampled") else "") + ", "
                    f"{s['entropy_ratio_without_declared']} without "
                    + _declared(s) + " it declares" for s in hot) +
                "; those are compressed, and the rest of the section is not",
                "low",
                evidence=[{"name": f"{s['name']}.entropy_ratio",
                           "value": s["entropy_ratio"]} for s in hot] +
                         [{"name": f"{s['name']}.entropy_ratio_without_declared",
                           "value": s["entropy_ratio_without_declared"]} for s in hot],
                discriminator=", ".join(s["name"] for s in hot)))
        elif hot:
            out.append(mk_finding(self.name, "section_entropy_high",
                "high-entropy section(s): " + ", ".join(
                    f"{s['name']} at {s['entropy_ratio']} of random" for s in hot) +
                ", consistent with a packed, compressed or encrypted section",
                "medium",
                evidence=[{"name": f"{s['name']}.entropy_ratio",
                           "value": s["entropy_ratio"]} for s in hot],
                discriminator=", ".join(s["name"] for s in hot)))

        wx = [s["name"] for s in sections if s["writable"] and s["executable"]]
        if wx:
            out.append(mk_finding(self.name, "writable_executable_section",
                f"section(s) {', '.join(wx)} are both writable and executable, "
                "which is what code that rewrites itself needs and what a "
                "compiler does not emit", "medium"))

        # A virtual size far above the raw size is space reserved in memory
        # that no bytes in the file fill: the room an unpacker unpacks into.
        # Code is unpacked into a section that will run, so only an
        # executable or code section counts. Until v0.7.8 any initialised
        # section did, and a writable `.data` is that shape by design:
        # Microsoft's linker folds `.bss` into it, so its virtual size covers
        # the zeroed variables no file bytes need to hold. On 600 files from
        # Program Files, 137 of 145 swollen sections were `.data`, writable
        # and not executable.
        swollen = [s for s in sections
                   if not s["uninitialised"] and s["raw_size"]
                   and (s["executable"] or s["code"])
                   and s["virtual_size"] * 100 > s["raw_size"] * percent]
        if swollen:
            out.append(mk_finding(self.name, "virtual_size_mismatch",
                "section(s) " + ", ".join(
                    f"{s['name']} ({s['virtual_size']} virtual vs {s['raw_size']} raw)"
                    for s in swollen) +
                " reserve far more memory than the file provides, the shape of "
                "an unpacking stub", "medium"))

        named = [s["name"] for s in sections if s["name"].lower() in packers]
        if named:
            out.append(mk_finding(self.name, "known_packer_section",
                f"section name(s) {', '.join(named)} match a known packer's "
                "conventional layout", "medium"))

        entry = data.get("entry_point_section")
        entry_section = next((s for s in sections if s["name"] == entry), None)
        if entry_section and entry_section["writable"]:
            out.append(mk_finding(self.name, "entry_point_in_writable_section",
                f"the entry point at {hex(data.get('entry_point', 0))} is in "
                f"'{entry}', which is writable, so the first code to run can "
                "be modified before it runs", "medium"))

        odd = [s["name"] for s in sections
               if s["name"].lower() not in standard and s["name"].lower() not in packers]
        if odd:
            out.append(mk_finding(self.name, "nonstandard_section_name",
                f"section name(s) {', '.join(odd)} are not names a mainstream "
                "toolchain emits", "low"))
        return out

    def _import_findings(self, data, config):
        out = []
        count = data.get("import_count", 0)
        few = config_int(config, "pe_few_imports", 6)
        # A DLL that imports nothing is unusual; an executable that imports
        # nothing cannot call the operating system it runs on, so it must
        # resolve its own imports at runtime, which is what a packed stub does.
        #
        # Gated on `imports_parsed` because an import table that could not be
        # followed is not an absent one, and this is the finding a forged
        # import RVA would otherwise buy at medium.
        # A module with no entry point and no executable section carries no
        # code, and the finding below is an argument about code: a binary with
        # no imports must resolve them at runtime, which takes instructions to
        # do. There are none here, so the premise does not hold.
        #
        # This is not a special case invented for Windows. It is the standard
        # Windows localisation mechanism - every `en-US\*.mui` is a
        # resource-only module, and so are a large share of the DLLs beside
        # them. Measured over a sample of System32, `no_imports` fired on 17.9%
        # of ordinary files at medium and was the sole cause of flagging on 48
        # of the 94 files the gate caught. It was the single largest
        # contributor to a 32.3% false positive rate, against 0.6% on Linux.
        #
        # Reported at `info` rather than passed over in silence: a PE with no
        # code is a fact an analyst wants, and without it the absence of every
        # import-derived finding has no visible explanation.
        sections = data.get("sections") or []
        resource_only = bool(sections) and not data.get("entry_point") and not any(
            s["code"] or s["executable"] for s in sections)
        if resource_only:
            out.append(mk_finding(self.name, "resource_only_module",
                "no entry point and no executable section, so this module "
                "carries resources rather than code", "info"))

        # A .NET assembly built for .NET Core or later has no import table
        # and, as a DLL, no entry point: the runtime loads it, and its code
        # is IL the runtime compiles, not instructions that need the
        # operating system's API resolved. Measured on Program Files, those
        # were the `no_imports` hits. The header is checked down to its
        # metadata signature before this counts, because a CLR directory
        # entry alone is one field a packed binary could set to buy its way
        # out of the finding.
        if data.get("managed"):
            out.append(mk_finding(self.name, "managed_assembly",
                "a .NET assembly: its code is IL that the runtime loads and "
                "compiles, so the native import findings do not apply", "info"))

        # A DLL with no entry point and no TLS callbacks runs nothing when it
        # is loaded: no `DllMain`, nothing before it. Its code runs only when
        # a host calls an export, and code that calls no system API at all is
        # what a library of pure functions is (codecs, maths, data tables
        # built with `/NOENTRY`). The packed-stub argument needs code that
        # runs on load to resolve its own imports, and here none does.
        # Measured on 2,000 Program Files binaries in v0.7.14: all 20 files
        # `no_imports` held alone were such DLLs, every one signed. Kept at
        # `low` rather than dropped, because a sideloaded DLL whose export
        # walks the loader's lists is the same shape, and an analyst should
        # still see it.
        inert = (data.get("is_dll") and not data.get("entry_point")
                 and not data.get("tls_callbacks"))
        if (not count and data.get("imports_parsed") and not data.get("managed")
                and not data.get("is_driver") and not resource_only):
            if inert:
                out.append(mk_finding(self.name, "no_imports",
                    "no imports, in a DLL with no entry point and no TLS "
                    "callbacks, so nothing in it runs when it is loaded: a "
                    "library of functions that call no system API", "low"))
            else:
                out.append(mk_finding(self.name, "no_imports",
                    "no imports at all, so this cannot reach the API it needs "
                    "without resolving it at runtime, the usual mark of a packed "
                    "or self-loading binary", "medium"))
        elif 0 < count < few:
            names = sorted({d for d in (data.get("imports") or {})})
            out.append(mk_finding(self.name, "few_imports",
                f"only {count} imported symbol(s) from {', '.join(names)}, thin "
                "enough to suggest the real import table is resolved at "
                "runtime", "low"))

        # The capabilities the import table names outright. This is the
        # stronger of the two views: an import is a symbol the loader will
        # resolve, so there is no question of whether the name means what it
        # looks like. It still does not reach medium, because every name here
        # is one that legitimate software also calls.
        out.extend(apis.capability_findings(
            self.name, data.get("api_capabilities") or {},
            config_int(config, "api_min_names_per_capability", 2),
            view="import"))
        return out

    def _other_findings(self, data, config):
        out = []
        timestamp = data.get("timestamp")
        floor = config_int(config, "pe_min_timestamp", 725846400)
        if timestamp is not None and (timestamp == 0 or timestamp < floor
                                      or timestamp > _now() + 86400):
            out.append(mk_finding(self.name, "implausible_timestamp",
                f"compile timestamp {timestamp} ({data.get('timestamp_iso')}) is "
                "zero, older than the format, or in the future, so it has been "
                "stripped or forged", "low"))

        # Data inside a section that the loader never maps (v0.7.30). A
        # program reads it from its own file, as an installer reads its
        # overlay, and it is a place to keep a payload that the section's
        # mapped contents say nothing about. Zero padding is not named.
        least = config_int(config, "pe_unmapped_section_bytes", 4096)
        threshold = config_ratio(config, "pe_section_entropy_ratio", 0.94)
        hidden = [s for s in data.get("sections") or []
                  if (s.get("unmapped_bytes") or 0) >= least
                  and s.get("unmapped_entropy_ratio")]
        if hidden:
            hot = any(s["unmapped_entropy_ratio"] >= threshold for s in hidden)
            out.append(mk_finding(self.name, "unmapped_section_data",
                ", ".join(f"{s['name']} carries {s['unmapped_bytes']} bytes past its "
                          f"virtual size, at {s['unmapped_entropy_ratio']} of random"
                          for s in hidden) +
                "; the loader never maps them, so the program reads them from its "
                "own file, as it would an overlay",
                "low" if hot else "info",
                evidence=[{"name": f"{s['name']}.unmapped_bytes", "value": s["unmapped_bytes"]}
                          for s in hidden] +
                         [{"name": f"{s['name']}.unmapped_entropy_ratio",
                           "value": s["unmapped_entropy_ratio"]} for s in hidden],
                discriminator=", ".join(s["name"] for s in hidden)))

        overlay = data.get("overlay")
        if overlay:
            large = config_int(config, "pe_large_overlay_bytes", 1048576)
            if overlay["size"] >= large:
                out.append(mk_finding(self.name, "large_overlay",
                    f"{overlay['size']} bytes appended after the last section "
                    f"({overlay['fraction_of_file']} of the file), which no "
                    "loader maps and which is where a dropper keeps its payload",
                    "low"))
            else:
                out.append(mk_finding(self.name, "overlay_present",
                    f"{overlay['size']} bytes appended after the last section",
                    "info"))

        least = config_int(config, "pe_unexplained_overlay_bytes", 65536)
        if overlay and (overlay.get("unexplained_hot_bytes") or 0) >= least:
            known = overlay.get("formats") or []
            out.append(mk_finding(self.name, "unexplained_overlay",
                f"{overlay['unexplained_bytes']} bytes appended after the last section "
                + (f"are outside the {' and '.join(known)} data there" if known
                   else "are no installer's or archive's this tool can recognise")
                + f", and at least {overlay['unexplained_hot_bytes']} of them, from offset "
                f"{overlay['first_hot_offset']}, are as random as encrypted data: how a "
                "small loader carries a big payload", "medium",
                evidence=[{"name": "unexplained_bytes", "value": overlay["unexplained_bytes"]},
                          {"name": "unexplained_hot_bytes",
                           "value": overlay["unexplained_hot_bytes"]},
                          {"name": "offset", "value": overlay["first_hot_offset"]}]))

        callbacks = data.get("tls_callbacks") or []
        if callbacks:
            out.append(mk_finding(self.name, "tls_callbacks_present",
                f"{len(callbacks)} TLS callback(s), which run before the entry "
                "point and therefore before a debugger breaking on it", "low"))

        certificate = data.get("certificate")
        after = (certificate or {}).get("after_signature_bytes") or 0
        if after > 7 and not certificate.get("after_signature_zero"):
            # Bytes inside the certificate table past the signature's own
            # end (v0.7.31). Some installers write a download tag here, a few
            # hundred bytes; anything larger is a payload kept where a
            # signature check, by default, does not look.
            large = config_int(config, "pe_after_signature_bytes", 16384)
            ratio_text = (f", at {certificate['after_signature_entropy_ratio']} of random"
                          if certificate.get("after_signature_entropy_ratio") is not None
                          else "")
            out.append(mk_finding(self.name, "data_after_signature",
                f"{after} bytes in the certificate table after the signature "
                f"ends{ratio_text}; Windows checks the signature without them unless "
                "its strict padding check is on, so they can change without "
                "breaking it", "medium" if after >= large else "low",
                evidence=[{"name": "after_signature_bytes", "value": after},
                          {"name": "signature_bytes",
                           "value": certificate.get("signature_bytes")}]))
        if certificate and certificate.get("present"):
            names = certificate.get("common_names") or []
            detail = "an embedded certificate table is present"
            if names:
                detail += f", naming {', '.join(names[:3])}"
            out.append(mk_finding(self.name, "signature_present",
                detail + "; nothing here validates it", "info"))
        return out


def _in_a_section(pe, rva: int) -> bool:
    """Whether an RVA lands in a section that has bytes behind it.

    `pefile.get_data` will resolve an address that is not in any section, by
    falling back to the header buffer or to treating it as a file offset. That
    is helpful when parsing a structure whose location is already trusted and
    dangerous when following a pointer the file supplied.
    """
    if rva < 0:
        return False
    try:
        section = pe.get_section_by_rva(rva)
    except Exception:
        return False
    return section is not None and bool(section.SizeOfRawData)


def _file_data(pe, offset: int, length: int) -> bytes:
    """A bounded read at a file offset rather than an RVA."""
    if offset <= 0 or length <= 0 or offset >= len(pe.__data__):
        return b""
    return bytes(pe.__data__[offset: offset + length])


def _safe_data(pe, rva: int, length: int) -> bytes:
    """A bounded read at an RVA that may not be a real one.

    `pefile.get_data` raises on an address it cannot resolve, which is the
    right behaviour for a caller parsing one structure and the wrong one for a
    caller walking an array: a single bad entry should end the walk, not
    discard the entries already read.
    """
    if rva < 0 or length <= 0:
        return b""
    try:
        return pe.get_data(rva, length) or b""
    except Exception:
        return b""


def _now() -> int:
    return int(time.time())


def _iso_timestamp(value: int) -> str | None:
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def _section_for_rva(sections: list[dict[str, Any]], rva: int) -> str | None:
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"], 1)
        if start <= rva < start + span:
            return section["name"]
    return None


def _declared(section: dict[str, Any]) -> str:
    parts = []
    if section.get("image_resources"):
        parts.append(f"the {section['image_resources']} PNG, GIF and JPEG image(s)")
    if section.get("archive_resources"):
        parts.append(f"the {section['archive_resources']} ZIP and cabinet archive(s), "
                     "whose files are analysed as members,")
    if section.get("archive_members"):
        parts.append("the files of an archive that are analysed as members,")
    if section.get("managed_resources"):
        parts.append(f"the pictures, archives and compressed data in "
                     f"{section['managed_resources']} of its .NET resources")
    return " and ".join(parts) or "what"


_RESOURCE_MAX_ENTRIES = 65536
_IMAGE_MAGIC = ((b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8", "gif"), (b"\xff\xd8\xff", "jpeg"))


def _resource_leaves(data, directory_rva: int, section: dict[str, Any],
                     length: int) -> list[tuple[int, int]]:
    """(file offset, size) of every resource whose data lies inside
    `section`, from the directory at `directory_rva`."""
    va, raw = section["virtual_address"], section["raw_pointer"]
    if not va <= directory_rva < va + length:
        return []
    out = []
    for rva, size in resources.walk(resources.bytes_reader(data),
                                    raw + directory_rva - va, raw + length):
        if va <= rva and rva + size <= va + length and size >= 8:
            out.append((raw + rva - va, size))
    return out


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted(spans):
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _outside(spans: list[tuple[int, int]], start: int, end: int) -> list[tuple[int, int]]:
    """What of [start, end) none of the merged `spans` covers."""
    out, at = [], start
    for lo, hi in spans:
        if lo > at:
            out.append((at, lo))
        at = max(at, hi)
    if at < end:
        out.append((at, end))
    return out


def _hot_bytes(data, spans: list[tuple[int, int]], enough: int, window: int,
               threshold: float, budget: int) -> tuple[int, int | None]:
    """How many bytes of `spans` lie in windows as random as `threshold`,
    counting no further than `enough`, and where the first such window is.

    Windows start where a span does, and one is never cut across two. Counted
    rather than averaged: quiet padding beside a payload would hide it from
    an average, and is one byte in the file for each byte it hides.

    At most `budget` bytes are read. Enough quiet bytes in front to use that
    up make the file as a whole quiet, and the entropy pass, which reads all
    of it, names a hot window there on its own.
    """
    hot, first = 0, None
    for lo, hi in spans:
        for at in range(lo, hi, window):
            budget -= window
            if budget < 0:
                return hot, first
            piece = bytes(data[at:min(hi, at + window)])
            if len(piece) < window // 2:
                continue
            if _ratio(entropy_from_counts(byte_counts(piece), len(piece)),
                      len(piece)) >= threshold:
                first = at if first is None else first
                hot += len(piece)
                if hot >= enough:
                    return hot, first
    return hot, first


def _named_resource(pe, kind: int, name: int, limit: int) -> bytes | None:
    """The first language of resource `name` of type `kind`, both ids."""
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    root = (directories[DIRECTORY_RESOURCE].VirtualAddress
            if len(directories) > DIRECTORY_RESOURCE else 0)
    if not root:
        return None
    at = 0
    for wanted in (kind, name, None):
        head = _safe_data(pe, root + at, 16)
        if len(head) < 16:
            return None
        named, ids = struct.unpack_from("<HH", head, 12)
        skip, count = (0, named + ids) if wanted is None else (named, ids)
        table = _safe_data(pe, root + at + 16 + 8 * skip, 8 * min(count, 4096))
        entry = next((target for number, target in struct.iter_unpack(
            "<II", table[:len(table) // 8 * 8]) if wanted in (None, number)), None)
        if entry is None or (wanted is None) == bool(entry & 0x80000000):
            return None
        at = entry & 0x7FFFFFFF
    leaf = _safe_data(pe, root + at, 8)
    if len(leaf) < 8:
        return None
    rva, size = struct.unpack("<II", leaf)
    return _safe_data(pe, rva, min(size, limit)) or None


class _Imported(NamedTuple):
    name: bytes | None
    ordinal: int | None


#: Libraries and symbols read by `_every_import`.
_MOST_LIBRARIES, _MOST_SYMBOLS = 4096, 500_000


def _every_import(pe, table: int):
    """(library, symbols) for the whole import table at the address `table`,
    read directly. What does not resolve ends the library it is in."""
    data, size = pe.__data__, len(pe.__data__)
    wide = pe.OPTIONAL_HEADER.Magic == MAGIC_PE32_PLUS
    step, by_number = (8, 1 << 63) if wide else (4, 1 << 31)
    left = _MOST_SYMBOLS

    def place(address: int) -> int | None:
        try:
            at = pe.get_offset_from_rva(address)
        except _pefile.PEFormatError:
            return None
        return at if at is not None and 0 <= at < size else None

    def text(at: int) -> bytes:
        end = data.find(b"\x00", at, at + 512)
        return bytes(data[at:end if end >= 0 else at + 512])

    def symbols(address: int):
        nonlocal left
        at = place(address)
        while at is not None and at + step <= size and left > 0:
            value = int.from_bytes(data[at:at + step], "little")
            if not value:
                return
            left -= 1
            if value & by_number:
                yield _Imported(None, value & 0xFFFF)
            else:
                name = place(value & 0x7FFFFFFF)
                if name is None:
                    return
                yield _Imported(text(name + 2), None)
            at += step

    at = place(table)
    for _ in range(_MOST_LIBRARIES):
        if at is None or at + 20 > size:
            return
        names, _, _, library, addresses = struct.unpack_from("<5I", data, at)
        if not library or not (names or addresses):
            return
        where = place(library)
        if where is not None:
            yield text(where), symbols(names or addresses)
        at += 20


def _export_count(pe, directory, read: int) -> int:
    """How many symbols are exported, past where `pefile` stops reading."""
    claimed = directory.struct.NumberOfFunctions if directory else 0
    if claimed <= read:
        return read
    try:
        at = pe.get_offset_from_rva(directory.struct.AddressOfFunctions)
    except _pefile.PEFormatError:
        return read
    table = bytes(pe.__data__[at:at + 4 * min(claimed, 1 << 20)])
    there = sum(1 for (address,) in struct.iter_unpack("<I", table[:len(table) // 4 * 4]) if address)
    return max(read, there)


def _closed(pe) -> None:
    """Closes the file `pe` has mapped, and lets go of everything it made.

    `pefile` closes it too, and then has Python look through every object
    there is for what nothing uses, because its own refer to one another. In
    an installer that is every report made so far, after each program. With
    those references gone there is nothing to look for (v0.7.44)."""
    mapped = getattr(pe, "__data__", None)
    if isinstance(mapped, mmap.mmap):
        mapped.close()
        vars(pe).clear()
    else:
        pe.close()


def _overlay_spans(pe, ctx: dict[str, Any], start: int, end: int) -> list[tuple[str, int, int]]:
    """(what, start, end) for what accounts for itself in an overlay."""
    section = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".wixburn"), None)
    spans = installers.explain(
        resources.bytes_reader(pe.__data__), start, end,
        inno_table=_named_resource(pe, 10, 11111, 256),
        burn_section=(_file_data(pe, section.PointerToRawData, min(section.SizeOfRawData, 512))
                      if section else None))
    if ctx.get("container_span"):
        at, length = ctx["container_span"]
        spans.append(("PyInstaller", at, at + length))
    # Programs carried whole, each opened and reported on its own (v0.7.34).
    spans.extend(("program", at, at + length) for at, length in ctx.get("member_spans") or [])
    # And what is opened wherever in the overlay it is (v0.7.42).
    spans.extend((next((f.kind for f in ctx.get("overlay_archives") or []
                        if f.first <= at < f.end), "archive"), at, at + length)
                 for at, length in ctx.get("appended_spans") or [])
    return spans


def resource_images(data, directory_rva: int, section: dict[str, Any],
                    length: int) -> list[tuple[int, int]]:
    """The file spans of every PNG, GIF and JPEG the resource directory at
    `directory_rva` declares inside `section`, each walked to where its own
    structure ends, merged so no byte is counted twice.

    The directory is walked by `resources.walk`, three levels deep, each
    directory once, with a bound on entries, because a resource tree is a
    structure the file author draws and can draw as a loop. A resource whose
    data is not inside this section, or whose bytes are not an image whose
    structure holds, is not an image here. Every bound fails towards fewer
    images, so towards the section being judged as it was.
    """
    # Bytes of resource data looked at, across every leaf: a tree can point
    # thousands of leaves at the same large blob.
    budget = 4 * length
    spans = []
    for start, size in _resource_leaves(data, directory_rva, section, length):
        if size > budget:
            continue
        budget -= size
        blob = bytes(data[start:start + size])
        kind = next((name for magic, name in _IMAGE_MAGIC if blob.startswith(magic)), None)
        image_end = images._WALKERS[kind](blob) if kind else None
        if image_end:
            spans.append((start, start + image_end))
    return _merge(spans)


def resource_archives(data, directory_rva: int, section: dict[str, Any],
                      length: int) -> list[tuple[int, int]]:
    """The file spans of every ZIP and cabinet the resource directory
    declares inside `section`, each as long as its own structure says. The
    archive extractor opens the same archives and analyses every file in
    them as a member, which is what makes their bytes accounted for."""
    read = resources.bytes_reader(data)
    spans = []
    for start, size in _resource_leaves(data, directory_rva, section, length):
        found = resources.archive(read, start, size)
        if found:
            spans.append((start, start + found[1]))
    return _merge(spans)


_PICTURE_MAGIC = ((b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8", "gif"), (b"\xff\xd8\xff", "jpeg"))
_CHUNK = 16384
#: Bytes inflated per file to check managed resources' compressed data.
_MAX_MANAGED_INFLATE = 64 << 20


def _compressing(blob: bytes, budget: list[int]) -> list[tuple[int, int]]:
    """The parts of `blob`, a raw deflate stream, that decode and compress:
    each 16 KiB of input that inflates to at least 1.1 times as much. Bytes
    deflate stored rather than compressed (which is how random data, or a
    payload, goes through it) are not among them."""
    inflater = zlib.decompressobj(-15)
    spans, at = [], 0
    try:
        while at < len(blob) and not inflater.eof and budget[0] > 0:
            chunk = blob[at:at + _CHUNK]
            out = inflater.decompress(chunk, budget[0])
            pending = len(inflater.unconsumed_tail)
            used = len(chunk) - pending - (len(inflater.unused_data) if inflater.eof else 0)
            budget[0] -= len(out)
            if used > 0 and len(out) >= used * 1.1:
                spans.append((at, at + used))
            if used <= 0:
                break
            at += used
    except zlib.error:
        return []
    return spans


def _gzip_body(blob: bytes) -> int | None:
    """Where a GZIP member's deflate data starts, past its header."""
    if blob[:3] != b"\x1f\x8b\x08" or len(blob) < 10:
        return None
    flags, at = blob[3], 10
    if flags & 4:
        if len(blob) < 12:
            return None
        at += 2 + struct.unpack_from("<H", blob, 10)[0]
    for bit in (8, 16):
        if flags & bit:
            end = blob.find(b"\x00", at)
            if end < 0:
                return None
            at = end + 1
    if flags & 2:
        at += 2
    return at if at < len(blob) else None


def managed_spans(data) -> tuple[list[tuple[int, int]], int]:
    """File spans of what a .NET assembly's managed resources hold that
    explains its own randomness, and how many values had such a span:
    pictures walked to their end (also a picture inside a serialized object,
    found in its first 256 bytes), ZIPs and cabinets by their structure
    (opened as members by the archive extractor), and GZIP or raw deflate
    data in the parts that decode and compress."""
    read = resources.bytes_reader(data)
    spans: list[tuple[int, int]] = []
    explained = 0
    budget = [_MAX_MANAGED_INFLATE]
    for start, length in resources.managed_values(read, len(data)):
        head = read(start, 256)
        found: list[tuple[int, int]] = []
        for magic, name in _PICTURE_MAGIC:
            at = 0 if head.startswith(magic) else head.find(magic) if name == "png" else -1
            if at >= 0:
                blob = read(start + at, length - at)
                end = images._WALKERS[name](blob)
                if end:
                    found.append((start + at, start + at + end))
                break
        if not found:
            archived = resources.archive(read, start, length)
            if archived:
                found.append((start, start + archived[1]))
        if not found and length >= 1024:
            blob = read(start, length)
            body = _gzip_body(blob)
            base = start + (body or 0)
            for lo, hi in _compressing(blob[body or 0:], budget):
                found.append((base + lo, base + hi))
        if found:
            explained += 1
            spans.extend(found)
    return _merge(spans), explained


def _explain_resources(pe, sections: list[dict[str, Any]], config: dict[str, Any],
                       opened: list[tuple[int, int]] | None = None) -> None:
    """For a hot section, how random it is without what the program
    declares there and explains: the pictures and archives in its resource
    directory (v0.7.22, v0.7.25), and the pictures, archives and compressed
    data among a .NET assembly's managed resources (v0.7.27). And, in any
    section, the files of an archive that is opened: a self-extracting ZIP
    can be a section of its program (v0.7.40).

    The figure is the histogram of the bytes the section was scored on less
    the histogram of the declared bytes among them. A section larger than
    `pe_region_entropy_bytes` is scored on its first that many bytes, so it
    is judged on those too, with the declared spans clipped to them: exact
    for what was scored, which is all `section_entropy_high` says anything
    about (v0.7.26).
    """
    threshold = config_ratio(config, "pe_section_entropy_ratio", 0.94)
    floor = config_int(config, "entropy_min_window_bytes", 256)
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    directory_rva = (directories[DIRECTORY_RESOURCE].VirtualAddress
                     if len(directories) > DIRECTORY_RESOURCE else 0)
    data = pe.__data__
    hot = [s for s in sections if s.get("scored_bytes") and s.get("entropy_ratio") is not None
           and s["entropy_ratio"] >= threshold]
    if not hot:
        return
    managed, managed_count = managed_spans(data) if len(directories) > DIRECTORY_CLR and \
        directories[DIRECTORY_CLR].VirtualAddress else ([], 0)
    for section in hot:
        scored = section["scored_bytes"]
        start = section["raw_pointer"]
        whole = max(0, min(section.get("raw_size") or 0, len(data) - start))
        pictures: list[tuple[int, int]] = []
        archives: list[tuple[int, int]] = []
        if directory_rva and section["virtual_address"] <= directory_rva \
                < section["virtual_address"] + whole:
            pictures = resource_images(data, directory_rva, section, whole)
            archives = resource_archives(data, directory_rva, section, whole)
        files = [(at, at + length) for at, length in opened or []
                 if start <= at and at + length <= start + whole]
        inside = [(lo, hi) for lo, hi in managed if start <= lo and hi <= start + whole]
        spans = [(max(lo, start), min(hi, start + scored))
                 for lo, hi in _merge(pictures + archives + files + inside)
                 if lo < start + scored and hi > start]
        if not spans:
            continue
        counts = byte_counts(bytes(data[start:start + scored]))
        taken = 0
        for lo, hi in spans:
            for value, count in enumerate(byte_counts(bytes(data[lo:hi]))):
                counts[value] -= count
            taken += hi - lo
        left = scored - taken
        section["image_resources"] = len(pictures)
        section["archive_resources"] = len(archives)
        if files:
            section["archive_members"] = len(files)
        if inside:
            section["managed_resources"] = managed_count
        section["declared_resource_bytes"] = taken
        section["entropy_ratio_without_declared"] = (
            _ratio(entropy_from_counts(counts, left), left) if left >= floor else 0.0)


def _managed(pe) -> bool:
    """Whether this is a .NET assembly, by its runtime header and metadata.

    The CLR directory entry points at a 72 byte header whose first field is
    its own size; that header points at the metadata, which starts with the
    signature `BSJB`. All three are checked, so a directory entry set on a
    native file is not enough.
    """
    directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directory) <= DIRECTORY_CLR or not directory[DIRECTORY_CLR].VirtualAddress:
        return False
    header = pe.get_data(directory[DIRECTORY_CLR].VirtualAddress, COR20_HEADER_SIZE)
    if len(header) < COR20_HEADER_SIZE or struct.unpack_from("<I", header, 0)[0] != COR20_HEADER_SIZE:
        return False
    metadata_rva, metadata_size = struct.unpack_from("<II", header, 8)
    if not metadata_rva or metadata_size < 4:
        return False
    return pe.get_data(metadata_rva, 4) == b"BSJB"
