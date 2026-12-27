"""
Whole-file and windowed entropy, computed in one streaming pass.

The arithmetic lives in `entropy.py`, which the secret engine shares. This is
the extractor that applies it to a sample: the window sizing, the running
aggregates, and the two findings that come out of them.
"""

from __future__ import annotations
from pathlib import Path
from typing import Any

from .base import StreamExtractor
from .config import config_int, config_list, config_ratio, config_str
from .entropy import BYTE_VALUES, byte_counts, entropy_from_counts, ratio as _ratio
from .models import mk_finding
from .scripts import decode

#: Below this, a file is not judged as a whole: in a few dozen bytes no letter
#: comes often, and any sentence is as random as random data. English is told
#: from it at about 90 bytes, a line of code at about 200.
_LEAST_FILE = 256


# entropy

def entropy_window_size(size: int, config: dict[str, Any]) -> int:
    """Window size for a file of `size` bytes.

    Aims for `entropy_target_windows`, never below `entropy_min_window_bytes`,
    never above the configured size. At the fixed 8192 bytes of v0.1.0 a 3 KB
    dropper produced no windows at all and was scored `info`.
    """
    configured = config_int(config, "entropy_window_bytes", 8192)
    minimum = config_int(config, "entropy_min_window_bytes", 256)
    target = config_int(config, "entropy_target_windows", 8)
    return max(minimum, min(configured, size // target if size else configured))


class EntropyExtractor(StreamExtractor):
    """Whole-file and windowed Shannon entropy, computed in one pass.

    High entropy alone proves nothing. A ZIP scores high and so does a
    legitimate installer. The useful signal is shape: a mostly-low-entropy
    file containing one high-entropy region is the classic packed-stub layout,
    which is why `entropy_hotspot` scores higher than `high_file_entropy`.

    Memory is bounded by one window plus one chunk, not by the sample. Windows
    are scored as they complete and only the resulting float is kept, and the
    whole-file histogram is a fixed 256-entry list. Read chunk boundaries and
    window boundaries are unrelated, so windows are cut from a pending buffer
    rather than assumed to align with the reads.

    Thresholds are heuristics tuned for recall over precision. Triage exists
    to decide what deserves a human, not to give verdicts.
    """

    name = "entropy"

    def begin(self, path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> None:
        self._window = entropy_window_size(ctx["size"], config)
        self._threshold = config_ratio(config, "entropy_window_ratio", 0.94)
        self._pending = bytearray()
        self._totals = [0] * BYTE_VALUES
        # Running aggregates, not a list. Every figure this extractor
        # reports about its windows - the maximum, the mean and the count -
        # is computable in constant space, and keeping one float per window
        # instead made peak memory linear in sample size. It went unnoticed
        # from v0.1.2 because a float is small: 2441 of them for a 20 MB
        # sample is 80 KB, invisible next to a 1 MB read chunk. The stream
        # phase has no size ceiling - `max_parse_bytes` bounds the parse
        # phase, not this one - so at 100 GB the same list is 400 MB.
        self._window_max: float | None = None
        self._window_total = 0.0
        self._hot = 0
        self._window_count = 0
        # Regions the format itself declares, an icon's image frames for
        # now, merged so a window spanning two adjacent frames still counts
        # as inside. A hot window outside all of them is counted apart.
        self._regions = _merged(ctx.get("format_regions") or [])
        self._regions_kind = ctx.get("format_regions_kind") or "a region"
        self._hot_outside = 0
        self._scored = 0
        self._size = 0
        self._fed = 0
        # A PE's signature is not the PE's content. `FileTypeExtractor`
        # publishes the range in phase 1; the bytes are dropped before they
        # reach a window or the histogram, and `finish` reports what was
        # skipped - an entropy figure over a different set of bytes than the
        # file has must say so, or it is a number nobody can reproduce.
        # A compressed format's whole-file entropy measures the compressor,
        # not the sample. The list is in config, under `compressed_families`,
        # with the argument written out there.
        self._compressed_container = ctx.get("family") in config_list(
            config, "compressed_families", [])
        # A container whose members are each analysed. A hot window in it is
        # a member's bytes, and the member's own report says so at whatever
        # severity it earns, so the container saying it again at `medium`
        # is the same observation counted twice.
        self._members_analysed = ctx.get("family") in config_list(
            config, "member_analysed_families", [])
        self._exclude: tuple[int, int] | None = None
        # Only the signature itself (v0.7.31): `signature_range` is the
        # certificate table's first entry, as long as its DER says, so what
        # the table carries after it is scored. A table whose signature
        # cannot be read excludes nothing.
        found = ctx.get("signature_range")
        if found:
            # Validated by `certificate_range` against the section table and
            # the end of the file before it reaches here, because an exclusion
            # a sample can aim is an evasion rather than a refinement.
            start, length = found
            self._exclude = (start, start + length)
        # A PE's standard sections, merged: where a compiler and linker put
        # code, constants, data and resources. Measured on 2,000 programs
        # from Program Files in v0.7.13, 283 were held at the gate by this
        # finding alone, and the hot windows of 188 of them were in `.rdata`,
        # `.text` and `.data`: constants compiled into signed programs. A hot
        # window anywhere else (the overlay, the headers, a section no
        # toolchain names) is counted apart, because that is where those
        # programs almost never had one and where a payload is appended.
        sections = ctx.get("pe_sections")
        standard = {name.lower() for name in config_list(config, "pe_standard_sections", [])}
        self._standard: list[tuple[int, int]] | None = (
            _merged([(start, end - start) for name, start, end in sections
                     if name in standard]) if sections is not None else None)
        self._carries = bool(ctx.get("appended_spans")) or ctx.get("family") in config_list(
            config, "embedded_program_families", [])
        # Where they are, so that `finish` can tell the ones in a program
        # this one carries (v0.7.34). Bounded: past the limit none is told
        # apart, and every one counts.
        self._unusual: list[list[tuple[int, int]]] = []
        self._hot_unusual = 0
        # What the file is, for a hot window in a file nothing identified:
        # its family, and its first bytes, to tell text from binary data.
        self._family = ctx.get("family") or "unknown"
        self._head = bytearray()

    def _add_to_totals(self, data: bytes) -> None:
        for value, count in enumerate(byte_counts(data)):
            if count:
                self._totals[value] += count

    def _score_window(self, window: bytes) -> None:
        counts = byte_counts(window)
        for value, count in enumerate(counts):
            if count:
                self._totals[value] += count
        entropy = entropy_from_counts(counts, len(window))
        self._window_max = (entropy if self._window_max is None
                            else max(self._window_max, entropy))
        self._window_total += entropy
        self._window_count += 1
        start = self._scored
        self._scored += len(window)
        if _ratio(entropy, self._window) >= self._threshold:
            self._hot += 1
            pieces = self._in_file(start, len(window))
            if not _mostly_inside(window, pieces, self._regions, self._threshold):
                self._hot_outside += 1
            if self._standard is None and not self._carries:
                pass        # nothing in it is opened, so where does not matter
            elif self._standard is None or not _mostly_inside(
                    window, pieces, self._standard, self._threshold):
                self._hot_unusual += 1
                if len(self._unusual) <= _MAX_UNUSUAL:
                    self._unusual.append(pieces)

    def _in_members(self, ctx: dict[str, Any]) -> int:
        """How many of the hot windows outside the standard sections are, by
        half or more, in a program carried here and opened on its own, or in
        the files of an archive behind this one (v0.7.40).

        Its signature, a picture in it, a packed section: whatever is hot
        there is judged in its own report, by where it is in that program. By
        half, because windows are cut without regard to where it starts; a
        payload beside it that fills a window still has one of its own.
        """
        spans = _merged([*(ctx.get("member_spans") or []), *(ctx.get("appended_spans") or [])])
        if not spans or len(self._unusual) > _MAX_UNUSUAL:
            return 0
        return sum(1 for pieces in self._unusual
                   if 2 * sum(max(0, min(high, end) - max(low, start))
                              for low, high in pieces for start, end in spans)
                   >= sum(high - low for low, high in pieces))

    def _in_file(self, start: int, length: int) -> list[tuple[int, int]]:
        """A window's bytes as file ranges, across the cut-out signature.

        Windows are cut from what is left once the signature is removed, so
        past it their positions are short by its length. Until v0.7.14 that
        made every region unusable on a signed file, and an icon's frames
        were ignored whenever the icon was inside a signed program's scan.
        """
        end = start + length
        if self._exclude is None:
            return [(start, end)]
        low, high = self._exclude
        gap = high - low
        if end <= low:
            return [(start, end)]
        if start >= low:
            return [(start + gap, end + gap)]
        return [(start, low), (high, end + gap)]

    def feed(self, chunk: bytes) -> None:
        if len(self._head) < _HEAD_BYTES:
            self._head += chunk[:_HEAD_BYTES - len(self._head)]
        start = self._fed
        self._fed += len(chunk)
        if self._exclude is not None:
            low, high = self._exclude
            end = start + len(chunk)
            if start < high and end > low:
                # Cut the excluded span out of this chunk. Windows are cut
                # from the remainder, so they no longer align with file
                # offsets across the gap - which costs nothing, because a
                # window boundary was never a meaningful position in the file.
                chunk = chunk[:max(0, low - start)] + (
                    chunk[max(0, high - start):] if end > high else b"")
        self._size += len(chunk)
        self._pending += chunk
        while len(self._pending) >= self._window:
            self._score_window(bytes(self._pending[: self._window]))
            del self._pending[: self._window]

    def finish(self, path: Path, ctx: dict[str, Any],
               config: dict[str, Any]) -> dict[str, Any]:
        tail = bytes(self._pending)
        if tail:
            if len(tail) >= self._window // 2:
                self._score_window(tail)
            else:
                # Too short to score as a window, but its bytes still belong
                # in the whole-file histogram.
                self._add_to_totals(tail)
        self._pending = bytearray()

        overall = entropy_from_counts(self._totals, self._size)
        window_max = self._window_max
        in_members = self._in_members(ctx)

        return {
            "overall": round(overall, 4),
            "overall_ratio": _ratio(overall, self._size),
            "window_size": self._window,
            "window_size_configured": config_int(config, "entropy_window_bytes", 8192),
            "window_count": self._window_count,
            "window_max": round(window_max, 4) if window_max is not None else None,
            "window_max_ratio": (
                _ratio(window_max, self._window) if window_max is not None else None
            ),
            "window_mean": (
                round(self._window_total / self._window_count, 4)
                if self._window_count else None
            ),
            "high_entropy_windows": self._hot,
            "bytes_scanned": self._size,
            #: Whether the whole-file finding was withheld, and why. Withheld
            #: and silent are different things: the numbers are still here.
            "whole_file_finding_withheld": (
                "compressed format" if self._compressed_container else
                "too small to tell" if self._size < _LEAST_FILE else None),
            "members_analysed": self._members_analysed,
            #: Hot windows outside every region the format declares, or
            #: `None` when it declares none.
            "hot_outside_format_regions": self._hot_outside if self._regions else None,
            "format_regions_kind": self._regions_kind if self._regions else None,
            "family": self._family,
            #: Whether the file's first bytes read as text. A binary blob in
            #: a text file is a shape of its own; in binary data of no known
            #: format it is the format's business.
            "reads_as_text": decode(bytes(self._head)) is not None,
            #: Hot windows not wholly inside a PE's standard sections, or
            #: `None` when this is not a PE whose section table was read.
            "hot_outside_standard_sections": (
                self._hot_unusual - in_members if self._standard is not None else None),
            #: Hot windows in a program carried here, which is opened on its
            #: own. Not counted in the line above.
            "hot_in_members": in_members,
            "excluded": (
                {"reason": "authenticode_certificate",
                 "offset": self._exclude[0],
                 "size": self._exclude[1] - self._exclude[0]}
                if self._exclude is not None else None
            ),
        }

    def findings(self, data: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        file_ratio = config_ratio(config, "entropy_file_ratio", 0.90)
        window_ratio = config_ratio(config, "entropy_window_ratio", 0.94)

        if data["overall_ratio"] >= file_ratio and not data.get(
                "whole_file_finding_withheld"):
            out.append(mk_finding(self.name, "high_file_entropy",
                f"whole-file entropy {data['overall']} is {data['overall_ratio']} of what "
                "random data of this length reaches, consistent with packing, "
                "compression or encryption", "low",
                evidence=[{"name": "entropy", "value": data["overall"]},
                          {"name": "ratio_of_random", "value": data["overall_ratio"]},
                          {"name": "threshold", "value": file_ratio}]))

        # the interesting case: low overall, but a hot region inside
        if data["overall_ratio"] < file_ratio and data["high_entropy_windows"] > 0:
            members = data.get("members_analysed")
            framed = data.get("hot_outside_format_regions") == 0
            mode = config_str(config, "entropy_hotspot_pe_mode", "location")
            if mode not in ("location", "medium", "low"):
                mode = "location"
            unusual = data.get("hot_outside_standard_sections")
            # All of them in a program this file carries: an MSI's own DLLs,
            # say, whose signatures are random bytes (v0.7.40).
            carried = unusual is None and data["high_entropy_windows"] == data.get("hot_in_members")
            compiled = unusual is not None and (
                mode == "low" or (mode == "location" and unusual == 0))
            unknown_mode = config_str(config, "entropy_hotspot_unknown_mode", "low")
            unidentified = (unknown_mode != "medium" and data.get("family") == "unknown"
                            and data.get("reads_as_text") is False)
            out.append(mk_finding(self.name, "entropy_hotspot",
                f"{data['high_entropy_windows']} of {data['window_count']} window(s) at or "
                f"above {window_ratio} of random, in an otherwise low-entropy file, "
                + ("inside a container whose members are analysed on their own" if members
                   else f"every one inside {data.get('format_regions_kind') or 'a region'} "
                        "the file declares" if framed
                   else "every one inside the program's standard sections or in what it "
                        "carries, which is analysed on its own"
                   if compiled and unusual == 0 and data.get("hot_in_members")
                   else "every one inside a program it carries, which is analysed on its own"
                   if carried
                   else "every one inside the program's standard sections, where compilers "
                        "put constant data" if compiled and unusual == 0
                   else "in a program, held low by entropy_hotspot_pe_mode" if compiled
                   else "in binary data of no format this tool knows, where nothing says "
                        "what its bytes should look like" if unidentified
                   else "possible embedded packed or encrypted payload"),
                "low" if members or framed or compiled or carried or unidentified else "medium",
                evidence=[{"name": "high_entropy_windows",
                           "value": data["high_entropy_windows"]},
                          {"name": "window_count", "value": data["window_count"]},
                          {"name": "window_bytes", "value": data.get("window_bytes")},
                          {"name": "threshold", "value": window_ratio}]
                         + ([{"name": "outside_standard_sections", "value": unusual}]
                            if unusual is not None else [])))
        return out


#: How much of the start of a file is kept to tell text from binary data.
_HEAD_BYTES = 4096
#: Hot windows outside the standard sections whose places are kept.
_MAX_UNUSUAL = 4096


def _mostly_inside(window: bytes, pieces: list[tuple[int, int]],
                   spans: list[tuple[int, int]], threshold: float) -> bool:
    """Whether a hot window is the declared regions' own, but for its edges.

    Windows are cut at fixed offsets and regions are wherever the format put
    them, so a window holds the bytes between them too: a PDF's dictionaries
    between its streams, `endstream`, an object header. Those were counted
    as "outside" in v0.7.19 once they passed a sixteenth of the window, and
    on 14 ordinary PDFs every such window was quiet text between small
    streams, 513 bytes to 8 KiB of it at 0.3 to 0.7 of random.

    So the bytes outside every region are judged on their own: up to a
    sixteenth of the window is an edge whatever it holds; more than that
    counts only if those bytes are themselves as random as a hot window,
    for their own length. Random data appended after an image or a PDF still
    is; the text between a PDF's streams is not.
    """
    if not spans:
        return False
    loose = bytearray()
    offset = 0
    for low, high in pieces:
        cursor = low
        for start, end in spans:
            if end <= cursor or start >= high:
                continue
            if start > cursor:
                loose += window[offset + cursor - low:offset + start - low]
            cursor = max(cursor, end)
            if cursor >= high:
                break
        if cursor < high:
            loose += window[offset + cursor - low:offset + high - low]
        offset += high - low
    if len(loose) <= len(window) // 16:
        return True
    counts = byte_counts(bytes(loose))
    return _ratio(entropy_from_counts(counts, len(loose)), len(loose)) < threshold


def _merged(regions: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """(offset, length) regions as sorted, merged (low, high) spans."""
    out: list[list[int]] = []
    for low, high in sorted((offset, offset + length) for offset, length in regions):
        if out and low <= out[-1][1]:
            out[-1][1] = max(out[-1][1], high)
        else:
            out.append([low, high])
    return [(low, high) for low, high in out]
