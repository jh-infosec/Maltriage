"""
Format identification from magic bytes.

Dependency-free on purpose, and the first extractor the pipeline runs: what it
publishes into `ctx` is what every later phase gates on.
"""

from __future__ import annotations
from pathlib import Path
from typing import Any

from . import attack
from .base import HeaderExtractor
from .config import config_int, config_list
from .models import mk_finding
from .pe import certificate_range, section_spans
from . import icon, images, installers, mail, pdf, scripts, vdisk
from .resources import Read, handle_reader

#: Families whose magic number is too weak to name a file on. The signature
#: counts only if the structure behind it checks out against the file; if it
#: does not, the search goes on as though the signature had not matched.
VALIDATORS = {"ico": icon.is_icon,
              # `BZh`, how much is packed at a time, and one of two marks.
              "bzip2": lambda header, size: header[3:4] in b"123456789" and header[4:10] in (
                  b"1AY&SY", b"\x17\x72\x45\x38\x50\x90"),
              "disk": vdisk.is_disk}


#: What a ZIP is called when it is to be opened as one. A file of another name
#: that ends in a ZIP keeps its own type, and has it opened as well.
_ZIPS = frozenset(".zip .jar .apk .docx .docm .dotx .dotm .xlsx .xlsm .xlsb .xlam .pptx .pptm .ppsx "
                  ".ppsm .odt .ods .odp .epub .xpi .vsix .nupkg .appx .msix .whl".split())


#: What a browser opens as a page by its name.
_PAGES = (".html", ".htm", ".xhtml", ".xht", ".shtml", ".svg")
#: What Windows opens as a disk by its name alone, and the marks it needs then.
_DISCS = {b"CD001": "iso", b"BEA01": "udf"}


def _image_by_name(suffix: str, header: bytes, read: Read | None, size: int) -> str | None:
    """What kind of disk image a file is to whoever opens it, whatever it
    starts with: the first sectors of one can hold anything."""
    if suffix in (".iso", ".img"):
        return _DISCS.get(header[32769:32774])
    if suffix in (".vhd", ".vhdx"):
        return "vhd" if read is not None and vdisk.vhd_footer(read, size) is not None else None
    return None


#: The furthest a signature may make the pipeline read for its header. A
#: config is trusted input, and still a typo should not mean a gigabyte.
_MAX_REACH = 1 << 20


def signature_reach(config: dict[str, Any]) -> int:
    """How far into a file the configured signatures look."""
    reach = 0
    for signature in config_list(config, "signatures", []):
        if not isinstance(signature, (list, tuple)) or len(signature) != 4:
            continue
        offset, magic_hex = signature[0], signature[1]
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            continue
        try:
            length = len(bytes.fromhex(str(magic_hex)))
        except ValueError:
            continue
        reach = max(reach, offset + length)
    return min(reach, _MAX_REACH)


# file type

class FileTypeExtractor(HeaderExtractor):
    """Identify the format from magic bytes.

    Deliberately dependency-free. `python-magic` needs libmagic installed,
    which is friction for anyone cloning the repo, and a small signature table
    covers the formats that matter for triage.

    Costs no I/O of its own. Publishes `family` to the context, which is what
    lets the format-specific parsers arriving in v0.2 gate themselves.
    """

    name = "filetype"

    def read_header(self, header: bytes, path: Path, ctx: dict[str, Any],
                    config: dict[str, Any]) -> dict[str, Any]:
        label, family = "unknown", "unknown"
        for signature in config_list(config, "signatures", []):
            # A malformed entry is skipped rather than aborting the extractor,
            # so one bad signature cannot cost every later one. validate_config
            # reports it separately.
            if not isinstance(signature, (list, tuple)) or len(signature) != 4:
                continue
            offset, magic_hex, lbl, fam = signature
            if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
                continue
            try:
                magic = bytes.fromhex(str(magic_hex))
            except ValueError:
                continue
            if magic and header[offset : offset + len(magic)] == magic:
                check = VALIDATORS.get(fam)
                if check is not None and not check(header, ctx.get("size") or 0):
                    continue
                label, family = lbl, fam
                break

        size = ctx.get("size")
        if family == "unknown" and size and path.suffix.lower() in _ZIPS:
            # Known by its end instead: with something in front of it, which
            # Windows and most programs pass over, or the last part of several.
            with path.open("rb") as handle:
                read = handle_reader(handle)
                if installers.cut_zip(read, size):
                    label, family = "ZIP archive, last of several parts", "zip"
                elif installers.joined_zip(read, size):
                    label, family = "ZIP archive, with something before it", "zip"
        if size and family not in vdisk.KINDS or family == "disk":
            image = _image_by_name(path.suffix.lower(), header, ctx.get("read"), size or 0)
            if family in ("unknown", "disk"):
                # A VHD of fixed size has its mark at its end, and one is that
                # under any name.
                if image is None and size:
                    image = _image_by_name(".vhd", header, ctx.get("read"), size)
                if image:
                    label, family = {"vhd": "VHD disk image", "iso": "ISO 9660 disk image",
                                     "udf": "UDF disk image"}[image], image
            elif image:
                ctx["disk_image"] = image
        if family == "unknown" and size and not scripts.by_name(path) and path.suffix.lower() not in _PAGES:
            # Told by its headers. What Windows runs or shows as a page by its
            # name is that, whatever it begins with.
            at = mail.begins(header, path.suffix.lower())
            if at is not None:
                label, family = "mail message", "mail"
                ctx["mail_start"] = at
        ctx["family"] = family
        # Published here because phase 1 is the only phase that runs before
        # the entropy stream, and because this range is knowable from the
        # header alone - the security directory holds a file offset, not an
        # RVA. `ctx` is the channel the pipeline already documents for this:
        # "each sees what the previous one published".
        # `ctx.get`, not `ctx[...]`: a caller may hand this extractor a bare
        # context, and identifying the format is this extractor's job - losing
        # it because an optional key for somebody else's optimisation was
        # absent would be a poor trade. Without a size there is no range, and
        # the entropy pass then scores every byte, which is the safe direction.
        if family == "ico":
            # The frames, as regions the format declares: the entropy
            # extractor reads a hot window inside one as the frame's own
            # compression. Published here, in phase 1, so the stream phase
            # has it from its first byte.
            ctx["format_regions"] = icon.frames(header, size or 0) or []
            ctx["format_regions_kind"] = "an image frame"
        if family in ("png", "gif", "jpeg") and size:
            # The image itself, walked to where its own structure ends. A
            # hot window inside is the image's compression; one past the
            # end is appended data, and the entropy pass still says so.
            image_end = images.end(path, family, size,
                                   config_int(config, "image_max_walk_bytes", 67108864))
            if image_end:
                ctx["format_regions"] = [(0, image_end)]
                ctx["format_regions_kind"] = "the image data"
        walk = None
        if family == "pdf" and size:
            # Every stream the PDF's cross-reference lists, whose bytes
            # decode as the filter it declares, but an embedded file's:
            # page content, fonts and pictures are the PDF's own compressed
            # data; an attachment is somebody else's file, and stays scored.
            walk = pdf.regions(path, size,
                               config_int(config, "pdf_max_walk_bytes", 67108864))
            if walk is not None:
                ctx["format_regions"] = walk.regions
                ctx["format_regions_kind"] = "a PDF stream"
        if family == "pe" and size:
            found = certificate_range(header, size)
            if found:
                ctx["certificate_range"] = found
            # Where each section's bytes are, for the entropy pass to say
            # whether a hot window is in the program's own sections.
            spans = section_spans(header, size)
            if spans is not None:
                ctx["pe_sections"] = spans
        out = {
            "magic_label": label,
            "family": family,
            "extension": path.suffix.lower(),
            "header_hex": header[:16].hex(),
        }
        if walk is not None:
            out["pdf_embedded_files"] = walk.embedded
            # How the streams were read, so a report says why a hot stream
            # was or was not the PDF's: a file whose cross-reference did not
            # read has no regions at all.
            out["pdf_streams"] = {
                "streams": walk.streams,
                "regions": len(walk.regions),
                "cross_reference": walk.cross_reference,
                "encrypted": walk.encrypted,
                "not_compressing": walk.not_compressing,
            }
        return out

    def findings(self, data: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        if data["family"] == "unknown":
            detail = (f"no signature match, first bytes {data['header_hex']}"
                      if data["header_hex"] else "file is empty, nothing to identify")
            out.append(mk_finding(self.name, "unrecognised_format", detail, "info"))
        if data.get("pdf_embedded_files"):
            # `low`: attaching a file to a PDF is ordinary. Said because the
            # attachment's bytes are the one kind of stream the entropy pass
            # still scores, and an analyst should see why a PDF is held.
            count = data["pdf_embedded_files"]
            out.append(mk_finding(self.name, "pdf_embedded_file",
                f"{count} file(s) embedded in the PDF as attachments, which are not "
                "the PDF's own content and are scored as they are", "low",
                evidence=[{"name": "count", "value": count}]))
        executable = data["family"] in config_list(config, "executable_families", [])
        masquerading = data["extension"] in config_list(config, "document_extensions", [])
        if executable and masquerading:
            out.append(mk_finding(self.name, "extension_mismatch",
                f"content is {data['magic_label']} but the extension is "
                f"'{data['extension']}', masquerading as a document", "high",
                evidence=[{"name": "family", "value": data["family"]},
                          {"name": "extension", "value": data["extension"]},
                          {"name": "magic_offset", "value": data.get("magic_offset", 0)}],
                discriminator=data["family"],
                # The only finding maltriage maps on its own account, and it
                # qualifies for the same reason it is this project's only
                # `high`: there is no benign reason for a PE to be called
                # `invoice.pdf`. `attack.py` records the findings that were
                # considered and refused.
                mitre=[attack.MASQUERADE_FILE_TYPE]))
        return out
