"""
maltriage pipeline.

Runs the extraction engine over a file and assembles the report.

The file is opened once and read once. The first `header_bytes` are taken so
the header phase can publish to `ctx` before anything gates on it, and those
same bytes are then fed into the stream phase along with the rest of the file,
so no byte is read twice and nothing seeks backwards.

Five properties are deliberate and should survive future changes:

1. One sequential read, bounded memory. The pipeline reads the sample exactly
   once and nothing holds it whole. This is what makes the corpus harness
   possible - 461 MB in a single run since v0.4.2 - and it is why a stream
   extractor must not buffer the chunks
   it is handed. A random-access extractor in phase 3 may map the file and
   address bounded regions of it; the memory half of this property is
   absolute, the single-read half describes the pipeline's own pass.
2. Three phases, so gating still works. Header extractors run first and write
   to `ctx`; stream extractors are then selected with `applies_to` using what
   the header phase learned; random-access extractors run last and see both.
   A single undivided pass would leave the PE parser unable to know it is
   looking at a PE before it starts.
3. Per-extractor error isolation. Malformed headers are an anti-analysis
   technique, not an accident. One extractor raising must never lose the
   results of the others. An extractor that raises mid-stream is dropped for
   the rest of the pass while the others keep receiving chunks.
4. A broken heuristic does not lose the data. `findings` runs after
   extraction, so if it raises, the extracted data is still filed and the
   failure is recorded under `<name>.findings`.
5. A bad config is reported, not absorbed. Values that fail validation fall
   back to defaults, and the substitution is recorded under `config` in
   `report.errors`, so a report never looks clean while quietly ignoring what
   the caller asked for. Analysis that was declined rather than attempted,
   such as a parse refused for exceeding `max_parse_bytes`, is recorded the
   same way and for the same reason.
"""

from __future__ import annotations
import copy
import logging
import mmap
import os
import struct
from pathlib import Path
from typing import Any, Callable

from .extractors import (
    ARCHIVE_FAMILIES,
    Extractor,
    HeaderExtractor,
    RandomAccessExtractor,
    StreamExtractor,
    default_extractors,
)
from .archives import Budget, budget_from
from .models import Report, machine_fault, reason
from .filetype import signature_reach
from . import staging as staging_module
from . import blips, carve, installers, mail, msi, office, passwords, pyinstaller, resources
from .pe import signature_extent
from .config import DEFAULT_CONFIG, config_bool, config_int, config_str, validate_config

log = logging.getLogger(__name__)


def _file(report: Report, extractor: Extractor, data: dict[str, Any],
          config: dict[str, Any]) -> None:
    """File one extractor's data, then derive its findings separately.

    The two are isolated from each other on purpose: a heuristic that raises
    should cost its own findings, not the extraction that produced them.
    """
    report.data[extractor.name] = data
    try:
        report.findings.extend(extractor.findings(data, config))
    except Exception as exc:
        log.warning("findings for %s failed on %s: %s",
                    extractor.name, report.filename, exc)
        _failed(report, f"{extractor.name}.findings", exc)


def analyse(
    path: Path | str,
    config: dict[str, Any] | None = None,
    extractors: list[Extractor] | None = None,
    *,
    _depth: int = 0,
    _budget: Budget | None = None,
) -> Report:
    """Analyse a single file. Never executes it.

    `_depth` and `_budget` are the recursion's own state and are private: a
    caller analyses a file, and whether that file turns out to contain others
    is not something the caller should have to know about. They are passed
    down rather than rebuilt per archive because a budget that resets at every
    container is not a budget - a thousand archives of a thousand entries is
    the same attack as one enormous member.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"not a file: {path}")

    config = config if config is not None else DEFAULT_CONFIG
    extractors = extractors if extractors is not None else default_extractors()

    size = path.stat().st_size
    report = Report(path=str(path.resolve()), filename=path.name, size_bytes=size)

    problems = validate_config(config)
    if problems:
        log.warning("config problems on %s: %s", path, "; ".join(problems))
        report.errors["config"] = "; ".join(problems)

    # At least as far as the furthest signature reaches, or an ISO, whose
    # mark is at 32 KiB, could never be identified. Still one slice of the
    # one read, and still fed to the stream phase.
    header_bytes = max(config_int(config, "header_bytes", 8192), signature_reach(config))
    chunk_bytes = config_int(config, "read_chunk_bytes", 1048576)

    budget = _budget if _budget is not None else budget_from(config)
    ctx: dict[str, Any] = {
        "path": str(path.resolve()),
        "filename": path.name,
        "extension": path.suffix.lower(),
        "size": size,
        "depth": _depth,
        "budget": budget,
    }

    with path.open("rb") as fh:
        header = fh.read(header_bytes)
        ctx["header"] = header
        # For what a header extractor has to see that is not in the header. It
        # is gone with the handle, so none of the later ones may have it.
        ctx["read"] = resources.handle_reader(fh)

        # Phase 1: header extractors, in order, so each sees what the
        # previous one published.
        stream: list[StreamExtractor] = []
        random_access: list[RandomAccessExtractor] = []
        for extractor in extractors:
            if isinstance(extractor, StreamExtractor):
                stream.append(extractor)
                continue
            if isinstance(extractor, RandomAccessExtractor):
                random_access.append(extractor)
                continue
            try:
                if not extractor.applies_to(path, ctx, config):
                    continue
                if not isinstance(extractor, HeaderExtractor):
                    # Every extractor belongs to one of the three kinds. An
                    # object that belongs to none of them has no contract for
                    # the pipeline to honour, so say that rather than calling
                    # a method it may not have and reporting the AttributeError
                    # as though the extractor had failed at its job.
                    raise TypeError(
                        f"{type(extractor).__name__} is not a HeaderExtractor, "
                        "StreamExtractor or RandomAccessExtractor")
                data = extractor.read_header(header, path, ctx, config)
            except Exception as exc:  # isolation is the point
                log.warning("extractor %s failed on %s: %s", extractor.name, path, exc)
                _failed(report, extractor.name, exc)
                continue
            _file(report, extractor, data, config)
        del ctx["read"]

        # Whether what is found below is to be opened, and judged there. That
        # it may not be, when what may be opened in all has run out, is said
        # by whatever ran out of it, and does not make it a payload: the
        # last packages in a large installer were held for that (v0.7.42).
        may_open = config_bool(config, "archive_recursion", True) and _depth < budget.max_depth
        # A program that carries a PyInstaller archive is a container too,
        # opened in phase 3 like any other. Asked here, through this handle,
        # because the answer is in the file's last few KiB and the parsers
        # are each allowed one open of their own, not two. The archive ends
        # where the file's own content does, which in a signed program is
        # where its signature starts.
        if ctx.get("family") in ("pe", "elf", "macho") and size:
            signature = ctx.get("certificate_range")
            package = _tried(report, "pyinstaller", None, pyinstaller.locate, fh, size,
                             signature[0] if signature else None)
            if package:
                ctx["container"] = "pyinstaller"
                ctx["container_span"] = (package.start, package.length)
        # The entropy pass skips a signed program's signature, and only that:
        # what the certificate table carries after the signature's own end
        # is scored like any other byte (v0.7.31). Read through this handle
        # for the same reason as the PyInstaller check above.
        if ctx.get("family") == "pe" and ctx.get("certificate_range"):
            start, length = ctx["certificate_range"]
            extent = _tried(report, "signature", None, signature_extent,
                            resources.handle_reader(fh), start, length)
            if extent is not None:
                # To its 8-byte boundary, as the table pads it (v0.7.32).
                # The up to 7 bytes of padding are outside every section, and
                # scoring them moved the window before the signature out of
                # the section it is in.
                ctx["signature_range"] = (start, min((extent + 7) // 8 * 8, length))
        # Archives a program keeps in its resources: opened in phase 3 too.
        if ctx.get("family") == "pe" and size:
            found = _tried(report, "resources", [], resources.locate, resources.handle_reader(fh), size)
            if found:
                ctx["resource_archives"] = found
        # And what any program has behind it, or in it, that is an archive,
        # an installer's data or a compressed program (v0.7.40, v0.7.42).
        if ctx.get("family") in ("pe", "elf", "macho") and size:
            read = resources.handle_reader(fh)
            signature = ctx.get("certificate_range")
            opened = [(at, at + length) for at, length, _ in ctx.get("resource_archives") or []]
            if ctx.get("container_span"):
                at, length = ctx["container_span"]
                opened.append((at, at + length))
            found, whole = _tried(report, "carve", ([], True), carve.find, read, size,
                                  signature[0] if signature else size)
            if not whole:
                report.errors["carve"] = ("more marks of archives in it than are looked at, so one "
                                          "that is among them may not have been opened")
            carried = [one for one in found
                       if not any(low <= one.first < high for low, high in opened)]
            if carried:
                ctx["overlay_archives"] = carried
                if may_open:
                    ctx["appended_spans"] = [(low, high - low) for low, high in
                                             _tried(report, "carve", [], carve.spans, read, carried)]

        # A file of no known type that ends in a ZIP, as a script can that has
        # its files behind it: read for what it is, and the ZIP opened too.
        if ctx.get("family") in ("unknown", "mail") and size:
            read = resources.handle_reader(fh)
            behind = _tried(report, "carve", None, installers.joined_zip, read, size)
            if behind:
                carried = [carve.Found("ZIP", behind[1], behind[2], behind[1])]
                ctx["overlay_archives"] = carried
                if may_open:
                    ctx["appended_spans"] = [(low, high - low) for low, high in
                                             _tried(report, "carve", [], carve.spans, read, carried)]

        # A Windows Installer package: its cabinet, and what it runs (v0.7.40).
        if ctx.get("family") == "ole":
            # On Windows, mapping a file puts its position back to the start,
            # behind the back of `fh`, which has the rest of it to read.
            position = os.lseek(fh.fileno(), 0, os.SEEK_CUR)
            try:
                with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                    most = config_int(config, "ole_max_directory_entries", 8192)
                    found = msi.package(header, mapped, most)
                    if not found:
                        ctx["format_regions"] = _tried(report, "pictures", [], blips.regions, mapped, most)
                        ctx["format_regions_kind"] = "a picture or a file in the document"
                        budget.keys.name(path.name)
                        finder = passwords.Finder(budget.keys, budget.password_seconds, budget.out_of_time)
                        inside = _tried(report, "carried files", None, office.outline, mapped, most, finder)
                        if inside and inside.said:
                            # A message of Outlook's, and what it says.
                            budget.keys.sent = True
                            for text in inside.said:
                                budget.keys.text(text, passwords.MESSAGE)
                        ctx["password_was"] = next(iter(finder.found.values()), None)
                        if inside and (inside.some or inside.shut):
                            ctx["container"], ctx["carried"] = "document", inside
                            ctx["opens_by_itself"] = any(one.what == "decrypted" for one in inside.kept or ())
                            if may_open:
                                ctx["format_regions"] += inside.places
                if found:
                    files, signature, tables = found
                    ctx["container"], ctx["package_streams"] = "msi", files
                    ctx["package_tables"] = tables
                if found and may_open:
                    ctx["appended_spans"] = [span for _, _, places in files
                                             for span in places] + signature
            except (OSError, ValueError, struct.error) as exc:
                if msi.is_package(header, resources.handle_reader(fh)):
                    _failed(report, "msi", exc)
            finally:
                os.lseek(fh.fileno(), position, os.SEEK_SET)

        # Mail, what Outlook packs into one file, and what Word puts into a
        # saved page: their parts (v0.7.54).
        if ctx.get("family") in ("mail", "tnef", "activemime") and size and may_open:
            position = os.lseek(fh.fileno(), 0, os.SEEK_CUR)
            try:
                most = min(size, max(config_int(config, "mail_max_bytes", 134217728), 4096))
                with mmap.mmap(fh.fileno(), most, access=mmap.ACCESS_READ) as mapped:
                    parts = _tried(report, "mail", None, mail.outline, mapped, ctx["family"], ctx.get("mail_start", 0))
                if parts is not None:
                    if most < size:
                        parts.problems.append(f"read the first {most} bytes of a longer file")
                    ctx["carried"] = parts
                    budget.keys.sent = budget.keys.sent or ctx["family"] != "activemime"
                    for text in parts.said:
                        budget.keys.text(text, passwords.MESSAGE)
                        budget.keys.year(text)
                    ctx["format_regions"], ctx["format_regions_kind"] = parts.places, "a part of the message"
                    ctx["opened_spans"] = parts.places
            except (OSError, ValueError) as exc:
                _failed(report, "mail", exc)
            finally:
                os.lseek(fh.fileno(), position, os.SEEK_SET)

        # Phase 2: gate the stream extractors on what phase 1 learned, then
        # feed them all from the one read.
        active: list[StreamExtractor] = []
        for extractor in stream:
            try:
                if not extractor.applies_to(path, ctx, config):
                    continue
                extractor.begin(path, ctx, config)
                active.append(extractor)
            except Exception as exc:
                log.warning("extractor %s failed to start on %s: %s",
                            extractor.name, path, exc)
                _failed(report, extractor.name, exc)

        if active:
            # The header was the first slice of this read, so it is fed in
            # rather than re-read. `fh` is already positioned after it.
            chunk = header
            while chunk:
                for extractor in list(active):
                    try:
                        extractor.feed(chunk)
                    except Exception as exc:
                        # Drop this one for the rest of the pass. The others
                        # keep receiving chunks.
                        log.warning("extractor %s failed on %s: %s",
                                    extractor.name, path, exc)
                        _failed(report, extractor.name, exc)
                        active.remove(extractor)
                chunk = fh.read(chunk_bytes)

            for extractor in active:
                try:
                    data = extractor.finish(path, ctx, config)
                except Exception as exc:
                    log.warning("extractor %s failed on %s: %s", extractor.name, path, exc)
                    _failed(report, extractor.name, exc)
                    continue
                _file(report, extractor, data, config)

    # Phase 3: random access. Runs after the pipeline's own handle has closed,
    # because these extractors address the file themselves rather than being
    # fed from the shared read. They see everything both earlier phases
    # published to `ctx`, which is how a parser gates on `family`.
    #
    # A container is unpacked into a directory this function owns and deletes.
    # The archive extractor writes members into it; the recursion below reads
    # them back; nothing survives the `finally`, including after a failure,
    # because the alternative is a tool that leaves unpacked malware in the
    # temporary directory of the machine that scanned it.
    if (ctx.get("family") in ARCHIVE_FAMILIES or ctx.get("container")
            or ctx.get("resource_archives") or ctx.get("embedded_programs")
            or ctx.get("written_files") or ctx.get("overlay_archives") or ctx.get("disk_image")):
        # `None` means the system temporary directory. A caller may point this
        # elsewhere; the directory is still created fresh, used once and
        # deleted, wherever it lives.
        root = config_str(config, "archive_staging_dir", "") or None
        try:
            staging = staging_module.Directory(root)
        except OSError as exc:
            # Nowhere to unpack to. What the file itself says is still read,
            # and the rest of a directory still scanned.
            _failed(report, "staging", exc)
            _parse_phase(report, random_access, path, ctx, config)
        else:
            with staging as directory:
                ctx["staging"] = directory
                _parse_phase(report, random_access, path, ctx, config)
                _recurse(report, config, extractors, budget, _depth)
    else:
        _parse_phase(report, random_access, path, ctx, config)

    return report


def _tried(report: Report, name: str, otherwise: Any, step: Callable[..., Any], *args: Any) -> Any:
    """What `step` gives, or `otherwise` and a note when it fails: these look
    into what a file carries, and the rest of the analysis does not need them.
    One that failed used to take all of it along (v0.7.49)."""
    try:
        return step(*args)
    except Exception as exc:
        log.warning("%s failed: %s", name, exc)
        _failed(report, name, exc)
        return otherwise


def _failed(report: Report, label: str, exc: BaseException) -> None:
    report.errors[label] = reason(exc)
    if machine_fault(exc):
        report.unfinished.append(label)


def _recurse(report: Report, config: dict[str, Any],
             extractors: list[Extractor], budget: Budget, depth: int) -> None:
    """Analyse what the archive extractor staged, as children of this report.

    The walk lives here rather than in the extractor for two reasons. An
    extractor that called `analyse` would import the module that imports it;
    and the budget spans the whole tree, which is something only the thing
    walking the tree can hold.

    A child's `path` is rewritten to say where inside the container it came
    from. The staging directory is deleted a moment later, so the real path
    would name a file that no longer exists, and it would put a temporary
    directory of the scanning machine into a report that gets shared.
    """
    archive = report.data.get("archive") or {}
    if archive.get("unwritten_members"):
        report.unfinished.append("archive.unpacking")
    staged = archive.get("staged") or []
    if not staged:
        archive.pop("staged", None)
        return

    for position, member in enumerate(staged, start=1):
        child_path = Path(member["path"])
        # Both failures are recorded, and neither record carries the member's
        # name or where it was staged. The key used to be
        # `archive.<member name>` and the reason the exception's text, which
        # quotes the full staging path, so the envelope, the one output this
        # project promises carries no filename and no path, published both.
        # The member's name is still in `report.data["archive"]["entries"]`
        # for a reader of the local report.
        label = f"archive.member {position}"
        # The same bytes under the same name, at the same depth: a report on
        # them would be the same one (v0.7.44).
        known = budget.analysed.get((child_path.name, str(member.get("sha256")), depth))
        if known is not None:
            again = copy.copy(known)
            again.path = f"{report.filename}!/{member['inside']}"
            report.children.append(again)
            continue
        if not child_path.is_file():
            # This used to be a silent `continue`. On Windows the usual cause
            # is an antivirus quarantining what was just written to the temp
            # directory, which removes exactly the members it recognised: a
            # ZIP carrying a dropper read as a clean, empty ZIP.
            report.errors[label] = (
                "unpacked, then gone before it could be analysed; an antivirus "
                "removing it from the staging directory is the usual cause")
            report.unfinished.append(label)
            continue
        try:
            child = analyse(child_path, config, extractors,
                            _depth=depth + 1, _budget=budget)
        except OSError as exc:
            _failed(report, label, exc)
            continue
        except Exception as exc:
            # This tool's own error. What else is in the archive is still
            # analysed, and that this one was not is said (v0.7.49).
            log.error("a member was not analysed: %s", reason(exc))
            _failed(report, label, exc)
            if label not in report.unfinished:
                report.unfinished.append(label)
            continue
        child.path = f"{report.filename}!/{member['inside']}"
        report.children.append(child)
        digest = (child.data.get("hashes") or {}).get("sha256")
        if digest and not child.is_unfinished:
            budget.analysed[child_path.name, digest, depth] = child

    # Walked, so the paths have done their job. What stays in the report is
    # the entry list: names, declared sizes and flags, all of which came from
    # the sample rather than from the machine that scanned it.
    archive.pop("staged", None)


def _parse_phase(report: Report, extractors: list[RandomAccessExtractor],
                 path: Path, ctx: dict[str, Any], config: dict[str, Any]) -> None:
    """Run the random-access extractors, subject to the size ceiling.

    This is the one phase whose cost is not bounded by the configured read
    sizes, because a parser decides for itself how much structure to walk and
    the file it is walking is hostile by assumption. The ceiling is therefore
    enforced here rather than trusted to each extractor, and a sample that
    exceeds it is declined out loud: a report must not look clean while
    quietly omitting the analysis nobody ran.
    """
    if not extractors:
        return

    for extractor in extractors:
        name = getattr(extractor, "ceiling", "max_parse_bytes")
        ceiling = config_int(config, name, DEFAULT_CONFIG[name])
        try:
            if not extractor.applies_to(path, ctx, config):
                continue
            if ctx["size"] > ceiling:
                log.warning("extractor %s skipped on %s: above %s",
                            extractor.name, path, name)
                report.errors[extractor.name] = (
                    f"skipped: {ctx['size']} bytes is above "
                    f"{name}={ceiling}")
                continue
            data = extractor.parse(path, ctx, config)
        except Exception as exc:
            log.warning("extractor %s failed on %s: %s", extractor.name, path, exc)
            _failed(report, extractor.name, exc)
            continue
        _file(report, extractor, data, config)


def analyse_directory(
    directory: Path | str,
    recursive: bool = False,
    config: dict[str, Any] | None = None,
    extractors: list[Extractor] | None = None,
    jobs: int = 1,
) -> list[Report]:
    """Analyse every file in a directory, reusing one set of extractors, and
    `jobs` files at once.

    A file that cannot be read, because another program has it open for one,
    is reported as that. It used to end the scan of the whole directory
    (v0.7.40).

    The extractors are built once and handed to every file, which is what the
    `StreamExtractor` contract has always described: `begin` resets whatever
    `feed` accumulates, so reuse across a scan is the normal case rather than
    the exception. Until v0.3 this function built a fresh set per file, so
    that contract was pinned by a test and never exercised in the production
    path, and it cost nothing because no extractor had setup worth keeping.

    The YARA extractor is the one that makes it matter. Compiling a rule set
    is the expensive part of a scan and matching a sample is the cheap part,
    so rebuilding per file would recompile every rule for every sample in the
    directory.
    """
    from . import parallel      # which needs `analyse`

    directory = Path(directory)
    globber = directory.rglob("*") if recursive else directory.glob("*")
    paths = [p for p in sorted(globber) if p.is_file()]
    found = parallel.analysed(paths, config, jobs, extractors)
    return [parallel.unread(path, reason(report)) if isinstance(report, OSError) else report
            for report, path in zip(found, paths)]
