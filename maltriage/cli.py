"""
maltriage CLI

Command line front end for the maltriage static triage pipeline.

Run locally:

    maltriage scan suspicious_file.bin
    maltriage scan ./samples --recursive --json-lines out.jsonl
    maltriage samples ./demo
    maltriage corpus ./corpus --counterfactual

Or without installing, from the repository root:

    python -m maltriage.cli scan suspicious_file.bin

maltriage is a static analysis tool. It reads bytes from disk and never
executes, launches or modifies a sample.
"""

from __future__ import annotations
import argparse
import json
import logging
import sys
from pathlib import Path

if sys.version_info < (3, 10):
    # Before anything newer is imported: 3.8 failed on a `TypeError` in the
    # configuration, which says nothing about what to do (v0.7.36). Not 1,
    # which is what a scan that found something exits with.
    sys.stderr.write("maltriage needs Python 3.10 or newer, and this is %d.%d.\n"
                     % sys.version_info[:2])
    sys.exit(2)

from . import __version__
from . import html_report, known, parallel, staging
from .config import DEFAULT_CONFIG
from .models import SEVERITY_RANK, Report, at_gate, max_severity
from .pipeline import analyse, analyse_directory
from .fixtures import write_samples
from .envelope import envelopes_for
from . import corpus as corpus_module

APP_NAME = "maltriage"

# One source of truth. These were two constants until v0.4, and they had
# already drifted by the time anybody looked: `--version` said 0.3.1 while the
# package metadata said 0.4.0. Version drift between a file and its own
# documentation is a defect this project has fixed three times in other
# places, and a second literal is how it happens.
VERSION = __version__

SEVERITY_MARK = {"info": "  ", "low": " ~", "medium": " !", "high": "!!"}

# Any file scoring at or above this exits non-zero, so the tool can be used
# as a shell or CI gate.
GATE_SEVERITY = "medium"

# Exit codes. Kept distinct so a caller can tell "found something" from
# "could not run", which a shell pipeline needs and v0.1.0 conflated.
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
#: The scan could not be finished, which is a way of not having run.
EXIT_UNFINISHED = EXIT_USAGE


# Rendering

def render_human(report: Report) -> str:
    filetype = report.data.get("filetype", {})
    hashes = report.data.get("hashes", {})
    entropy = report.data.get("entropy", {})

    lines = [
        f"{report.filename}  ({report.size_bytes:,} bytes)",
        f"  type     {filetype.get('magic_label', '?')}",
        f"  sha256   {hashes.get('sha256', '?')}",
    ]
    if entropy:
        if entropy["window_max"] is None:
            # Too small for even one window. Say so rather than printing None.
            lines.append(
                f"  entropy  {entropy['overall']} overall "
                f"({entropy['overall_ratio']} of random), file too small to window"
            )
        else:
            excluded = entropy.get("excluded")
            lines.append(
                f"  entropy  {entropy['overall']} overall, {entropy['window_max']} max "
                f"window of {entropy['window_count']} x {entropy['window_size']}B"
                # An entropy figure over a different set of bytes than the file
                # holds has to say so on the line that reports it, not three
                # screens away in the JSON.
                + (f", skipping a {excluded['size']:,}B signature" if excluded else "")
                + (", measuring the compression rather than the contents"
                   if entropy.get("whole_file_finding_withheld") == "compressed format" else "")
            )

    # Read with `.get` throughout. A renderer that raises on a thin report
    # turns a file the parser found hard into a run that produced nothing at
    # all, which is the opposite of what a triage tool should do with a
    # difficult sample.
    strings = report.data.get("strings")
    if strings and (strings.get("ascii_count") or strings.get("wide_count")):
        lines.append(
            f"  strings  {strings['ascii_count']:,} ascii, {strings['wide_count']:,} "
            f"wide, {strings['retained']:,} kept"
            f"{' (capped)' if strings.get('retained_truncated') else ''}")
        for key, label in (("urls", "urls"), ("ipv4", "ips"),
                           ("registry_paths", "registry"), ("mutexes", "mutexes")):
            values = strings.get(key) or []
            if values:
                shown = ", ".join(values[:3])
                more = "" if len(values) <= 3 else f", +{len(values) - 3}"
                lines.append(f"  {label:8} {shown}{more}")

    pe = report.data.get("pe")
    if pe and pe.get("pe_type"):
        lines.append(
            f"  pe       {pe['pe_type']} {pe.get('machine_label', '?')} "
            f"{pe.get('subsystem_label', '?')}, {len(pe.get('sections') or [])} "
            f"section(s), built {pe.get('timestamp_iso') or 'unknown'}")
        if pe.get("imphash"):
            lines.append(
                f"  imphash  {pe['imphash']} ({pe['import_count']} symbol(s))")
        if pe.get("pdb_path"):
            lines.append(f"  pdb      {pe['pdb_path']}")
        overlay = pe.get("overlay")
        if overlay:
            lines.append(
                f"  overlay  {overlay['size']:,} bytes at offset {overlay['offset']:,}")
        certificate = pe.get("certificate") or {}
        if certificate.get("present"):
            named = ", ".join(certificate.get("common_names") or []) or "no name found"
            lines.append(f"  signed   {named} (not validated)" if certificate.get("signature_bytes")
                         else "  signed   no: a signature is announced, and what is there is not one")

    elf = report.data.get("elf")
    if elf and elf.get("elf_class"):
        lines.append(
            f"  elf      {elf['elf_class']} {elf.get('machine_label', '?')} "
            f"{elf.get('type_label', '?')}, {len(elf.get('segments') or [])} "
            f"segment(s), {len(elf.get('sections') or [])} section(s)")
        if elf.get("interpreter"):
            lines.append(f"  interp   {elf['interpreter']}")
        if elf.get("needed"):
            shown = ", ".join(elf["needed"][:6])
            more = "" if len(elf["needed"]) <= 6 else ", ..."
            lines.append(f"  needs    {shown}{more}")
        for key in ("runpath", "rpath"):
            if elf.get(key):
                lines.append(f"  {key:8} {elf[key]}")
        trailing = elf.get("trailing")
        if trailing:
            lines.append(
                f"  trailing {trailing['size']:,} bytes at offset {trailing['offset']:,}")

    yara = report.data.get("yara")
    if yara and yara.get("match_count"):
        shown = ", ".join(m["rule"] for m in yara.get("matches", [])[:5])
        more = "" if len(yara.get("matches", [])) <= 5 else ", ..."
        lines.append(f"  yara     {yara['match_count']} match(es): {shown}{more}")

    if report.findings:
        lines.append("")
        # The file's own worst, not `report.severity`: that one includes
        # everything inside the container, and printing it above a list of
        # this file's findings would label them with a score none of them has.
        lines.append(f"  findings ({max_severity(report.findings)} max):")
        for f in report.findings:
            lines.append(f"   {SEVERITY_MARK[f['severity']]} [{f['key']}] {f['detail']}")
    else:
        lines.append("")
        lines.append("  no findings")

    lines.extend(render_children(report))

    # `report.errors` is analysis that did not run at all. `parse_errors` and
    # `warnings` are analysis that ran and came back thinner than it looks:
    # one directory of a PE that could not be followed, or a structure the
    # parser had to guess at. Both mean the same thing to an analyst reading
    # an absence, so both are printed rather than left in the JSON.
    # Two blocks rather than one, because they are two different facts and a
    # single heading that changed wording depending on which was present made
    # the more serious one disappear into the other whenever both occurred.
    thin = report.thin()

    for heading, entries in (("errors", report.errors), ("incomplete", thin)):
        if not entries:
            continue
        lines.append("")
        lines.append(f"  {heading}:")
        for name, err in entries.items():
            lines.append(f"    {name}: {err}")

    return "\n".join(lines)


def render_children(report: Report, depth: int = 1, limit: int = 24,
                    already: frozenset[str] = frozenset()) -> list[str]:
    """What was inside, one line per member.

    A container scan that analysed thirty files and printed only the
    container's own findings is a report thinner than the work behind it,
    which is the failure this project guards against everywhere else. It took
    a real installer to notice: `scan` recursed into a DOCX inside a ZIP,
    reached twenty-eight parts, and said nothing about any of them.

    One line each rather than a full report each, because thirty full reports
    is not a summary; `--json` carries everything.
    """
    if not report.children:
        return []

    # A member is incomplete relative to the run, not absolutely. One missing
    # optional parser marked all twenty-nine members of an ordinary DOCX,
    # which is a marker that fires on everything and therefore marks nothing:
    # the container's errors block already said it once, which is where a
    # reader looks for a fact about the whole scan.
    already = already | frozenset(report.errors)

    out = []
    if depth == 1:
        worst = max_severity([{"severity": c.severity} for c in report.children])
        out.append("")
        out.append(f"  inside ({_tree_size(report)} file(s), worst {worst}):")

    pad = "    " + "  " * (depth - 1)
    for child in report.children[:limit]:
        keys = sorted({f["key"] for f in child.findings})
        shown = ", ".join(keys[:3]) + (", ..." if len(keys) > 3 else "")
        inside = child.path.split("!/", 1)[-1]
        # The name column narrows as the indent widens, so the size column
        # stays put however deep the nesting goes.
        width = max(20, 44 - 2 * (depth - 1))
        out.append(
            f"{pad}{SEVERITY_MARK[child.severity]} "
            f"{inside:<{width}.{width}} {child.size_bytes:>10,}B"
            f"{'  ' + shown if shown else ''}"
            # A member whose own analysis came back short says so here, since
            # the errors block below belongs to the container alone.
            f"{'  (incomplete)' if set(child.errors) - already else ''}")
        out.extend(render_children(child, depth + 1, limit, already))

    hidden = len(report.children) - limit
    if hidden > 0:
        out.append(f"{pad}   +{hidden} more, in --json")
    return out


def _tree_size(report: Report) -> int:
    return len(report.children) + sum(_tree_size(c) for c in report.children)


# Commands

def cmd_scan(args: argparse.Namespace) -> int:
    # Recursion turns one warning into one per member: a missing optional
    # parser logged four hundred identical lines on a four-hundred-file
    # installer, each naming a staging path. The report says what could not
    # run, in the errors block, which is where it belongs; `-v` restores the
    # individual lines.
    if not args.verbose:
        logging.getLogger(__package__).setLevel(logging.ERROR)

    vouched_for: set[str] | None = None
    if args.known_good:
        try:
            vouched_for = known.load(args.known_good)
        except (OSError, ValueError, json.JSONDecodeError) as problem:
            print(f"{APP_NAME}: {problem}", file=sys.stderr)
            return EXIT_USAGE

    config = {**DEFAULT_CONFIG, "archive_passwords": args.password} if args.password else None
    target = args.target
    if target.is_file():
        report = parallel.attempt(target, config)
        if isinstance(report, OSError):
            raise report
        reports = [report]
    elif target.is_dir():
        reports = analyse_directory(target, recursive=args.recursive, config=config,
                                    jobs=parallel.jobs_from(args.jobs))
    else:
        print(f"{APP_NAME}: no such file or directory: {target}", file=sys.stderr)
        return EXIT_USAGE

    if not reports:
        print(f"{APP_NAME}: no files found in {target}", file=sys.stderr)
        return EXIT_CLEAN

    # Before anything is rendered or written, so every output agrees.
    if vouched_for is not None:
        for report in reports:
            known.mark(report, vouched_for)

    if not args.quiet:
        for report in reports:
            print(render_human(report))
            print()

    # Always a JSON array, one object per file, whatever the file count.
    # v0.1.0 wrote a bare object for a single file, so a consumer had to
    # branch on the shape of its own input.
    if args.json:
        args.json.write_text(
            json.dumps([r.to_dict() for r in reports], indent=2), encoding="utf-8")

    if args.html:
        args.html.write_text(html_report.render(reports, VERSION), encoding="utf-8")

    if args.json_lines:
        with args.json_lines.open("w", encoding="utf-8") as fh:
            for report in reports:
                fh.write(report.to_json(indent=None) + "\n")

    # JSON Lines rather than an array, because a directory scan produces one
    # envelope per file and the consumer is a pipeline rather than a person.
    # This is the one output that is safe to hand to somebody else: it carries
    # no path, no filename and no extraction data, so it does not leak the
    # directory layout and username that every other output here does.
    if args.envelope:
        with args.envelope.open("w", encoding="utf-8") as fh:
            for report in reports:
                for envelope in envelopes_for(report):
                    fh.write(json.dumps(envelope) + "\n")

    if any(at_gate(report, GATE_SEVERITY) for report in reports):
        return EXIT_FINDINGS
    # After the findings: something found is found, however short the scan.
    # But nothing found by a scan this computer cut short is not a clean
    # file, and until v0.7.36 a full disk made it exit as one.
    short = sum(report.is_unfinished and not (report.data.get("known_good") or {}).get("matched")
                for report in reports)
    if short:
        print(f"{APP_NAME}: {short} file(s) could not be analysed in full on this computer; "
              "the report says what was cut short and why", file=sys.stderr)
        return EXIT_UNFINISHED
    return EXIT_CLEAN


def cmd_corpus(args: argparse.Namespace) -> int:
    """Measure the tool against files whose nature is already known.

    Exits non-zero only when a `--max-false-positive-rate` was supplied and
    exceeded. A corpus run is a measurement, and a measurement that fails a
    build because it came back with a number nobody asked a question about is
    a measurement people stop running.
    """
    # Checked before the scan rather than after it. A corpus run is minutes
    # long, and `--max-false-positive-rate 5` meaning five percent is the
    # mistake somebody will make.
    ceiling = args.max_false_positive_rate
    if ceiling is not None and not 0.0 <= ceiling <= 1.0:
        print(f"{APP_NAME}: --max-false-positive-rate is a fraction between "
              f"0 and 1, not {ceiling}", file=sys.stderr)
        return EXIT_USAGE

    # Checked before the scan, like the two above, because this one is a
    # mistake that produces a plausible file rather than an error: a manifest
    # of 500 sampled files looks exactly like a manifest of a 500 file corpus
    # and every later run would report thousands missing.
    if args.write_manifest and args.limit is not None:
        print(f"{APP_NAME}: --write-manifest records the whole corpus, so it "
              "cannot be combined with --limit", file=sys.stderr)
        return EXIT_USAGE

    if args.limit is not None and args.limit < 1:
        print(f"{APP_NAME}: --limit is a number of files per label, "
              f"not {args.limit}", file=sys.stderr)
        return EXIT_USAGE

    # Two ways of saying where the files are, and naming both is ambiguous
    # rather than additive: a root already carries labels, and the flags carry
    # their own.
    sources = {label: getattr(args, label) or []
               for label in corpus_module.LABELS}
    named = any(sources.values())
    if bool(args.root) == named:
        flags = " or ".join(f"--{label}" for label in corpus_module.LABELS)
        ending = ("but not both" if args.root
                  else "but this command names neither")
        print(f"{APP_NAME}: name a corpus root, or {flags} directories, "
              f"{ending}", file=sys.stderr)
        return EXIT_USAGE

    for directory in [args.root] if args.root else [
            d for paths in sources.values() for d in paths]:
        if not directory.is_dir():
            print(f"{APP_NAME}: no such directory: {directory}", file=sys.stderr)
            return EXIT_USAGE

    # A corpus run reaches thousands of files, and a parser that fails on a
    # third of them would print a third of them to stderr and bury the report
    # that is the point of the command. The count is kept either way, in
    # `result.incomplete`, which is the number that matters; -v restores the
    # individual lines when it is the individual files you want.
    if not args.verbose:
        logging.getLogger(__package__).setLevel(logging.ERROR)

    items = (corpus_module.labelled_files(args.root) if args.root
             else corpus_module.named_files(sources))
    vouched_for = None
    if args.known_good:
        try:
            vouched_for = known.load(args.known_good)
        except (OSError, ValueError, json.JSONDecodeError) as problem:
            print(f"{APP_NAME}: {problem}", file=sys.stderr)
            return EXIT_USAGE

    result = corpus_module.scan_files(items, per_file=args.per_file,
                                      limit=args.limit,
                                      extensions=args.extension,
                                      known_good=vouched_for,
                                      jobs=parallel.jobs_from(args.jobs))

    if not result.total_files and args.extension:
        # Said separately from the two messages below, because the cause is
        # different and so is the fix. The directory was not empty; the
        # selection matched nothing in it.
        print(f"{APP_NAME}: no files matching "
              f"{', '.join(result.selected_extensions)} were found",
              file=sys.stderr)
        return EXIT_USAGE

    if not result.total_files:
        if args.root:
            labels = ", ".join(corpus_module.LABELS)
            print(f"{APP_NAME}: no labelled files under {args.root} "
                  f"(expected subdirectories named: {labels})", file=sys.stderr)
        else:
            print(f"{APP_NAME}: the directories you named hold no files",
                  file=sys.stderr)
        return EXIT_USAGE

    # Before the report, because it changes how the report should be read.
    if args.manifest:
        try:
            expected = corpus_module.read_manifest(args.manifest)
        except (OSError, ValueError, json.JSONDecodeError) as problem:
            print(f"{APP_NAME}: {problem}", file=sys.stderr)
            return EXIT_USAGE
        result.manifest = corpus_module.compare_manifest(result, expected)

    if not args.quiet:
        print(corpus_module.render(result))
        if args.counterfactual:
            print()
            print(corpus_module.render_counterfactual(result))

    if args.write_manifest:
        corpus_module.write_manifest(result, args.write_manifest)

    if args.json:
        args.json.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")

    # A threshold the caller stated. Checked against the benign set only, so
    # pointing this at a corpus with no benign files is a usage error rather
    # than a silent pass.
    if ceiling is None:
        return EXIT_CLEAN

    measured = result.false_positive_rate()
    if measured is None:
        print(f"{APP_NAME}: --max-false-positive-rate needs benign files, "
              f"and this corpus has none", file=sys.stderr)
        return EXIT_USAGE
    if measured > ceiling:
        print(f"{APP_NAME}: false positive rate {measured:.2%} exceeds the "
              f"{ceiling:.2%} allowed", file=sys.stderr)
        return EXIT_FINDINGS
    return EXIT_CLEAN


def cmd_diff(args: argparse.Namespace) -> int:
    """Two corpus runs compared by content, for a person or for CI."""
    from . import diff as diff_module
    try:
        old = diff_module.load(args.old)
        new = diff_module.load(args.new)
    except diff_module.DiffInputError as exc:
        print(f"{APP_NAME}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    result = diff_module.compare(old, new)
    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(diff_module.render(result, show=args.show))
    if args.fail_on_new_flags and (result["newly_gated"] or result["added"]["gated"]):
        # A file the gate now holds that it did not, counted by content:
        # one that changed and is newly held, or one that is new and held.
        return EXIT_FINDINGS
    return EXIT_CLEAN


def cmd_samples(args: argparse.Namespace) -> int:
    written = write_samples(args.directory)
    print(f"wrote {len(written)} synthetic sample(s) to {args.directory}")
    for path in written:
        print(f"  {path.name}")
    return EXIT_CLEAN


# Entry point

_JOBS_HELP = ("analyse N files at once, each in a process of its own; 0 is half of the "
              "processors. The results are the same, in the same order (default 1)")


def _jobs(text: str) -> int:
    number = int(text)
    if number < 0:
        raise argparse.ArgumentTypeError(f"a number of files, not {text}")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description="Static triage for suspicious files. Never executes samples.",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="analyse a file or directory")
    scan.add_argument("target", type=Path)
    scan.add_argument("-r", "--recursive", action="store_true")
    scan.add_argument("--json", type=Path, help="write a JSON array of reports here")
    scan.add_argument("--json-lines", type=Path, help="write one JSON object per file")
    scan.add_argument("--html", type=Path, metavar="PATH",
                      help="write a report to open in a browser: one self-contained "
                           "page, nothing fetched, no paths in it")
    scan.add_argument("--envelope", type=Path, metavar="PATH",
                      help="write findings envelopes here, one JSON object per "
                           "file. Carries findings and what could not be run, "
                           "never extraction output and never the path")
    scan.add_argument("--known-good", type=Path, metavar="PATH",
                      help="a file of SHA-256 hashes, one per line, naming files that should not fail a build. They are still analysed in full and every finding is still reported; what changes is the gate. A corpus manifest is accepted too")
    scan.add_argument("--password", action="append", default=[], metavar="WORD",
                      help="a password to try on encrypted archives and documents. May be "
                           "given more than once. Those that come with a file, in the message "
                           "it is attached to for one, are tried without this. It is in no report")
    scan.add_argument("-j", "--jobs", type=_jobs, default=1, metavar="N", help=_JOBS_HELP)
    scan.add_argument("-q", "--quiet", action="store_true", help="suppress human output")
    scan.add_argument("-v", "--verbose", action="store_true")
    scan.set_defaults(func=cmd_scan)

    corpus = sub.add_parser(
        "corpus",
        help="measure findings against a labelled corpus",
        description="Run maltriage over a corpus root holding directories "
                    "named for what is in them (benign, malicious) and report "
                    "how often each finding key fires on each. A corpus of "
                    "benign files alone is enough for false positive rates.")
    corpus.add_argument("root", type=Path, nargs="?",
                        help="a corpus root holding benign/ and malicious/ "
                             "directories")
    for label in corpus_module.LABELS:
        corpus.add_argument(f"--{label}", type=Path, action="append",
                            metavar="DIR",
                            help=f"a directory of {label} files, labelled "
                                 f"as given rather than by its name. Repeatable, "
                                 f"and the alternative to copying a corpus you "
                                 f"already have into one")
    corpus.add_argument("--limit", type=int, metavar="N",
                        help="scan at most N files of each label, chosen by a "
                             "hash of each path, so the same directory gives the "
                             "same sample and a changed one changes it only by "
                             "the files that changed. The result records what "
                             "it was sampled from")
    corpus.add_argument("--json", type=Path, metavar="PATH",
                        help="write the full result here, including the "
                             "counterfactual")
    corpus.add_argument("--counterfactual", action="store_true",
                        help="also print what raising or lowering each key "
                             "would do to the gate")
    corpus.add_argument("--per-file", action="store_true",
                        help="include one record per file in --json. Off by "
                             "default: a corpus report is kept and compared, "
                             "and a corpus directory describes somebody's "
                             "sample collection")
    corpus.add_argument("--known-good", type=Path, metavar="PATH",
                        help="a file of SHA-256 hashes, one per line, naming files that should not fail a build. They are still analysed in full and every finding is still reported; what changes is the gate. A corpus manifest is accepted too")
    corpus.add_argument("--manifest", type=Path, metavar="PATH",
                        help="compare this run against a manifest written "
                             "earlier, and report how many files it expected "
                             "and did not see. A corpus of samples is one an "
                             "antivirus removes files from, and the ones it "
                             "takes first are the ones it recognised")
    corpus.add_argument("--write-manifest", type=Path, metavar="PATH",
                        help="record the SHA-256 of every file scanned, and "
                             "nothing else. Refused with --limit: a manifest "
                             "of a sample is not a manifest of the corpus")
    corpus.add_argument("--extension", action="append", metavar="EXT",
                        help="measure only files with this extension, with or "
                             "without the dot and in any case. Repeatable. "
                             "This chooses which files to measure and never "
                             "decides what one is: a home directory can be "
                             "half one application's cache, and a sample "
                             "drawn at random from it describes the cache")
    corpus.add_argument("--max-false-positive-rate", type=float, metavar="RATE",
                        help="exit non-zero if the gate flags more than this "
                             "share of benign files, as a fraction (0.05)")
    corpus.add_argument("-j", "--jobs", type=_jobs, default=1, metavar="N", help=_JOBS_HELP)
    corpus.add_argument("-q", "--quiet", action="store_true",
                        help="suppress human output")
    corpus.add_argument("-v", "--verbose", action="store_true")
    corpus.set_defaults(func=cmd_corpus)

    diff = sub.add_parser(
        "diff", help="compare two corpus runs written with --per-file",
        description="Compare two corpus results file by file, by SHA-256: what "
                    "changed its keys or severity, what was added, what went missing.")
    diff.add_argument("old", type=Path, help="the earlier corpus --json file")
    diff.add_argument("new", type=Path, help="the later corpus --json file")
    diff.add_argument("--json", type=Path, metavar="PATH",
                      help="also write the full comparison here, every hash included")
    diff.add_argument("--show", type=int, default=20, metavar="N",
                      help="changed files to list (default 20)")
    diff.add_argument("--fail-on-new-flags", action="store_true",
                      help="exit 1 when a file is held at the gate that was not before")
    diff.set_defaults(func=cmd_diff)

    samples = sub.add_parser("samples", help="write synthetic test files")
    samples.add_argument("directory", type=Path)
    samples.set_defaults(func=cmd_samples)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if getattr(args, "verbose", False) else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    staging.end_cleanly()
    try:
        if args.func in (cmd_scan, cmd_corpus):
            staging.sweep(str(DEFAULT_CONFIG.get("archive_staging_dir") or "") or None)
        return args.func(args)
    except KeyboardInterrupt:
        print(f"{APP_NAME}: stopped before it was finished", file=sys.stderr)
        return EXIT_UNFINISHED
    except OSError as exc:
        # Unreadable file, permission denied, broken symlink. A triage tool
        # is pointed at hostile input by definition, so this is expected
        # rather than exceptional and should not print a traceback.
        print(f"{APP_NAME}: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
