"""
Default configuration and validated config access for maltriage.

The accessors here are the only supported way to read a config value. They
validate, fall back to a stated default and never raise, so a bad config
produces a reported problem instead of a wrong answer.

v0.1.0 read config with a bare `config.get(key, default)`. That let
`hash_chunk_bytes: 0` through, which made every hash read zero bytes and
report the digest of an empty file with no error raised anywhere.

Split out of `sample_data` in v0.4. Every extractor needs these accessors and
none of them needs a PE builder, so a module named for its fixtures was the
wrong home - and the shared secret engine, which is not a fixture consumer at
all, would have had to import one to read a threshold.
"""

from .models import SEVERITIES

# Default configuration
#
# Every threshold the extraction engine uses lives here rather than being
# hard-coded, so behaviour is tunable without editing extractors.py.
#
# Signature magic is stored as hex so the config stays JSON-serialisable and
# can later be loaded from a file or an API.

DEFAULT_CONFIG = {
    "signatures": [
        [0, "4d5a", "PE/DOS executable", "pe"],
        [0, "7f454c46", "ELF executable", "elf"],
        [0, "cafebabe", "Mach-O fat binary", "macho"],
        [0, "cffaedfe", "Mach-O 64-bit", "macho"],
        [0, "504b0304", "ZIP archive (or OOXML/JAR/APK)", "zip"],
        # The first part of one that was cut, and one that was to be cut and
        # turned out to fit.
        [0, "504b0708504b0304", "ZIP archive, first of several parts", "zip"],
        [0, "504b3030504b0304", "ZIP archive (or OOXML/JAR/APK)", "zip"],
        [0, "25504446", "PDF document", "pdf"],
        [0, "d0cf11e0", "OLE2 compound document", "ole"],
        [0, "526172211a07", "RAR archive", "rar"],
        [0, "1f8b", "GZIP stream", "gzip"],
        [257, "7573746172", "TAR archive", "tar"],
        [0, "377abcaf271c", "7-Zip archive", "7z"],
        [0, "fd377a585a00", "XZ stream", "xz"],
        [0, "28b52ffd", "Zstandard stream", "zstd"],
        # Three letters, so `filetype.VALIDATORS` looks at what follows.
        [0, "425a68", "BZIP2 stream", "bzip2"],
        # `MSCF` and four reserved zero bytes: a cabinet, the archive Windows
        # installs from and IExpress packages are built on.
        [0, "4d53434600000000", "Microsoft Cabinet", "cab"],
        [0, "2321", "script with shebang", "script"],
        # Formats a triage tool meets constantly and had no entry for. 25 of
        # the 29 members of one ordinary DOCX came back `unrecognised_format`,
        # and 53.1% of a System32 sample did, which is a table too thin for
        # the platform rather than a corpus full of mysteries.
        [0, "89504e470d0a1a0a", "PNG image", "png"],
        [0, "ffd8ff", "JPEG image", "jpeg"],
        [0, "474946383961", "GIF image", "gif"],
        [0, "474946383761", "GIF image", "gif"],
        [0, "424d", "BMP image", "bmp"],
        # `<?xml`, which is a magic number in every way that matters here.
        [0, "3c3f786d6c", "XML document", "xml"],
        # `{\rt`, not `{\rtf`: Word opens a document whose header is
        # `{\rtxyz`, so that is how far a lure has to match.
        [0, "7b5c7274", "RTF document", "rtf"],
        [0, "789f3e22", "TNEF, what Outlook sends as winmail.dat", "tnef"],
        [0, "4163746976654d696d65", "ActiveMime, a document in a saved page", "activemime"],
        [0, "edabeedb", "RPM package", "rpm"],
        # A shortcut's header size and class identifier, which every one
        # starts with and nothing else does.
        [0, "4c0000000114020000000000c000000000000046", "Windows shortcut", "lnk"],
        # A OneNote section's file format GUID, which every `.one` starts
        # with. The 2023 lure format: a page, a picture of a button, and an
        # embedded file under the picture.
        [0, "e4525c7b8cd8a74daeb15378d02996d3", "OneNote section", "onenote"],
        # Disk images. Last, so a polyglot cannot hide a PE behind "CD001"
        # at 32 KiB: the first match wins, and the PE's comes first. An ISO's
        # mark is past the first 4 KiB, so the pipeline reads as far as the
        # furthest signature here, whatever `header_bytes` says.
        [0, "636f6e6563746978", "VHD disk image", "vhd"],
        [0, "7668647866696c65", "VHDX disk image", "vhdx"],
        [3, "4e54465320202020", "NTFS volume", "ntfs"],
        [3, "4558464154202020", "exFAT volume", "exfat"],
        [32769, "4344303031", "ISO 9660 disk image", "iso"],
        [32769, "4245413031", "UDF disk image", "udf"],
        [54, "46415431", "FAT disk image", "fat"],
        [82, "4641543332", "FAT32 disk image", "fat"],
        # A copy of a disk with its partitions: a GPT, or the two bytes at the
        # end of a first sector, for which `filetype.VALIDATORS` looks at the
        # table in front of them.
        [512, "4546492050415254", "disk image with a GPT", "disk"],
        [510, "55aa", "disk image with partitions", "disk"],
        # Compiled HTML help: `ITSF` and version 3. LZX-compressed content in
        # a plain directory, and a delivery format of its own (hh.exe runs
        # the scripts in it). Opened since v0.7.16, by `chm.py`.
        [0, "4954534603000000", "Compiled HTML help", "chm"],
        # An icon. Four bytes of magic, so `filetype.VALIDATORS` checks the
        # directory against the file before this counts. Last, so it can
        # never shadow anything stronger.
        [0, "00000100", "Windows icon", "ico"],
    ],
    "executable_families": ["pe", "elf", "macho"],

    # Formats whose bytes are the output of a compressor. Whole-file entropy
    # on one of these measures the codec rather than the sample: deflate
    # output is incompressible by construction, so a PNG and a ZIP both score
    # about 8.0 whatever they carry, and `high_file_entropy` on one says only
    # that it was compressed, which its own magic number already said.
    #
    # TAR is absent on purpose: it is not compressed, and its entropy still
    # describes its contents. So is a packed PE, which is the case the finding
    # exists for.
    #
    # The windowed findings are unaffected. A hot region inside an otherwise
    # quiet file still means something here: it is how an appended payload
    # shows up in a PNG.
    #
    # PDF was added in v0.5.7 on measurement rather than on principle. It is
    # not uniformly compressed the way a GZIP stream is: it is a text skeleton
    # around compressed object streams. But over 113 real PDFs the whole-file
    # ratio had a median of 0.996 of what random data of that length reaches,
    # and `high_file_entropy` fired on 94.7% of them. A finding that fires on
    # nineteen files in twenty of a format says something about the format.
    "compressed_families": ["zip", "gzip", "png", "jpeg", "gif", "pdf", "chm", "ico", "cab",
                            "7z", "xz", "bzip2", "zstd", "rar"],
    # Containers stored, not compressed, whose members are unpacked and
    # analysed as children. A hot window in one is a member's, and is that
    # member's finding; at the container it is `low`. Added in v0.7.5 with
    # disk images, whose members are usually compressed installers. ZIP and
    # gzip since v0.7.19: a ZIP is compressed members around stored ones (an
    # Office document stores its XML and deflates the rest), so a hot window
    # at the container was a member's, said again at `medium`.
    "member_analysed_families": ["tar", "iso", "fat", "udf", "ntfs", "exfat", "vhd", "vhdx",
                                 "disk", "onenote", "chm", "mail", "tnef", "activemime", "zip", "gzip", "cab", "7z", "xz", "bzip2", "zstd", "rar"],
    # Files searched for a whole program inside them, as it is or XOR-ed
    # (v0.7.32). Programs only: that is what was measured.
    "embedded_program_families": ["pe", "elf", "macho"],
    # Copies of the DOS stub sentence looked at per file, and programs listed.
    "embedded_max_candidates": 65536,
    "embedded_max_listed": 64,
    # Bytes a base64 run has to decode to before it is judged (v0.7.34).
    # Never less than 4096, the smallest the search is sure to land in.
    "base64_min_decoded_bytes": 4096,
    # Text of any kind, read for the files written in it (v0.7.37). A shortcut
    # is not text, and can have some after it.
    "written_families": ["unknown", "script", "xml", "lnk", "mail"],
    "written_max_bytes": 33554432,
    # Mail and saved pages longer than this are read as far as this.
    "mail_max_bytes": 134217728,
    # Extensions whose name promises the file may carry macros. The point of
    # the list is the disagreement: a `.docx` holding a compiled VBA project
    # is a document whose name says it cannot run code and whose content says
    # it can. In config rather than in code so it can grow without a release,
    # and because an organisation that has decided `.doc` is macro-capable in
    # its environment is not wrong.
    "macro_capable_extensions": [".docm", ".dotm", ".xlsm", ".xltm", ".xlam",
                                 ".pptm", ".potm", ".ppsm", ".ppam"],
    "document_extensions": [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt",
                            ".jpg", ".png", ".rtf"],
    # Read sizing. The pipeline opens the file once and drives every
    # extractor from that handle, so these bound peak memory for the whole
    # run regardless of how large the sample is.
    "header_bytes": 4096,
    "read_chunk_bytes": 1048576,

    # Ceiling for the random-access phase. A parser handed a hostile file is
    # the one place in this tool where work is not bounded by the read sizes
    # above, so a sample larger than this is declined and the refusal is
    # recorded. 512 MiB is far above any plausible triage subject.
    "max_parse_bytes": 536870912,
    # Programs are padded with zeros to hundreds of megabytes to be let
    # through by tools with a limit like the one above. What the PE and ELF
    # parsers read is bounded by their own settings, not by the size of the
    # file, so theirs is the most a PE can be.
    "pe_max_parse_bytes": 4294967296,
    "elf_max_parse_bytes": 4294967296,

    # Entropy is scored as a ratio of what uniformly random data of the same
    # length actually reaches, not as an absolute bits-per-byte figure. See
    # `expected_random_entropy` in extractors.py for why.
    #
    # 0.90 and 0.94 reproduce the v0.1.0 absolute thresholds of 7.2 and 7.5
    # at the default 8192-byte window, and unlike them they stay meaningful
    # when the window has to shrink for a small file.
    "entropy_window_bytes": 8192,
    "entropy_min_window_bytes": 256,
    "entropy_target_windows": 8,
    "entropy_file_ratio": 0.90,
    "entropy_window_ratio": 0.94,
    # How `entropy_hotspot` is scored in a PE. "location": medium when a hot
    # window is outside the program's standard sections (the overlay, the
    # headers, a section no toolchain names), low when every one is inside
    # them. "medium" is the rule before v0.7.14, "low" holds it low in every
    # PE. Measured in v0.7.13: on 2,000 Program Files binaries 19.0% held,
    # 4.5% at "low"; on packed controls, every UPX copy is held without this
    # finding, and "location" misses a random block placed in `.rdata`.
    "entropy_hotspot_pe_mode": "location",
    # How `entropy_hotspot` is scored in binary data of no recognised format.
    # "low" since v0.7.18: such a file entirely of random bytes was always
    # `high_file_entropy` at low, and the same file with a quiet header was
    # `medium`; on Program Files the second shape was audio, instrument
    # presets and resource packs. "medium" is the earlier rule. A file whose
    # first bytes read as text keeps `medium` either way.
    "entropy_hotspot_unknown_mode": "low",

    # PE parsing.
    #
    # The first two are hostile-input ceilings rather than tuning knobs.
    # pefile's own defaults (8192 exports, 120 repeats) are generous enough
    # that a crafted export table keeps it busy on a file that is not large,
    # and a parser that hangs is the gap `max_parse_bytes` does not close.
    "pe_max_symbol_exports": 4096,
    "pe_max_repeated_symbol": 64,
    "pe_max_tls_callbacks": 64,
    "pe_max_debug_entries": 32,
    "pe_max_certificate_bytes": 1048576,

    # A CodeView record's PdbFileName is whatever is left after a fixed-size
    # prefix, and its length comes from a field in the file. Uncapped, a
    # one-DWORD edit turns a build path into a copy of the whole sample.
    "pe_max_pdb_bytes": 1024,

    # Entropy over a section or an overlay is computed from the mapping in
    # bounded pieces, but a 400 MB overlay would still cost a full read to
    # score. Above this, the first slice is scored and the figure is marked
    # `entropy_sampled`, so a partial answer never passes as a whole one.
    "pe_region_entropy_bytes": 16777216,

    # And a budget shared across the whole section table, because the cap
    # above is per region while the number of regions is a field in the file.
    # A section table under 100 KB can otherwise ask for a cap's worth of
    # work a thousand times over.
    "pe_entropy_budget_bytes": 67108864,

    # Longest symbol list any single directory contributes to the report.
    # imphash is computed over everything pefile parsed, not over this slice.
    "pe_max_listed_symbols": 256,

    # Section entropy is scored against random data of the same length, the
    # same way file entropy is, so one threshold works for a 512-byte section
    # and a 4 MB one.
    "pe_section_entropy_ratio": 0.94,

    # Virtual size as a percentage of raw size, above which a section is
    # reserving more memory than the file fills: the room an unpacker needs.
    "pe_virtual_size_percent": 200,

    "pe_few_imports": 6,
    "pe_large_overlay_bytes": 1048576,
    # Random-looking bytes appended after the last section, not accounted for
    # by an installer's or archive's own structure, from which
    # `unexplained_overlay` is reported.
    "pe_unexplained_overlay_bytes": 65536,
    # Bytes of a section on disk past what the loader maps (its virtual size,
    # rounded up to a page), from which a section is named for carrying them.
    # Fewer is the padding a linker leaves to reach the file alignment.
    "pe_unmapped_section_bytes": 4096,
    # Bytes in the certificate table after the signature's own end, from
    # which `data_after_signature` is medium. A download tag some installers
    # write there is a few hundred bytes; below this it is low.
    "pe_after_signature_bytes": 16384,

    # 1993-01-01. Earlier than any genuine PE compile timestamp, so anything
    # below it was stripped or forged rather than merely old.
    "pe_min_timestamp": 725846400,

    # Strings.
    #
    # Six is the conventional floor and it matters: at five, printable runs
    # occur often enough in random data to bury the report in noise.
    "strings_min_length": 6,

    # One string, and the number kept across both ASCII and UTF-16 together.
    # The product is the worst case this extractor can hold - 2 MiB - which
    # is the same order as one read chunk rather than a multiple of it. The
    # counts keep rising after the retained list is full, so the report still
    # says how many there were, and `parse_errors` says the indicator lists
    # were derived from a subset.
    "strings_max_length": 1024,
    "strings_max_retained": 2048,

    "strings_max_iocs": 128,

    # Indicators that are boilerplate rather than destinations.
    #
    # Measured over 1,200 ordinary Linux files: 42% carried a URL, and 50.5%
    # of the 1,158 mentions were licence, standards or translation text.
    # `www.gnu.org` and `gnu.org` alone were 34.7%. On Windows the same shape
    # appears as XML namespaces: twenty of the twenty-nine parts of one
    # ordinary DOCX reported a URL, every one of them a schema declaration.
    #
    # A namespace is an identifier, and a licence link is a legal notice.
    # Neither is somewhere anything connects, and an indicator list half full
    # of them is a worse list.
    #
    # Matched against the URL with its scheme removed, lowercased, as a
    # prefix. Entries for general-purpose organisations are qualified by path:
    # excluding the whole of `apache.org` would hide a real download, while
    # excluding `www.apache.org/licenses/` hides a licence. Deliberately
    # absent: github.com, raw.githubusercontent.com and the paste sites, which
    # host boilerplate and payloads in equal measure.
    "ioc_boilerplate_urls": [
        "gnu.org/", "www.gnu.org/", "ftp.gnu.org/", "fsf.org/", "www.fsf.org/",
        "translationproject.org/", "www.w3.org/", "www.unicode.org/",
        "oasis-open.org/", "docs.oasis-open.org/",
        "schemas.openxmlformats.org/", "schemas.microsoft.com/",
        "purl.org/", "www.iso.org/",
        "creativecommons.org/licenses/", "opensource.org/licenses/",
        "www.apache.org/licenses/", "apache.org/licenses/",
        "mozilla.org/mpl/", "www.mozilla.org/mpl/",
        "www.debian.org/doc/", "www.rfc-editor.org/", "www.ietf.org/",
    ],

    # Dotted quads that are object identifiers rather than addresses.
    #
    # Measured over the same corpus: of 98 distinct dotted quads, 66 survived
    # the structural check and 43 of those were ASN.1 arcs - `2.5.29.15` is
    # the X.509 key-usage extension, `1.3.6.1` the IANA root. Certificate code
    # is full of them, and a tool that parses certificates will meet it often.
    #
    # Prefixes rather than a shape rule, on purpose. "first octet under 3 and
    # second under 40" describes an OID arc and also describes `1.1.1.1` and
    # `1.0.0.1`, which are real resolvers and turn up in real configuration.
    # The cost of this list is the reverse: an address genuinely inside
    # 1.2/1.3/2.5/2.16 is set aside. It is set aside rather than dropped -
    # `report.data` keeps every value either way, and only the finding counts
    # the remainder.
    "ioc_oid_prefixes": ["0.", "1.2.", "1.3.", "2.5.", "2.16."],

    # Whether the report carries the strings themselves as well as the
    # indicators drawn from them. Off: it is a dump rather than a finding,
    # and a report is stored, piped and shared.
    "strings_include_text": False,

    # Registry locations that survive a reboot, matched case-insensitively as
    # substrings. In config rather than in code so the list can grow without
    # a release.
    "strings_run_keys": [
        "currentversion\\run", "currentversion\\runonce",
        "currentversion\\policies\\explorer\\run", "winlogon",
        "\\services\\", "image file execution options",
        "currentversion\\explorer\\shell folders",
    ],

    # API name matching. The vocabulary itself is in `apis.py` rather than
    # here: it is several hundred names with their capability grouping and
    # their severities, and a config file is a place for the two numbers below
    # rather than for a taxonomy.
    #
    # How many distinct names a capability needs before it is worth a finding.
    # Two, because one is not a pattern: every name in the registry is called
    # by legitimate software, and a lone `GetTickCount` is a timer. Below the
    # threshold nothing is lost - the names are in `report.data` either way,
    # which is the difference between an observation and a finding.
    "api_min_names_per_capability": 2,

    # How long a string may be before it is matched whole rather than taken
    # apart into tokens. A symbol reference is short: bare, stdcall-decorated
    # or inside a mangled C++ signature. A run longer than this that mentions
    # an API name is prose, and reporting the manual as an injector teaches
    # nobody anything. Also the cost bound - this is the expensive path on a
    # sample with millions of strings.
    "api_max_token_scan_bytes": 128,

    # Archive recursion.
    #
    # Every number here is a ceiling on hostile input rather than a tuning
    # knob, and all but the first are shared by the whole recursion rather
    # than applied per archive: a thousand archives of a thousand small
    # entries is the same attack as one enormous member, and a per-container
    # limit does not see it.
    "archive_recursion": True,

    # How deep the walk goes. It was three until v0.7.42, and a mailed zip with
    # a disk image, an MSI in that and its cabinet is four before the program.
    # Six is still far short of what a nesting bomb requires, and what is spent
    # on the way is one budget for all of it.
    "archive_max_depth": 6,

    # Members unpacked across the whole tree, and bytes written across it.
    # 256 MiB is the budget a scan may spend on a container; a member larger
    # than 64 MiB is staged up to that point and reported as truncated rather
    # than skipped, because the first 64 MiB of a large file still identifies
    # it.
    "archive_max_entries": 1000,
    # Entries looked at, of any kind: directories, encrypted members and tar
    # links included. `archive_max_entries` counts only what is unpacked, and
    # an archive made of nothing but the other kinds walked straight past it.
    "archive_max_listed_entries": 10000,
    # The largest ZIP central directory this tool will open. `zipfile` parses
    # every entry in it during construction, before any limit here applies,
    # and that cost 114 MB for a 17 MB file of empty entries. Read from the
    # archive's own end record first, so an oversized one is refused unopened.
    "archive_max_directory_bytes": 4194304,
    "archive_max_total_bytes": 268435456,

    # OLE2 compound files. Directory entries read, and streams listed in the
    # report. Both are counts the file supplies through its own chains, so
    # both are capped here; the sector walk itself is bounded by the file's
    # size, not by configuration.
    "ole_max_directory_entries": 8192,
    "ole_max_listed_streams": 256,
    # VBA source is decompressed, and a compressed chunk can grow from three
    # bytes to 4096. So the output is capped per module and per project, and
    # a stream is not read at all past `vba_max_stream_bytes`.
    "vba_max_stream_bytes": 16777216,
    "vba_max_module_bytes": 4194304,
    "vba_max_source_bytes": 16777216,
    "vba_max_modules": 256,
    # Word 97-2003 text, read through the piece table to find fields in it.
    "doc_max_stream_bytes": 67108864,
    "doc_max_text_chars": 16777216,
    "doc_max_pieces": 65536,
    # PowerPoint keeps its VBA project and embedded objects as compressed
    # compound files inside one stream.
    "ppt_max_objects": 64,
    "ppt_max_object_bytes": 16777216,
    "ppt_max_total_bytes": 67108864,
    # Text nothing else identified is read as a script up to this many
    # bytes. A dropper is short; a longer file says what was not read.
    "script_max_bytes": 1048576,
    # A shortcut is a few kilobytes. Past this, only the size is counted.
    "lnk_max_bytes": 1048576,
    # An RTF is read whole to find its objects, up to this; and the objects'
    # decoded data, all together, up to the second.
    "rtf_max_bytes": 67108864,
    "rtf_max_object_bytes": 67108864,
    # A OneNote section is read whole to find its embedded files, up to this.
    "onenote_max_bytes": 268435456,
    # A help file is read whole up to the first, and its compressed section
    # decompressed up to the second. Help files are megabytes; the LZX
    # decoder is pure Python, and this is what bounds its time.
    "chm_max_bytes": 67108864,
    "chm_max_decompressed_bytes": 67108864,
    # A cabinet folder is decompressed whole before its files are cut from
    # it, up to this many bytes; files past it are analysed as far as it.
    "cab_max_decompressed_bytes": 67108864,
    # An image is walked to where its own structure ends, up to this size,
    # so the entropy pass can tell the image's compressed data from bytes
    # appended after it. Larger images are scored as before.
    "image_max_walk_bytes": 67108864,
    # A PDF is read to find its streams up to this size.
    "pdf_max_walk_bytes": 67108864,
    "archive_max_member_bytes": 67108864,

    # Wall-clock seconds for the recursion. The known gap `architecture.md`
    # records is a parser that hangs rather than raises; this closes the half
    # of it that nesting creates, by checking a deadline between members. A
    # single call into zlib that never returns is still unbounded, and that is
    # said out loud rather than implied.
    "archive_max_seconds": 60,
    # Seconds of those that may go into trying the passwords that came with a
    # file, and passwords to try before any of them (`--password`).
    "archive_password_seconds": 20,
    "archive_passwords": [],

    # What counts as a decompression bomb. The ratio is measured from bytes
    # actually written over bytes the container occupies, never from the sizes
    # the archive declares - the declared size is the number a bomb lies
    # about. Below the floor the ratio is not judged at all: a 4 KB text file
    # compressing 500:1 is a text file.
    "archive_ratio_floor_bytes": 1048576,
    # An integer, and deliberately not passed through `config_ratio`: that
    # accessor is bounded at 2.0 because it exists for entropy, where a ratio
    # above 1.0 is already a statistical artefact. An expansion ratio is a
    # different kind of number living in a different range, and borrowing the
    # accessor would have silently clamped 200 to 2.
    "archive_max_ratio": 200,

    # Where members are unpacked. Empty means the system temporary directory,
    # which is the right default and an expensive one on Windows: an endpoint
    # scanner inspects every executable-shaped file written there, and the
    # test suite's archive cases took this project's suite from 37 seconds to
    # 216 on one machine while costing 0.86 seconds on another. The same cost
    # lands on a real scan of a large installer.
    #
    # Pointing it somewhere already understood by the machine's own policy is
    # a choice an operator can make with their eyes open. It is not an
    # antivirus exclusion, and this project's position on those has not
    # changed: see README.md, "Testing".
    "archive_staging_dir": "",

    # Secret engine. The vocabulary of known formats lives in `secrets.py`
    # for the reason the API names do: a config file is a place for numbers,
    # not for a taxonomy.
    #
    # How long a token must be before entropy alone can nominate it, and how
    # close to random it has to score. The ratio is against what a token of
    # that length drawn from that alphabet actually reaches, so one threshold
    # is correct for a 32-character token and a 64-character one.
    #
    # Thirty-two rather than twenty-four, measured: three quarters of the
    # false positives over 1610 Linux binaries were tokens of 24 to 27
    # characters, and they were symbol names. A credential shorter than this
    # with no known format to identify it is a weak candidate anyway.
    "secrets_min_entropy_length": 32,
    "secrets_entropy_ratio": 0.95,

    # The one accumulator in the strings extractor whose size a sample
    # controls. The API name set is bounded by a vocabulary; this is bounded
    # only by this number, and the count says when it bit.
    "secrets_max_candidates": 32,

    # YARA. Rules are text and the bundled set ships with the project, so
    # `yara_rule_paths` adds to it rather than replacing it.
    "yara_rule_paths": [],

    # yara takes a timeout and raises on it, which makes this the one
    # extractor that closes the hang gap for itself. Ten seconds is far above
    # any sane rule set against a triage-sized sample.
    "yara_timeout_seconds": 10,

    "yara_max_matches": 64,
    "yara_max_rules_reported": 64,

    # Fast matching records the first occurrence of each string rather than
    # every one. The difference is not cosmetic: a four-byte string against a
    # crafted sample produces libyara's cap of a million match objects, which
    # cost 220 MB on a 4 MB file, and that is bounded memory lost to a rule
    # somebody wrote carelessly. Under fast matching `count` is 1 rather than
    # a total, and `fast_matching` in the report says which figure it is.
    "yara_fast_matching": True,

    # A ceiling on what is handed to yara at all, lower than `max_parse_bytes`
    # and there for a different reason: fast matching bounds the common case,
    # but libyara ignores it for any string whose condition reads that
    # string's count, offset or length, and a rule using the console module
    # can allocate until the deadline fires. Neither cost is bounded by
    # anything the extractor controls, so it bounds the input instead.
    "yara_max_scan_bytes": 67108864,

    # An `include` is resolved relative to the rule file and is confined to
    # nothing, so `include "/etc/passwd"` is opened, parsed, and quoted back
    # in the syntax error. Turn this on only for a rule set you wrote.
    "yara_allow_includes": False,

    # What a rule scores when it declares no severity of its own. Deliberately
    # the quietest level: a rule that forgot to say how much it matters should
    # not be able to fail somebody's build by forgetting.
    "yara_default_severity": "info",

    # ELF parsing. No optional dependency: the format is fixed-layout and
    # `struct` reads it, so every bound below is this module's own.
    "elf_max_segments": 256,
    "elf_max_sections": 512,
    "elf_max_dynamic_entries": 1024,
    "elf_max_listed_names": 128,
    "elf_max_string_bytes": 4096,
    "elf_max_string_table_bytes": 16777216,
    "elf_region_entropy_bytes": 16777216,
    "elf_entropy_budget_bytes": 67108864,
    "elf_section_entropy_ratio": 0.94,
    "elf_large_trailing_bytes": 1048576,

    "elf_packer_sections": [
        "upx0", "upx1", "upx2", "upx!", ".upx0", ".upx1", ".upx2",
        "packed", ".packed", ".midgetpack", ".gnu_debugdata_upx",
    ],

    # Names a mainstream toolchain emits. Prefixed families - `.debug*`,
    # `.rela*`, `.rel*`, `.note*`, `.gnu*` - are handled by prefix in the
    # extractor rather than enumerated here, because they are open sets.
    "elf_standard_sections": [
        "", ".text", ".data", ".rodata", ".bss", ".init", ".fini",
        ".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors",
        ".plt", ".plt.got", ".plt.sec", ".got", ".got.plt", ".dynamic",
        ".dynsym", ".dynstr", ".symtab", ".strtab", ".shstrtab", ".hash",
        ".interp", ".comment", ".eh_frame", ".eh_frame_hdr", ".tbss",
        ".tdata", ".jcr", ".data.rel.ro", ".sdata", ".sbss", ".tm_clone_table",
        ".stab", ".stabstr", ".ARM.exidx", ".ARM.attributes", ".riscv.attributes",
        ".gcc_except_table", ".stapsdt.base", ".probes", ".qtversion",
        ".PyRuntime", "SYSTEMD_STATIC_DESTRUCT",
        # Go emits its own runtime sections and they are not a signal.
        ".gopclntab", ".gosymtab", ".noptrdata", ".noptrbss", ".typelink",
        ".itablink", ".gcdata", ".gcbss", ".zdebug_info",
    ],

    # `.edata` was in this list and in `pe_standard_sections` both, until
    # v0.7.8. It is the export directory's standard name, written by GCC,
    # MinGW, Delphi and Borland linkers, and 58 of 60 packer findings on
    # 600 Program Files binaries were that name. A test now keeps the two
    # lists apart. `_winzip_` left it in v0.7.40: it is where a WinZip
    # self-extractor keeps its ZIP, which is opened now.
    "pe_packer_sections": [
        "upx0", "upx1", "upx2", "upx!", ".upx0", ".upx1", ".aspack", ".adata",
        ".asdata", "aspack", ".boom", ".ccg", ".charmve", "bitarts", "dxpack",
        ".ecode", ".enigma1", ".enigma2", "fsg!", ".gentee", "kkrunchy",
        ".mackt", ".mpress1", ".mpress2", ".neolit", ".neolite", ".nsp0", ".nsp1",
        ".nsp2", "nsp0", "nsp1", "nsp2", "packedbyskpe", "pebundle", "pec",
        "pec1", "pec2", "pec3", "pec4", "pec5", "pec6", "pelocknt", ".perplex",
        "petite", ".petite", ".pinclie", "prochyde", ".rmnet", "rcryptor",
        ".seau", ".sforce3", ".shrink1", ".shrink2", ".shrink3", ".spack",
        ".svkp", ".taz", ".tsuarch", ".tsustub", ".packed", "themida",
        ".themida", ".vmp0", ".vmp1", ".vmp2", ".winapi", "wwpack", ".wwp32",
        ".y0da", ".yp",
    ],

    # Names mainstream toolchains emit. Anything outside this and the packer
    # list above is merely unusual, which is a `low`, not an accusation.
    "pe_standard_sections": [
        ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc",
        ".reloc", ".tls", ".debug", ".pdata", ".xdata", ".didat", ".sdata",
        ".srdata", ".crt", ".ctors", ".dtors", ".gfids", ".00cfg", ".textbss",
        ".voltbl", ".init", ".fini", ".rodata", ".comment", ".detourc",
        ".detourd", ".sxdata", ".imrsiv", ".cormeta", ".drectve", ".symtab",
        "code", "data", "text", "init", "page", "pagedata", ".bindat",
        # MSVC's, for CRT data that must stay read-only. In 4 of the 312
        # Program Files programs entropy_hotspot held, in v0.7.13.
        "_rdata",
    ],
}


# Config access
#
# Each accessor validates, falls back to the caller's default and never
# raises. `validate_config` reports every problem at once so the pipeline can
# record them on the report rather than failing silently one value at a time.

def config_int(config, key, default, minimum=1):
    value = config.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        return default
    return value


# A ratio can slightly exceed 1.0, because the reference is a statistical
# estimate rather than a hard ceiling. The accepted range therefore runs to
# RATIO_MAX, and any threshold above about 1.01 effectively disables its
# check, which is how v0.1.0's out-of-range absolute thresholds behaved.
RATIO_MAX = 2.0


def config_ratio(config, key, default):
    value = config.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if not 0.0 <= value <= RATIO_MAX:
        return default
    return float(value)


def config_bool(config, key, default):
    """A boolean, or the default. `1` and `"true"` are not booleans here.

    Deliberately strict, in the same way `config_int` rejects `True`: a switch
    that quietly accepts a truthy value is a switch that behaves differently
    from what the config file appears to say.
    """
    value = config.get(key, default)
    return value if isinstance(value, bool) else default


def config_list(config, key, default):
    value = config.get(key, default)
    return value if isinstance(value, list) else default


def config_str(config, key, default):
    """A string, or the default.

    The same strictness as the rest: a path written as `None`, a number or a
    `Path` object falls back rather than being coerced, because a staging
    directory the caller did not mean is a worse outcome than the default one.
    """
    value = config.get(key, default)
    return value if isinstance(value, str) else default


def validate_config(config):
    """Return a list of human-readable problems.

    Empty means the config is usable. Every problem reported here is
    survivable: the offending value is ignored and its default used instead.
    Reporting is the point, since the alternative is a confident wrong answer.
    """
    problems = []

    def check_int(key, minimum=1):
        if key not in config:
            return
        value = config[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            problems.append(f"{key}={value!r} is not an integer >= {minimum}, default used")

    def check_bool(key):
        """A switch is the value most likely to be written as a string.

        `"yara_fast_matching": "false"` and `: 0` are both what somebody
        reaches for in a JSON or YAML config, and both used to leave the
        switch on while the report stated the setting they thought they had
        turned off.
        """
        if key in config and not isinstance(config[key], bool):
            problems.append(f"{key}={config[key]!r} is not true or false, default used")

    def check_list(key):
        """A list of strings, or the default.

        Checked to the element, not just the container: a list with a number
        in it is a list that will be compared against a string and silently
        never match, which is the quiet kind of wrong this function exists to
        make loud.
        """
        if key not in config:
            return
        value = config[key]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            problems.append(f"{key}={value!r} is not a list of strings, default used")

    def check_str(key):
        if key in config and not isinstance(config[key], str):
            problems.append(f"{key}={config[key]!r} is not a string, default used")

    def check_ratio(key):
        if key not in config:
            return
        value = config[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not 0.0 <= value <= RATIO_MAX:
            problems.append(
                f"{key}={value!r} is not a ratio between 0 and {RATIO_MAX}, default used")

    check_bool("archive_recursion")
    check_int("archive_max_depth")
    check_int("archive_max_entries")
    check_int("archive_max_listed_entries")
    check_int("archive_max_directory_bytes")
    check_int("archive_max_total_bytes")
    check_int("archive_max_member_bytes")
    check_int("archive_max_seconds")
    check_int("archive_password_seconds")
    check_int("archive_ratio_floor_bytes")
    check_int("archive_max_ratio")
    check_str("archive_staging_dir")
    check_int("ole_max_directory_entries")
    check_int("ole_max_listed_streams")
    check_int("vba_max_stream_bytes")
    check_int("vba_max_module_bytes")
    check_int("vba_max_source_bytes")
    check_int("vba_max_modules")
    check_int("doc_max_stream_bytes")
    check_int("doc_max_text_chars")
    check_int("doc_max_pieces")
    check_int("ppt_max_objects")
    check_int("ppt_max_object_bytes")
    check_int("ppt_max_total_bytes")
    check_int("script_max_bytes")
    check_int("lnk_max_bytes")
    check_int("rtf_max_bytes")
    check_int("rtf_max_object_bytes")
    check_int("onenote_max_bytes")
    check_int("chm_max_bytes")
    check_int("chm_max_decompressed_bytes")
    check_int("cab_max_decompressed_bytes")
    check_int("image_max_walk_bytes")
    check_int("pdf_max_walk_bytes")

    check_int("header_bytes")
    check_int("read_chunk_bytes")
    check_int("max_parse_bytes")
    check_int("pe_max_parse_bytes")
    check_int("elf_max_parse_bytes")
    check_int("entropy_window_bytes")
    check_int("entropy_min_window_bytes")
    check_int("entropy_target_windows")
    check_ratio("entropy_file_ratio")
    check_ratio("entropy_window_ratio")
    if config.get("entropy_hotspot_pe_mode", "location") not in ("location", "medium", "low"):
        problems.append("entropy_hotspot_pe_mode is not location, medium or low, default used")
    if config.get("entropy_hotspot_unknown_mode", "low") not in ("medium", "low"):
        problems.append("entropy_hotspot_unknown_mode is not medium or low, default used")

    check_int("pe_max_symbol_exports")
    check_int("pe_max_repeated_symbol")
    check_int("pe_max_tls_callbacks")
    check_int("pe_max_debug_entries")
    check_int("pe_max_pdb_bytes")
    check_int("pe_entropy_budget_bytes")
    check_int("pe_max_certificate_bytes")
    check_int("pe_region_entropy_bytes")
    check_int("pe_max_listed_symbols")
    check_int("pe_virtual_size_percent", minimum=100)
    check_int("pe_few_imports")
    check_int("pe_large_overlay_bytes")
    check_int("pe_unmapped_section_bytes")
    check_int("pe_unexplained_overlay_bytes")
    check_int("pe_after_signature_bytes")
    check_int("embedded_max_candidates")
    check_int("embedded_max_listed")
    check_int("base64_min_decoded_bytes")
    check_int("written_max_bytes")
    check_int("pe_min_timestamp")
    check_ratio("pe_section_entropy_ratio")

    check_int("strings_min_length")
    check_int("strings_max_length")
    check_int("strings_max_retained")
    check_int("strings_max_iocs")
    check_list("ioc_boilerplate_urls")
    check_list("ioc_oid_prefixes")
    check_bool("strings_include_text")

    check_int("secrets_min_entropy_length")
    check_int("secrets_max_candidates")
    check_ratio("secrets_entropy_ratio")

    check_int("api_min_names_per_capability")
    check_int("api_max_token_scan_bytes")

    check_int("yara_timeout_seconds")
    check_int("yara_max_matches")
    check_int("yara_max_rules_reported")
    check_int("yara_max_scan_bytes")

    check_int("elf_max_segments")
    check_int("elf_max_sections")
    check_int("elf_max_dynamic_entries")
    check_int("elf_max_listed_names")
    check_int("elf_max_string_bytes")
    check_int("elf_max_string_table_bytes")
    check_int("elf_region_entropy_bytes")
    check_int("elf_entropy_budget_bytes")
    check_int("elf_large_trailing_bytes")
    check_ratio("elf_section_entropy_ratio")
    check_bool("yara_fast_matching")
    check_bool("yara_allow_includes")
    if "yara_default_severity" in config and config["yara_default_severity"] not in SEVERITIES:
        problems.append(
            f"yara_default_severity={config['yara_default_severity']!r} is not one of "
            f"{SEVERITIES}, default used")

    for key in ("executable_families", "document_extensions", "signatures",
                "pe_packer_sections", "pe_standard_sections", "yara_rule_paths",
                "strings_run_keys", "member_analysed_families",
                "embedded_program_families", "written_families",
                "elf_packer_sections", "elf_standard_sections"):
        if key in config and not isinstance(config[key], list):
            problems.append(f"{key} is not a list, default used")

    for index, signature in enumerate(config_list(config, "signatures", [])):
        if not isinstance(signature, (list, tuple)) or len(signature) != 4:
            problems.append(
                f"signatures[{index}] is not [offset, hex, label, family], skipped")
            continue
        offset, magic_hex = signature[0], signature[1]
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            problems.append(
                f"signatures[{index}] offset {offset!r} is not a byte offset, skipped")
        try:
            bytes.fromhex(str(magic_hex))
        except ValueError:
            problems.append(
                f"signatures[{index}] magic {magic_hex!r} is not valid hex, skipped")

    return problems


