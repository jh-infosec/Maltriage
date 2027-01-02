# maltriage Roadmap

## Version 0.1

- [x] Extraction engine
- [x] Hashing
- [x] Format identification
- [x] Entropy analysis
- [x] Report schema
- [x] Command line interface
- [x] Synthetic samples
- [x] Test suite

---

## Version 0.1.1

- [x] Windowed entropy on small files
- [x] Size-aware entropy thresholds
- [x] Config validation with reported fallbacks
- [x] Consistent JSON array output
- [x] Distinct exit codes for findings and failures
- [x] Regression test per defect

---

## Version 0.1.2

- [x] Single open, single pass over the sample
- [x] Streaming entropy accumulator
- [x] Header and stream extractor phases
- [x] Error isolation at begin, feed and finish
- [x] Optional numpy accelerator for byte counting
- [x] Optional fuzzy hashing via ssdeep

This list said "incremental fuzzy hashing" until v0.2. It was never true:
ssdeep's API takes a path and hashes the file itself, so it read the sample a
second time rather than consuming the shared pass. It was the only false
claim in the repository, and v0.2 both corrects it here and moves ssdeep into
the phase where reading the file for yourself is the declared contract.

---

## Version 0.2

Executable structure. The first extractor to gate on the header phase, and
the milestone that produces the fields the classifier will eventually consume.

- [x] A third extractor kind for structure no forward pass can reach
- [x] Synthetic PE builder, verified against a real parser
- [x] PE parsing, behind an optional dependency whose absence is reported
- [x] Import table and imphash
- [x] Section characteristics and per-section entropy
- [x] Compile timestamp
- [x] Exports, TLS callbacks and the debug directory with its PDB path
- [x] Overlay detection, kept distinct from the certificate table
- [x] Authenticode presence and signer, never validity
- [x] Fuzzy hashing moved into the random-access phase
- [x] ELF parsing (shipped in v0.3.1)

ELF landed after v0.3 rather than with the rest of v0.2, and is ticked here
because it is v0.2's design rather than v0.3's. It takes no dependency: the
header, program header table and section header table are fixed-layout
records that `struct` reads, and there is no equivalent of pefile's
accumulated knowledge of malformed real-world files to buy. Pay a dependency
where the format is genuinely hostile, not where it is merely binary.

Authenticode said "validity" here until v0.2. Presence and the embedded
signer name are free from the directory; validation is not, because it needs
a certificate chain, a trust store and a clock. The report says
`"validated": false` for the same reason this line now says what it does.

---

## Version 0.3

Pattern matching, and the release where the extractor set stops being fixed
by the code: a rules directory is an extension point anybody can add to.

- [x] YARA integration
- [x] Bundled rule set
- [x] Rule authoring notes
- [x] Match context in findings, as offsets and never bytes
- [x] Per-rule-file compile isolation
- [x] Extractors built once per directory scan rather than once per file

Every match files under the single finding key `yara_match`, with the rule
name in the detail and the data rather than promoted to a key. Rules are
user-extensible, and a key set that grows with somebody's rules directory is
not one a dashboard can count on - nor one the findings envelope at v0.4 can
describe as bounded. The rule name is the envelope's `discriminator`, which
makes this the first release with a real use for that field.

Match context carries the rule, its tags and meta, the string identifier, the
offset and the length. It never carries the matched bytes, and there is no
configuration switch to make it: the person most likely to turn one on is the
person debugging a rule that matches secrets. This is the v0.4 secret engine's
rule, arriving a release early because YARA is the first thing that can break
it.

---

## Version 0.4

Content, and the release where maltriage stops being a single tool. Three of
the items below are shared with claude-recon-agent and Shadowfax rather than
owned here, and one of them is the package layout that makes sharing possible
at all.

Reputation enrichment lives here rather than owning a version. It is an API
call and a cache, and it makes the tool depend on a network and a key, so it
stays optional and off by default.

- [x] ASCII and Unicode string extraction
- [x] URL and IP extraction
- [x] Registry path and mutex extraction
- [x] Suspicious API name detection
- [x] Package layout, so a shared module has one home
- [x] Secret engine: patterns, entropy and context (shared)
- [x] ATT&CK technique mapping from the shared registry (shared)
- [x] Findings envelope emit, provisional (shared); 1.0 since v0.7.45
- [ ] Optional reputation enrichment, cached and rate limited
- [ ] Offline mode

**Reputation enrichment says "by hash" above and should not.** Using the tool
during an incident-handling exercise made the gap obvious: of the questions
that wanted enrichment, two were lookups on an IP address and none was a file
hash. An analyst pivots on addresses and domains at least as often as on
hashes, and a feature specced around the one input maltriage already has is a
feature shaped by what was convenient rather than by what the work needs. The
IOC extraction that feeds it has been there since v0.4's string work.

Offline mode is the switch that disables it, and means nothing until it
exists. They are one item.

**The package layout comes first, and it is not the packaged distribution at
v1.0.** Four components are now planned as shared - the secret engine, the
ATT&CK registry, the archive path-locking primitive at v0.5, and the HTML
renderer at v1.0 - and `architecture.md` records under "Flat module layout"
that modules import each other by bare name and the project is not suitable
for installation as a library. Sharing a component with three repositories
that cannot import it produces three copies that drift, which is the problem
the sharing was meant to solve. What is needed here is importability, not a
published artefact; distribution stays at v1.0.

**API name detection is two views of one vocabulary, and neither is a fourth
phase.** The registry lives in `apis.py` and both extractors import it: the PE
extractor reports what the import table names, the strings extractor reports
what appears as text. `Extractor.findings` sees only its own data by design,
and the temptation here was to add a pass that sees all of `report.data` in
order to correlate them. It was not taken. Each view is separately reportable,
the correlation worth having - a thin import table alongside many API strings
-- is a `low` finding either way, and adding a phase to the pipeline to earn a
`low` is not a trade. The data for that correlation is now present in both
places, which is what the measurement release needs to decide whether it is
worth anything - and, since v0.4.2, what a Windows corpus would settle
directly.

The string view matches during extraction rather than in a findings pass over
`report.data`, and that is not an optimisation. `strings_include_text` is off
by default and the retained list stops at `strings_max_retained`, so a later
pass would see nothing on a default run - while the packed sample this exists
to catch is exactly the one with hundreds of thousands of strings.

POSIX names are absent, and waiting on ELF symbol parsing rather than on a
decision. `DT_NEEDED` gives library names, not function names, so a POSIX
vocabulary today would be matched against strings alone - and `connect`,
`send`, `system`, `fork` and `socket` are ordinary English words. That is the
view they are least safe in, so they wait for the one where they are safest.

**The secret engine.** Pattern matching plus entropy plus context. Known
patterns catch what a rule exists for; entropy catches what no rule exists
for, which is the case that matters, because a company's own API key format
has no public matcher and never will. maltriage runs it over extracted
strings, claude-recon-agent over JavaScript and configuration files, and
ShadowClip's hand-maintained `SECRET_FILTER` becomes a caller rather than a
fourth list.

It lives in `findings()`, never in `parse()`. Extracting strings is data;
deciding a string looks like a credential is a heuristic, and the
data-and-findings split already governs which side that falls on.

Severity, decided now rather than during implementation. Nothing reaches
`high`: `extension_mismatch` earns high because content under a lying
extension is near-unambiguous deception, and a credential in a file is not
deception. A confirmed match against a known format is `medium`, because a
human should look at that file on its own. A high-entropy string with no
matching rule is `low` - it is a candidate, and `GATE_SEVERITY` is medium, so
anything higher makes every minified bundle a CI failure.

**The engine never returns the secret.** Findings carry the offset, the
length, the entropy and the matched rule name, and not the string. A report
is stored, piped and shared, and putting a recovered credential in one turns
a detection into a leak.

Shipped, and three things are worth recording.

**The offset needed the string scanner to learn to count.** `StringsExtractor`
recorded what a string was and never where it was, so the first commitment
this paragraph makes was the one maltriage could not keep. `_RunScanner` now
carries an absolute file position across chunks, and an offset is pinned to be
independent of `read_chunk_bytes` exactly as a string already was.

**The detector runs on the shared pass and the policy runs in `findings()`.**
"Lives in `findings()`, never in `parse()`" is impossible as written -
`strings_include_text` is off by default, so by the time `findings()` runs
there are no strings left to scan. What holds instead is the intent: matching
happens where the strings are, it produces a candidate with an offset and no
text, and which candidates become findings is decided in `findings()`.

**The exclusions are the engine.** Unfiltered, the entropy tier fired on 84.7%
of 1610 Linux system binaries. Every rule that brought that to 3.3% was
measured rather than reasoned, and the last one found the rest: a token with
no digit in it is words, not a key.

**ATT&CK mapping leaves `mitre` absent unless the finding is
near-unambiguous, and applied honestly that disqualified all but one key.** maltriage does not claim a file is malicious; it ranks a
queue. A technique id is a claim about adversary behaviour, and attaching one
to a finding that is merely unusual inflates it. A writable executable
section is consistent with packing, and packing is the normal state of most
installers.

Shipped, and the refusals turned out to be the substance. `extension_mismatch`
carries `T1036.008` and nothing else carries anything, because every other
candidate has a benign case that the technique describes just as well:
`known_packer_section` is `T1027.002` and UPX is a legitimate tool,
`registry_persistence_path` is `T1547.001` and an installer writes a Run key,
`implausible_timestamp` is not `T1070.006` at all because a zero compile
timestamp is what a reproducible build produces on purpose.

The extensible half is a `mitre` key in a YARA rule's `meta`, validated
against the registry, with an unrecognised id reported against the rule name
rather than dropped. **None of the bundled rules declares one**, and a test
enforces that: they describe the shape of a file while ATT&CK describes
behaviour, and `embedded_pe_header` fires on any ZIP carrying an executable.
A rule narrow enough to name one family's configuration block is where a
technique is earned.

**The findings envelope emits here rather than at v1.0.** See
`findings-envelope.md`, which until v0.4 was a filename this roadmap pointed
at and no file: the spec was written in conversation and never committed. It
exists now, as envelope version 0.1, and is a draft for the other two emitters
to argue with rather than a contract they are bound by. Both that document and this roadmap want maltriage to
be the first emitter, so the shape is proven before claude-recon-agent and
Shadowfax commit to it - and v1.0 is the worst possible time to discover the
shape is wrong, because Shadowfax will have an ingest path by then. The emit
is a serialiser over a findings model that already exists; its whole value is
being early. v0.4 rather than v0.3 because the string, secret and ATT&CK
findings arriving here are what exercise `evidence`, `validated` and `mitre`;
v0.2's thirteen keys would prove the shape thinly. Move it to v0.3 if the
recon agent needs it sooner.

Three things the emit has to settle, recorded here so they are not decided by
accident during implementation:

- `report.data` does not cross the envelope, and `SCHEMA_VERSION` moves
  independently of `envelope_version`.
- `validated` needs a sharper test than "did the emitter compute it", because
  nearly every PE finding reads a header field and a field that is false
  twelve times out of thirteen carries no information. The test that works is
  **whether the emitter did work that could have falsified the claim**.
  Entropy could have come back low, so `true`. A timestamp compared against a
  floor, `true`. Certificate common names transcribed out of a blob, `false`.
  A PDB path transcribed, `false`. And `extension_mismatch` is `true` when
  `report.data["pe"]` exists because pefile actually parsed the file, `false`
  when only two magic bytes matched: header-only identification is a claim
  the file makes about itself, and a successful parse is not.
- The envelope carries `subject.id` as a content hash and has no path field,
  while `Report.path` is the resolved absolute path. The safety checklist
  records that as leaking directory layout and username, so the envelope is
  safer to share than maltriage's own JSON. Do not add a path to it.

---

## Version 0.5

Archive recursion. The safety work is the point: a triage tool that unpacks
untrusted containers has an attack surface of its own, and decompression
bombs, path traversal in entry names and symlink entries all have to be
handled before the feature is safe to run.

- [x] Recurse into ZIP, GZIP and TAR
- [x] Depth, entry-count and total expansion ratio caps
- [x] Path locking that refuses any member escaping the extraction root (shared)
- [x] Password-protected archive detection
- [x] Nested reports linked to their parent
- [x] RAR and 7z, without a third-party decompressor *(v0.7.39, v0.7.46)*
- [x] Known-good hash filtering, which reports what it suppressed *(v0.5.11)*
- [~] Bounded parse time: the nesting half is closed, the hung parser is not

**v0.5 shipped eleven times, and the releases after v0.5.0 were not planned
here.** Nine of them came out of pointing the tool at real files: an archive
taught the signature table (v0.5.2), an indicator list half full of licences
(v0.5.3), a URL cut in half by this tool's own ceiling (v0.5.4), a corpus
harness measuring a gate the tool does not ship (v0.5.5), and a home
directory that turned out to be 45% one application's audio cache (v0.5.7).
None of those were on a list. The list was right about what to build and had
nothing to say about what was already wrong.

**Known-good filtering ruled out the obvious implementation.** The signer
name was the tempting source and is unusable: this project reports
Authenticode as presence and signer names only, never validity, and a
certificate blob can be copied into any file. An unvalidated signer name
would let a sample nominate itself. Hashes the caller supplies, and a file
cannot nominate its own hash.

**RAR and 7z were recognised and not opened** until v0.7.39 and v0.7.46, and
that was a decision rather than an omission. Both were thought to need a
third-party decompressor, and a dependency that *unpacks* hostile input is a
larger decision than one that *parses* it: the unpacker is then the thing
handling attacker-controlled structure, and the caps in `archives.py` do not
reach inside it. What changed is that no dependency was needed. Python has
what 7z uses, and RAR's methods are written out here, under the same caps as
everything else.

**Bounded parse time is half closed, and the half that remains is named.** The
recursion checks a deadline between members, so a nesting bomb now ends with a
report that says it ran out of time. A single call into zlib that never
returns is still unbounded, because nothing in the pipeline can interrupt a C
extension mid-call. Closing that needs the subprocess this item has always
said it needs, and a subprocess per sample is a cost the rest of the tool does
not currently pay.

**Path locking is the third use of a primitive that already exists twice**, in
`loganalysis._safe_path` and in the wordlist roots landing in
claude-recon-agent v0.3.1. Third use is where it should be shared rather than
written again, which is why the package layout is a v0.4 item.

**Known-good hash filtering moves here from v0.7.** It was placed with the
corpus harness, but it needs a hash list rather than a labelled corpus, and
recursion is what makes it necessary: unpacking an installer of four hundred
files and reporting on all of them is unusable output. v0.7 keeps measuring
what the filter costs in false negatives, which is the corpus harness's job
and not the filter's.

A suppressed finding must say so in the report. Silently dropping one
produces a report that looks clean for a reason the reader cannot see, which
is the failure the config accessors already guard against.

**Bounded parse time is closed here, not recorded again.** `architecture.md`
carries it as a known gap: isolation covers a parser that raises, not one
that hangs, and `max_parse_bytes` bounds size while nothing bounds time. A
nested archive is an unbounded-time construct by design - quines, deep
nesting, an entry that decompresses forever - so v0.5 is the version where
that gap stops being theoretical. It needs a mechanism the pipeline does not
have: a subprocess, a watchdog or an alarm.

---

## Version 0.6

Document containers, which follow archive recursion rather than joining it.
An OOXML file *is* a ZIP, so part extraction consumes v0.5's recursion and
its guards; merging the two would put a second large feature into the release
where the safety work lives. Both formats wrap structure no forward pass
reaches, so both are random-access extractors gating on the header phase,
which is the third kind doing what it was added for.

- [x] OLE2 structured storage: structure, kinds, VBA, packages and encryption *(v0.5.19)*, stream content *(v0.5.20)*
- [x] OOXML identification and part listing *(v0.5.10)*
- [x] VBA: presence *(v0.5.10)*, module listing and source extraction *(v0.5.20)*
- [x] Auto-execute triggers: declared document and workbook events *(v0.5.20)*, ActiveX control events *(v0.6.0)*
- [x] VBA stomping: the p-code line table against the source *(v0.6.3)*, and the strings in the compiled lines against it *(v0.6.7)*. A decoy that keeps every line and every string of the code it replaced, changing only what the code does with them, still passes; seeing that needs opcodes, which change between VBA versions
- [x] DDE fields in a `.doc`, read through the piece table *(v0.6.2)*
- [x] Excel 4.0 macro sheets and `Auto_Open`, in `.xls`, `.xlsm` and `.xlsb` *(v0.6.4)*
- [x] `.xls` encryption, from its `FILEPASS` record *(v0.6.4)*
- [x] DDE links in `.xlsb`, through their external link parts *(v0.6.5)*
- [x] VBA and embedded objects inside a `.ppt`, and `.ppt` encryption *(v0.6.6)*
- [x] DDE links in a plain `.xls` (`SUPBOOK` and `EXTERNSHEET` records); the test set's only DDE `.xls` that runs something is encrypted, and is opened now *(v0.7.53)*
- [x] Documents encrypted with a password that Office tries by itself *(v0.7.53)*
- [x] Files packed in old Office documents, attached to `.msg` messages and behind PowerPoint objects *(v0.7.53)*
- [x] Equation Editor objects, and those that do not fit *(v0.7.53)*
- [ ] Documents kept inside a document as storages of it, and the streams that Visio packs
- [x] Mail kept as text (`.eml`), saved pages (`.mht`), `winmail.dat`, and macros in `ActiveMime` *(v0.7.54)*
- [x] Archives and documents with a password that comes with them: ZIP, 7z, RAR 3 to 7, Office *(v0.7.55)*
- [ ] PDFs with a password, and passwords shown in a picture
- [x] External relationships *(v0.5.16)* and DDE fields and links *(v0.5.18)*

**Part of this arrived early, and the reason is worth keeping.** v0.5.10
identifies OOXML and reports whether a document carries a compiled VBA
project, because a document corpus reported `zip 58` and could say nothing
about documents at all. That was a measurement problem before it was a
feature, which is how it jumped the queue.

What arrived is presence, not extraction: the tool says a VBA project is
there and does not read it. Reading it is the rest of this release, and it is
also where the attack surface starts, because a VBA stream is
attacker-controlled structure parsed by code this project would have to
write.

**v0.6.0 closes this release.** It shipped as v0.5.10 and v0.5.16 to
v0.5.20 first, because each piece was ready before the whole and a version
number was not a reason to hold one back. The tag puts them under the name
this section gave them.

**What the gate holds, and what priced it.** Two document keys reach
`medium`, `ooxml_dde_command` and `vba_autorun_execution`, and nothing else.
Both are predicted to fire on none of the document corpus, and the run that
checks it had not happened when this was tagged. Even a zero would say only
that the keys are quiet on ordinary documents: the corpus held no macro
document when it was last measured, so it says nothing about whether they
find bad ones. That is v0.7's job.

**Both macro keys are at `low` and both measured 0.0% on 59 real
documents.** That number is weaker than it looks: the corpus contained no
macro-enabled document at all, so it is equally consistent with the rule
being right and with the detector never having been exercised. The synthetic
tests prove it fires. The corpus proves nothing fired. Raising either key
needs a corpus with at least one positive in it.

---

## Version 0.7

The measurement release. Everything after this depends on being able to state
precision and recall, so it comes before the classifier rather than after.

- [x] Corpus harness with labelled directories *(shipped in v0.4.2)*
- [x] Per-finding false positive rates *(shipped in v0.4.2)*
- [x] Throughput benchmarking *(shipped in v0.4.2)*
- [x] A corpus of ordinary Windows binaries *(System32, in v0.4.3)*
- [ ] Precision and recall, which need a labelled malicious corpus
- [ ] False negatives introduced by known-good filtering (needs a corpus)
- [x] Report diff between two runs *(v0.7.0)*
- [x] A Program Files corpus, for the findings System32 cannot exercise *(v0.7.7 to v0.7.15: 47.1% held to 3.4%)*
- [x] YARA measured on Windows, in a 3.13 virtual environment *(v0.5.12)*
- [x] A corpus of ordinary documents *(v0.5.7, v0.5.8)*
- [x] A corpus manifest, so a sample set cannot shrink quietly *(v0.5.9; counts copies since v0.5.17)*
- [x] Every indicator in a long string, not only its first kilobyte *(v0.7.1)*
- [x] Script files: PowerShell, VBScript, JScript, HTA, WSF, batch and shell, and the shapes of a dropper in them *(v0.7.2)*
- [x] Shortcut files (`.lnk`) and what they run *(v0.7.3)*
- [x] Disk images as containers: ISO 9660 with Joliet, and FAT12/16/32 *(v0.7.5)*
- [x] UDF images, and VHD/VHDX with their partitions and NTFS and exFAT volumes *(v0.7.52)*
- [x] Objects embedded in RTF *(v0.7.9)*
- [x] Files embedded in OneNote sections *(v0.7.11)*
- [x] Compiled HTML Help opened, with an LZX decoder *(v0.7.16)*

**Two severity decisions are now waiting on this release rather than on an
argument.** `entropy_hotspot` is the largest lever ever measured here:
demoting it took a home directory from 12.8% to 1.0% and takes the document
corpus to 0.0%. It has not been pulled, because what it would stop flagging
is unrecognised high-entropy data, which is also the shape of raw shellcode
and an encrypted payload. Pulling it trades a measured false positive rate
for an unmeasured false negative rate, and only a labelled malicious corpus
can price the second.

*Partly settled in v0.7.14, for programs.* A hot window inside a PE's
standard sections is now `low` and one anywhere else stays `medium`
(`entropy_hotspot_pe_mode`, default `location`). Priced on 2,000 Program
Files binaries and on packed controls: UPX is held by three or four other
findings either way, and the shape given up is a quiet program with a random
block in `.rdata` and nothing else odd. Every other file type is unchanged,
and the price on real malware is still unmeasured.

**Every Windows figure in the changelog describes a tool without YARA.** The
last document run reported `yara on 2886 file(s)`, meaning zero rules
executed, because Python 3.14 has no yara-python wheel. This is cheap to fix
and has not been, and until it is, no Windows number here is a number about
the whole tool.

**The harness moved out of this release, and the reason it had to is the
useful part.** Six decisions across `apis.py`, `extractors.py`, `AUTHORING.md`
and this file were recorded as deferred until something could measure them,
and every one of them named this release - which sits behind two feature
releases neither of which needed the harness to start. A decision deferred to
a release that has not begun is not deferred; it is abandoned with a citation
attached. Two of the six are now settled, two more were settled by arithmetic
that was previously an argument, and the remaining ones turned out not to be
waiting on the harness at all.

**What they were waiting on was a Windows corpus, and v0.4.3 supplied it.**
`api_capability` fired zero times over 6,688 ordinary Linux files and 23.7% of
the time over 291 ordinary Windows ones. It is settled: no path to medium, on
a measurement rather than an argument. The same run found the largest defect
this tool has had - `no_imports` at medium on resource-only modules, which is
half of what Windows ships - and took the gate from 32.3% to 15.8%.

What it could not settle is now specific rather than general.
`registry_persistence_path` needs installers, so it needs a `Program Files`
corpus; the YARA severity question needs an environment where yara-python
builds. Both are listed above, because a decision waiting on a named artefact
is in better shape than one waiting on a release.

**What stays here is what genuinely needs both labels.** Precision, recall and
the false negative cost of known-good filtering cannot be computed from a
benign corpus, and this repository will not contain the other half. That is a
constraint on the release rather than a gap in the harness: it reports `None`
where a number would be a fabrication, and the release that supplies the
missing half is the one that can turn those into figures.

**Report diffing stays too, and is not a corpus feature.** Two runs of the
same corpus after a rule change is the question it answers, and it needs a
stable serialisation to diff - which is `to_dict`, and which the harness now
has.

---

## Version 0.8

- [ ] Feature vector construction from the report schema
- [ ] Gradient boosting classifier
- [ ] Probability calibration
- [ ] False positive analysis against the corpus harness
- [ ] Per-sample feature attribution, so a score comes with its reasons

The model explains findings and does not produce them. It reads
`report.findings` and writes prose about why a combination of observations
warrants attention. It never adds a finding, never changes a severity, and
never sees a byte of the sample. This is the rule Shadowfax states as
"detection is deterministic and policy-driven", and it holds here for the
same reason.

---

## Version 0.9

The adversarial release. Attack the classifier from v0.8, measure what the
attacks cost it, harden it, and measure the recovery.

- [ ] Feature-space evasion
- [ ] Appended bytes and padding attacks
- [ ] Section and import perturbation
- [ ] Adversarial retraining
- [ ] Before and after evaluation written up with the numbers

---

## Version 1.0

- [ ] HTML report rendering via the shared renderer
- [x] Findings envelope 1.0, the format Shadowfax reads (v0.7.45)
- [ ] A promise that its shape has stopped moving
- [ ] Batch corpus analysis
- [ ] Packaged distribution
- [ ] Continuous integration

The HTML renderer comes from claude-recon-agent's `report.py`, which already
produces self-contained HTML with severity badges and escapes all
subject-derived content. That escaping is the reason to share it rather than
write a fourth one: a sample's embedded strings are attacker-controlled text
and a report is a document somebody opens in a browser. Whatever it renders
must also drop the absolute paths that `Report.path` carries, for the reason
recorded at v0.4 - an HTML report is more likely to be shared than a JSON
one, not less.

The envelope is emitted from v0.4. What lands here is the commitment that its
shape has stopped moving, which is a different promise and can only be made
after two other tools have consumed it.
