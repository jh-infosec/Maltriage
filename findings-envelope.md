# Findings Envelope 1.0, as maltriage writes it

One tool's findings about one subject, meant to be read by a tool that did not
produce them.

**The contract is `findings-envelope.md` in the Shadowfax repository.** This
document says how maltriage fills it in, what it adds, and why. Where the two
disagree, that one is right.

Until v0.7.45 maltriage wrote a draft of its own, 0.2. Shadowfax and
ai-recon-agent settled on 1.0 in the meantime, and Shadowfax refused every
envelope maltriage wrote. Nothing noticed, because each side was tested against
its own idea of the format. The tests now ask Shadowfax's own validator.

`envelope_version` moves independently of maltriage's `SCHEMA_VERSION`: one is
what the tools have agreed to say to each other, the other is what a maltriage
report looks like.


## Shape

```json
{
  "envelope_version": "1.0",
  "generated": "2026-12-26T14:04:12Z",
  "source": {"tool": "maltriage", "version": "0.7.45"},
  "subject": {
    "id": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "kind": "file",
    "size_bytes": 40960,
    "media_type": "pe"
  },
  "severity": "medium",
  "findings": [
    {
      "id": "4c1f8a02b3d7e619",
      "key": "section_entropy_high",
      "severity": "medium",
      "title": "section .text has entropy 7.98, 0.99 of what random data of that length reaches",
      "evidence": "section=.text, entropy=7.98",
      "validated": true,
      "data": {
        "extractor": "pe",
        "discriminator": ".text",
        "observations": [
          {"name": "section", "value": ".text"},
          {"name": "entropy", "value": 7.98}
        ]
      }
    }
  ],
  "incomplete": [
    {"source": "yara", "reason": "yara-python is not installed, so no rules ran"}
  ]
}
```


## How maltriage fills in 1.0

- **`generated`** is when the file was looked at, in UTC.
- **`subject.id`** is the content hash. A file that could not be hashed gets
  `unhashed:` and a value that is never the same twice, because 1.0 requires an
  id and two unread files are not one file.
- **`subject.label`** is optional in 1.0 and is **never written**. The label of a
  file is its name, and `Q3-payroll-hendricks.xlsx` is a leak. There is no path
  either. The cost is accepted: a consumer sees hashes, and matching one to a
  file on disk is the caller's job.
- **`id`** follows the rule of the specification, so the same file has the same
  ids in every scan. Where a file has two findings with one key and one
  discriminator, the second is numbered (`#2`) before it is hashed, because a
  consumer refuses a whole envelope over an id used twice.
- **`key`** comes from a bounded set. Every YARA match is `yara_match` and every
  capability `api_capability`; which one it was is `data.discriminator`.
- **`severity`** is maltriage's opinion against its own gate. It does not write
  `critical`.
- **`evidence`** is the observations as one line, or the title where there are
  none yet. `data.observations` has them as `{"name", "value"}` pairs.
- **`mitre`** is one string, `T1036.008 - Masquerade File Type`. A YARA rule can
  name more than one: the first is here and all are in `data.mitre`.
- **`data.extractor`** is the part of maltriage that found it.


## What maltriage adds

1.0 does not name these. Its consumers pass over what they do not know, so a
reader has to look for them on purpose. **Shadowfax does not keep them.**

- **`severity`** on the envelope: the highest among this subject's findings **and
  everything it contains**. A container with no findings of its own can be
  `high`.
- **`contains`** and **`subject.contained_in`**: the ids that link a container and
  its members, each of which has an envelope of its own in the same stream,
  after its container. Hashes only: the name a member had is a filename the
  sample chose.
- **`subject.size_bytes`**, **`subject.media_type`**: descriptive. The second is
  maltriage's own family string and not a MIME type.
- **`incomplete`**: what did not run or came back short, as
  `{"source", "reason"}`. Without it "I could not look" reads as "I looked and
  found nothing". Paths, the machine's directories and the file's own name are
  taken out of every `reason`. Findings are not scrubbed, because a path inside
  a sample is an indicator.


## `validated`

**`validated` is true when the emitter did work that could have falsified the
claim.**

The obvious reading - "did the emitter compute this rather than assume it" - 
is useless, because nearly every finding reads a field, and a boolean that is
true twelve times in thirteen carries no information. The test above
discriminates, because it asks about the counterfactual: was there a version of
this file for which the same work would have produced no finding?

In practice it separates two kinds of finding cleanly:

**A string copied out of the subject is `false`.** Nothing was tested. The
emitter transcribed what the file said about itself, and a file can say
anything.

**The outcome of a comparison, computation or structural walk is `true`.** The
entropy could have come back low. The timestamp could have been after the
floor. The rule could have failed to match.

It is not a confidence score and not a quality rating. A `false` finding is
often the more interesting one - a PDB path naming a build machine is
`validated: false` and worth more to an analyst than most `true` findings. It
tells a consumer what kind of claim it is holding, so that a consumer choosing
to trust a subset can choose on something principled.

### maltriage's classification

`false` - the finding's substance is a string the subject supplied:

`signature_present` (signer names transcribed out of a certificate blob, and
nothing verifies a chain), `build_id_present`, `runpath_set`, `rpath_set`,
`urls_present`, `emails_present`, `mutexes_present`, `windows_paths_present`,
`unix_paths_present`, `registry_path_present`.

`true` - everything else, because something was compared, counted, walked or
computed. Three worth naming because they look like transcription and are not:

- `ipv4_present` passes every candidate through an octet-range check that
  rejects, so `999.1.1.1` never becomes a finding.
- `registry_persistence_path` quotes paths, but its claim is that they survive
  a reboot, which is a membership test against a marker list.
- `api_capability` matches names against a fixed vocabulary and counts them
  against a threshold. Two ways to have come back empty.

`extension_mismatch` is the one finding whose value depends on how it was
reached: `true` when `report.data["pe"]` exists, because pefile parsed the
file, and `false` when only the magic bytes matched. Header-only
identification is a claim the file makes about itself; a successful parse is
not.

### A name collision to be aware of

A maltriage report already contains a field called `validated`, on the
certificate, meaning "was this Authenticode signature verified against a
chain". It is always `false`, because nothing in this project verifies chains.

That field and this one mean entirely unrelated things and both appear in the
same pipeline. This document keeps the name because `validated` is the right
word for what it describes and the certificate field is inside
`report.data`, which does not cross the envelope - so the two never appear in
the same document. **A future emitter that does put certificate data into
`evidence` must not name that value `validated`.**


## `evidence` and `data.observations`

Evidence is what was observed. It is not the reasoning and not the conclusion.
**An observation is something the subject would have to change for the value to
change.** "entropy 7.98" is one. "consistent with packing" is an inference and
belongs in `title`, if anywhere.

### Evidence never carries the thing it found

An offset, a length, an entropy, a count, a name from the emitter's own
vocabulary. **Never the matched bytes, never the extracted string, never the
credential, never the secret.**

An envelope is stored, piped, shared and ingested, and putting a recovered
credential into one turns a detection into a leak. maltriage already holds this
rule in two places - YARA match context is offsets and never bytes, with no
configuration switch, and the secret engine at v0.4 is specified to return the
offset, the length and the rule name and not the string. The envelope inherits
it, and inherits the part that matters most: **there is no configuration option
to turn it off.** The person most likely to enable one is the person debugging
a rule that matches secrets.

The consequence is that some findings have thin evidence, and thin evidence is
correct. A URL finding's evidence is a count, not the URLs.

### `report.data` does not cross

The envelope carries findings, not extraction output. A consumer wanting the
section table should ask the emitter for its native report.

This does not forbid an evidence value that also appears in `report.data` - 
naming an observation is what evidence is. It forbids the shortcut of attaching
the data wholesale and calling it evidence.

### No observations

Means the emitter has not been taught to supply evidence for that key yet.

It does not mean there was none, and a consumer must not treat it as a weaker
finding. In maltriage at v0.4 most findings emit `[]`, because evidence is
supplied at the site where a finding is constructed and only some sites have
been migrated. Filling the rest in is mechanical work, not a design question.


## `mitre`

Omitted unless the finding is near-unambiguous.

A technique id is a claim about adversary behaviour. Attaching one to a finding
that is merely unusual inflates it, and inflated attribution is worse than
none, because it is the field a consumer is most likely to aggregate without
reading the finding underneath it. A writable executable section is consistent
with packing; packing is the normal state of most installers; `T1055` on that
finding would be a lie told at scale.

**maltriage emits `mitre` on one finding key and on rules that ask for it.**

`extension_mismatch` carries `T1036.008`, and it qualifies for the same reason
it is the tool's only `high`: there is no benign reason for a PE to be called
`invoice.pdf`. Every other key was considered and refused, and the refusals are
recorded in `maltriage/attack.py` because each is a case somebody will
reflexively want to map - packer sections, writable executable sections, Run
keys, zero compile timestamps, inferred capabilities.

A YARA rule may declare techniques in its `meta`. A rule is a much narrower
statement than a finding key, so a rule author can be specific where a
per-key table cannot. None of the bundled rules does: they describe the shape
of a file, ATT&CK describes behaviour, and shape does not survive the benign
case - `embedded_pe_header` fires on any ZIP carrying an executable.

An id that is not in the registry never reaches an envelope. `mk_finding`
raises on one, and a rule that declares one has it reported against the rule
name instead.


## What a consumer may assume

- `subject.id` is stable for identical content and is the only correlation key.
- A finding's `id` is the same in every scan of the same content.
- Absence of a finding means the emitter did not produce one, **unless
  `incomplete` names its source**, in which case it means nothing at all.
- Every id in a `contains` list has an envelope of its own in the same stream.
- No field carries a secret, a credential, a matched byte or a path or filename
  of the machine that did the looking.


## One envelope a line

`--envelope` writes JSON Lines, one envelope for every file and every member of
an archive. `shadowfax ingest` takes one envelope at a time, so give it the
lines one by one:

```bash
while IFS= read -r line; do printf '%s' "$line" | shadowfax ingest -; done < out.jsonl
```
