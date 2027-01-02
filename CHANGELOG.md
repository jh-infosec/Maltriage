# Changelog

## Version 0.7.55 - passwords that come with what they lock

An archive with a password is how malware gets past a mail filter, and the person
it is meant for has to be told the password. So it is there to be read.

### Opened now

- **ZIP** in both of its ciphers, **7z**, and **RAR** 3 to 7, with their lists of
  files encrypted or not, solid, and in parts.
- **Office documents** with a password: those of 2007 and later, and `.xls` before
  that.

### Where the password is looked for

In a message's text, page and subject, in the page that builds the archive, in the
names of files, in texts and batch files beside it, and in the archive's own
comment. What is near a word for "password" is tried first, in some thirty
languages, then a few that are in general use (`infected` among them), then every
other word. Tags, entities and letters that do not show, put into a page to cut the
password up, are seen through.

`--password WORD` gives one to try, and can be given more than once.

Twenty seconds are spent on trying at most, of the sixty there are for what is in a
file (`archive_password_seconds`). If that was not enough for all, it is said.

### Said

- `archive_password_given`, `ole_password_given`: `low`. Statements and pay slips
  are sent like this as well, and what is inside was examined.
- `archive_locked_program`: `medium`, for an encrypted archive that was sent, in a
  message or built by a page, with a program, script or disk image in it. Also when
  no password opens it: most such archives give the names of their files.
- No report has the password in it, only where it was.

Of 37 harmless messages and pages built the way such mail is written, in 13
languages and every format above, none was opened before and all are now. Of 4,133
harmless messages and documents none is held that was not.

Not read: a password in a picture, PDFs with a password, and RAR 2 with one.

### Tests

Random bytes in the tests are the same in every run. With fresh ones, one test
failed once in about 500 runs, and it stopped the release of v0.7.53.

## Version 0.7.54 - mail, and a way to stall a scan closed

### A scan could be stalled

A script, a page or a text with some 300 KB of empty lines in it took minutes, in
every version that reads scripts. Padding of that kind is ordinary in malware.
Patterns that began with the blank in front of a line went over all the empty
lines from each of them. They no longer do. 168 files of 300 KB, each of one thing
over and over in six kinds of file, are read in seconds.

### Opened now

Most of what is sent to be opened comes by mail, and mail was read as any other
text. An attachment was found when it was base64 and looked like something, without
its name; one written in another way was not found.

- **Mail** (`.eml`, mailboxes, and any file that begins like a message): every
  attachment under its own name, forwarded messages, messages signed in one piece,
  and the page a message shows. An attachment that Windows runs is `medium`
  (`document_runnable_file`), as in saved Outlook messages.
- **Pages saved in one file** (`.mht`), also when they are called `.doc`, which Word
  opens all the same, and the macros that are in them as `ActiveMime`.
- **`winmail.dat`**, which is what others get when Outlook sends its own format.

### Read as mail programs read

They do not agree on what is broken, and a message can show a scanner one thing and
its reader another. What any of them would open is opened: two encodings are both
tried, a mark between the parts that is not the one announced is found, as are parts
after the last one and files written into the text (`uuencode`). Of several names for
one attachment, the one that Windows runs counts.

Of 40 harmless messages built like attacks 29 were held, and all are now. Of 923
harmless files from the tests of eleven mail libraries 8 are held, for a program or
a batch file attached, or for being broken on purpose; of 699 more from other
projects, not looked at until the end, one is, and it is damaged.

Not read, and said: encrypted messages. Not read: messages sent in several pieces,
and archives with a password, even when the message gives it.

Compared with Python's own mail parser and with tnefparse: the same parts, or more
where those give up. About three million damaged messages found one error, fixed.

## Version 0.7.53 - old Office files

Started as DDE links in `.xls`, the last thing open on the list for Office. Two
sets of harmless files, 2,511 of them, showed that there was more to do: many
were held for nothing, and what they carried was not opened.

### Found now

- **DDE links in a plain `.xls`**, of Excel 5 to 2003. One that starts a command
  is `medium`, as in the other formats.
- **Documents that are encrypted and open without asking.** Office tries two
  passwords of its own before it asks for one, so a file can be unreadable to a
  scanner and open with a double-click. Those are decrypted and read: Office 2007
  and later, and workbooks before that in all three ways there were. That alone is
  `low` (`ole_opens_by_itself`), for Excel itself makes such files when a sheet is
  write-protected. What is inside counts for what it is.
- **Files in a document**: those shown as an icon, the attachments of an Outlook
  message, and documents and objects in Word, Excel and PowerPoint files. A file
  that Windows runs is `medium` (`document_runnable_file`), by the name it is
  opened under, which need not be the one that is shown.
- **Equation Editor objects**, with a font name or matrix larger than there is room
  for: `high` (`equation_exploit`). Others are `low`.

### Less said for nothing

- **Pictures, themes and encrypted parts of a document are random for a reason.**
  Each is read to its end, and only what belongs to it is left out: something behind
  a picture, or with nothing but the first bytes of one, is found as before.
- **Macro source and compiled macro are compared line by line.** Blank lines at the
  end, and comments that go on over several lines, made harmless modules look
  changed. The same comparison finds lines taken out that the count alone did not.

Of 1,803 harmless test files for Office readers 224 were held, and 67 are now.
Those are drawings of Visio, whose packed streams are not read yet, broken files,
and files made to look like attacks. Of 708 others, not looked at until the end,
52 were held and 2 are now.

Not read, and said: documents with a password of their own. Not read yet: documents
kept as folders inside a document, and the streams that Visio packs.

The ciphers were compared with other implementations of them, and what was
decrypted with msoffcrypto-tool, byte for byte. About 100,000 damaged files found
no error.

## Version 0.7.52 - virtual disks and UDF

Windows opens a disk image with a double-click, and what is in it comes without
the mark of a file from the internet. Three kinds of it were recognised and not
opened. They are now, and two ways past the ones that were are closed.

### Opened now

- **VHD and VHDX**, of fixed size and growing, with the partitions on them (MBR,
  the partitions in an extended one, and GPT). A VHD of fixed size was not even
  recognised, for its mark is at its end.
- **NTFS**: files in many pieces, files packed by NTFS or by `compact /exe`, which
  look like zeros to a reader that does not know them, and named streams.
- **exFAT**, and a FAT volume that does not say that it is one.
- **UDF**, on its own or beside ISO 9660.
- A plain copy of a disk, and of an NTFS or exFAT volume.

### Closed

- **An image can hold two trees of files**, one of ISO 9660 and one of UDF, and
  Windows shows the UDF one. Only the other was read, so an image could show a
  text here and a script to whoever opened it. Both are read, and what Windows
  does not show is marked `not_shown`.
- **The first bytes of an image can be anything.** An `.iso`, `.img` or `.vhd` that
  began like a program or a ZIP was taken for one. It is opened as an image as
  well, as Windows does by its name.
- **What runs is opened first, wherever it is on an image.** Files were listed
  up to 10,000, and a program behind that many texts was not among them.
- What is in a hidden folder counts as hidden, in every kind of image. So does a
  named stream, other than those Windows itself puts on files.

### Less said for nothing

- A program on an image could make a rule match on the image as well, for two of
  its bytes are somewhere in any large file. Where the longer strings of the rule
  are is what counts now.

Not read, and said: what a difference disk leaves to the disk it is based on, the
log of a VHDX that was not closed, volumes locked by BitLocker, files encrypted by
Windows, and discs written in sessions.

Read back byte for byte from volumes made by ntfs-3g, exfatprogs, mtools,
genisoimage, pycdlib, wimlib and qemu-img: 30 combinations of disk, table and file
system. About 210,000 damaged images found two errors, both fixed.

## Version 0.7.51 - what a package says in pieces, and quicker cabinets

### MSI packages

Text in a package is put together by Windows Installer before it is used:
`[NAME]` is what a property holds, and `[\x]` is an x. A command could so be kept
in pieces that say nothing one by one, or have a letter of each word in
brackets, and neither the rules for scripts nor those for settings knew it. Of
six harmless packages built to download and run something out of sight, one was
held. Now all of them are.

- **Text is put together first**, for commands, the arguments of a service or a
  shortcut, and the keys, names and values of the registry. A property that is
  set to something else on the way is read both ways.
- **A file put in the startup folder** is counted by `msi_starts_by_itself`, by
  the folder's name or by where it is, and so are **drivers** and **the command
  for when a service fails**.

Read from 35 ordinary packages, the tables have the same rows as `msitools` finds,
and none of the packages is newly held. None of them has a service in the table
for those, not even the ones that install a service or a driver: they run a
command for it, which is read.

### Cabinets and help files

- **LZX is unpacked two to six times as fast**, with the same bytes from 22 real
  streams. A Visual C++ package takes 5 seconds where it took 6.4.

### Checked for the first time

- **A real IExpress package**, Microsoft's web installer for DirectX: its files
  and what it starts are read as they should be.
- **Ctrl+C on Windows**, with a real key press in a window of its own. It ends a
  scan at once, with one process or several. The test suite presses it too now.

## Version 0.7.50 - RAR 2, and a scan that could wait for ever

### `--jobs`

A scan of several files at once could hang, for good. When one of its processes
was ended in the middle of sending a result, by Ctrl+C or by the computer for
want of memory, the other half was waited for without end. It is not any more: a
scan that is stopped stops, and one that lost a process goes on, with that file
done again by itself.

### RAR

- **What RAR 2.0 to 2.8 packed is read**, which was the default until 2002 and
  which WinRAR still opens: its method for files and its other one for sound,
  solid archives, on their own, behind a program and in parts. Of RAR only what
  version 1 packed is left, and that is said.
- **The script of a self-extracting RAR 2.** It had its comment inside the first
  header, and what the archive starts by itself (`sfx_starts_by_itself`) is read
  from there too.
- A RAR of any version that is cut short could end in a few bytes that were not
  in it. They are left out.

No program makes these archives any more, so a packer was written to test the
reader, and unRAR 7 was the judge of both: 7,500 files, every byte the same. Two
archives by RAR 2 itself are read right as well.

## Version 0.7.49 - nothing stops a scan, and nothing hides a script

### Update for this one

**A file could end the scan of a whole folder.** A program with a ZIP behind it
in which one field was two bytes long made maltriage fail, and the files after
it were never looked at. It has been so since v0.7.40.

- That field is read as it should be.
- What looks behind a program can fail by itself now, and the rest of the
  analysis goes on.
- An error nobody foresaw costs only the file that made it, in a folder and in an
  archive. The report says the file was not analysed, and the exit code is not
  that of a clean scan.

**200 bytes of anything hid a script.** A batch file with other data behind its last
command, in front of its first or between two was taken for a binary and not
read. Windows goes through one line by line and runs it all the same.

- What Windows runs by its name (`.bat`, `.cmd`, `.vbs`, `.js`, `.ps1`, `.hta` and the
  like) is read as text whatever is in it, for the files written in it too. That
  takes in scripts with comments in an older Russian or Chinese code page, which
  were passed over as well.
- Any other file that begins as text is read as far as the text goes.
- The mark of UTF-16 in front of ordinary text, which makes every editor show a
  batch file in Chinese, is passed over.

### ZIP

- **A ZIP cut into parts**, `a.z01`, `a.z02` and `a.zip`, is read whole from its
  last part, which is the one that is opened, and from its first.
- **A ZIP with something in front of it** is one again. Windows and Word open it,
  and here it was an unknown file. Found by its end, for the names a ZIP or an
  Office document has.
- **A script with a ZIP behind it** is read as a script and has the ZIP opened.

Checked with ZIPs that `zip` cut into up to 14 parts, and with 349,000 damaged
programs, none of which stopped anything.

## Version 0.7.48 - archives cut into parts

An archive can be cut into several files, and most of what is in it cannot be
read from one of them. They are put together now when they lie in the same
folder, or came in the same archive.

- **RAR**, both ways it names them: `a.part1.rar`, `a.part2.rar` and `a.rar`,
  `a.r00`, `a.r01`. The first part reads all of the set. Any other reads what
  begins in it, and goes into the next only to finish its last file, so a folder
  of parts is not unpacked again for each of them.
- **What 7-Zip cuts**: `a.7z.001`, `a.7z.002`, and the same for ZIP and RAR.

A name is only where to look. A file is taken for the next part of a RAR when its
headers say so: its number in the set, and the file that goes on from the part
before. A link is not followed, and nothing outside the folder is looked at.
When a part is missing or is not of the set, what there is is read, and that the
rest is not is said.

The report of a first part therefore says what is in the whole set, and depends
on the other parts being there. `volumes` in it says how many were read.

Checked with sets of up to 134 parts by three versions of RAR and by 7-Zip,
against unRAR on the sets of libarchive and `rarfile`, and with 23,000 broken
ones.

## Version 0.7.47 - what self-extracting archives start

A self-extracting archive can start a program the moment it is unpacked, without
asking. That is how most installers are made, and how malware is given an
ordinary program to arrive in. v0.7.46 said so for RAR. **`sfx_starts_by_itself`**,
`low`, says it for the others too: how many programs, whether the window is
hidden, and whether anything is shown at all.

- **7-Zip**: the settings its module reads, `RunProgram` and `ExecuteFile`, looked
  for where the module looks, which is anywhere in the first 2 MB. The modified
  module most installers use can hide a window (`hidcon:`) and delete itself
  afterwards. With no settings, 7-Zip's module starts `setup.exe`, and that is
  said as well.
- **IExpress**, which comes with Windows: the commands in its resources.
- **ZIP made by WinRAR**: the script in its comment.

What they say is a member, `archive settings.txt` or `package settings.txt`, and
read like any script: a PowerShell command that downloads something and runs it
is held as one. That works for an archive with a password too, because the
settings are not encrypted.

Checked with 7-Zip's own module and with both of the modified one, and against
the source of the first. No real IExpress package was at hand: that part is
written from what others have published about the format.

### Small texts

A file under 256 bytes is no longer called random (`high_file_entropy`). In a few
dozen bytes hardly any letter comes twice, so an ordinary sentence was.

## Version 0.7.46 - RAR files are opened

RAR is what malware is mailed in when a ZIP would be opened by the mail
filter. Until now one was recognised and nothing more. It was put down to
needing somebody else's decompressor; the methods are written out here
instead, in plain Python, with nothing to install and nothing run.

- **RAR 3 and 4, and RAR 5 to 7**, on their own, behind a program and inside one.
  Each file is analysed as a member and checked against the CRC-32 or BLAKE2
  the archive gives for it.
- **All the ways RAR packs**: its two LZ methods, the text method PPMd, solid
  archives, and the filters for programs, pictures and sound.
- **PPMd in 7z** is read with it, which was the last method 7-Zip offers by itself
  that was not.

### What is used against the person who opens one

- A file can have a hidden data stream, and WinRAR before 7.13 wrote one
  wherever its name said (CVE-2025-8088). Streams are members now, and a name
  that leads out of its file is **`archive_path_traversal`**, `high`.
- **`archive_folder_decoy`**, `medium`: a file and a folder of the same name, with a
  program or script named after the file in the folder. WinRAR before 6.23 ran
  that when the file was opened (CVE-2023-38831). Looked for in every archive.
- **`sfx_starts_by_itself`**, `low`: a self-extracting RAR says in its comment what
  to run once it is unpacked, and whether to show anything. How many and
  whether it is silent are said, and the script itself is a member.

### What is not read, and said

Anything with a password. What RAR 1.5 and 2 packed, from before 2002. A file
that begins in another volume of a set; one that ends in another is read as far
as it goes. RAR takes about a second for 8 MB, and for 150 KB of what is packed
with PPMd, under the same limits as everything else.

### Checked against

unRAR, on the test archives of libarchive and of Python's `rarfile`, 157 of
them: every file both can read is the same. 3,342 files packed by four versions
of RAR with 60 different settings: every byte is right. Broken archives, over
300,000 of them, cost nothing but themselves. One that is cut short gives what
there was and nothing made up. Complete reports on 12,780 ordinary files are the
same as before.

A file in a 7z or an Inno Setup installer that does not read no longer keeps the
memory it was unpacked with until much later.

## Version 0.7.45 - envelopes Shadowfax can read

Shadowfax refused every envelope maltriage wrote: "unsupported envelope version
'0.2'". maltriage wrote a draft of its own while Shadowfax and ai-recon-agent
settled on Findings Envelope 1.0. It writes 1.0 now.

**If something of yours reads `--envelope`, its fields have moved:**

| Before | Now |
|---|---|
| `emitter.name` | `source.tool` |
| `observed_at` | `generated`, in UTC with a `Z` |
| `summary` | `title` |
| `evidence`, a list | `evidence`, one line; the list is `data.observations` |
| `source` of a finding | `data.extractor` |
| `discriminator` | `data.discriminator` |
| `mitre`, a list | `mitre`, one string; the list is `data.mitre` |

- **Every finding has an `id`**, the same in every scan of the same file, so
  Shadowfax knows one it was given before.
- `severity`, `contains`, `contained_in` and `incomplete` are still written.
  Shadowfax passes over them.
- Still no path and no filename.
- The tests give what is written to Shadowfax's own validator, and CI runs them
  with a checkout of it.

Reports, findings and exit codes are the same.

## Version 0.7.44 - large installers, quicker

The slowest installers took most of a minute since their files are opened. Four
of them, the same computer, before and after:

| Installer | Before | After |
|---|---|---|
| 57 MB, OpenSSL and its libraries | 39 s | 21 s |
| 117 MB, a .NET application, twice | 52 s | 36 s, and 60% more of it read |
| 24 MB, Visual C++ | 7.3 s | 5.9 s |
| 3 MB, AutoHotkey | 6.7 s | 5.2 s |

- **A string with nothing in it is passed over in one go.** Most strings in a
  program are like that, and each was put through every rule. One that was read
  in the same file already is passed over too, unless there was a secret in it.
- **The same file twice is analysed once** and reported for both. An installer for
  two systems has most of its files twice; they no longer use up what may be
  unpacked, so more of it is reached.
- `pefile` had Python look through everything in memory after every program.
  What it was looking for is let go of instead.
- UTF-16 strings are found in about half the time.

Nothing is found that was not, and nothing is missed that was found: complete
reports on 12,780 files, 4,604 programs among them, are the same to the letter.
Memory is the same.

## Version 0.7.43 - what an MSI leaves behind

### What starts later

A package can have a program start with Windows without running anything while
it installs: it says so in its tables, and those are read now.

- **`msi_starts_by_itself`**, `low`: services that start with Windows, programs that
  start when somebody signs in, shortcuts in the startup folder. Kinds and
  counts. A great many ordinary packages are for exactly that.
- **`msi_takes_over`**, `medium`: the package has Windows start one program in place
  of another, start one when another ends, or load a library into every
  program; changes what starts at sign-in in place of Windows' own; gives it a
  package of its own for passwords; or has Defender leave a folder out or stop.
- The command lines among them, and those of every shortcut and service, are a
  member, `startup.txt`, and read like any script: a hidden PowerShell command
  in a Run key is held as one.

The tables are read by what the package says their columns are. On 29 ordinary
packages every table reads and nothing is held that was not. None of those has
a service or a Run key, so those two are tested on packages made for it.

### Ctrl+C on Windows

With `--jobs`, a scan on Windows heard Ctrl+C only when the file it was waiting
for was done. It is heard at once now.

## Version 0.7.42 - what the sandbox tests found

The installer reading of v0.7.40 and v0.7.41 was attacked in a sandbox: every
system call of a scan was watched, scans were interrupted and starved, and a
harmless program that this tool holds was hidden in installers in every way
that leaves the installer working.

### What got through

Ten of 37 tricks did, because an archive was looked for in one place, once.

- **A program is searched whole for archives** (`carve.py`): a second archive
  behind the first, an installer's data after 512 bytes of nothing, a ZIP with
  64-bit sizes, a 7z in a section, an MSI in a resource. ELF and Mach-O too.
- **A program that is only compressed** is opened: gzip, zlib, xz and bzip2, and
  Deflate in a .NET program's resources, which is how Costura keeps libraries.
- A mark counts only when what follows it holds. When there are more marks than
  are looked at, the report says so.
- **Six containers deep, not three.** A mailed ZIP with a disk image, an MSI in it
  and its cabinet is four before the program. What is packed deeper than six is
  held, as `archive_too_deep`: nothing ordinary here is.
- A file whose name tries to leave its archive is analysed too. It was refused,
  and said to be, and nothing looked at what it was.
- An MSI is known by its tables as well as by its class.

All 37 tricks are held now, with the hidden file itself reached, and so is
every pair of 21 kinds of container (441) and 150 chains of three and four.

### What a stopped scan left behind

- Ctrl+C did not end a scan with `--jobs`, and a scan that was ended left its
  processes running and what it had unpacked on the disk. All of them end now,
  and it is deleted. Ctrl+C says so in a line and not in a traceback.
- What a killed scan leaves is deleted by the next one, a day later.

### What was in the envelope

The name of a file that tried to leave its archive. The envelope carries no
filenames, and now not that one either.

### Also

Visual C++ installers were nearly held again, for packages left unopened when
the budget ran out. Checking strings is about 30% faster, with the same results.

Measured with the whole tool before and after on 4,604 programs, 186 Python
installers, 26 MSI packages and 42,616 text files: no verdict changed. In the
programs, 3,154 files are reached that were 855.

## Version 0.7.41 - Inno Setup, and what an MSI runs

### Inno Setup

Installers made with Inno Setup are opened (`inno.py`). They were recognised
in v0.7.35, and the report said that nothing in them had been read.

The installer has a row for every file, with its hash, and each file is
checked against it. In seven real installers, made with versions 5.3.10,
5.4.2, 5.5.7, 6.0.0 and 7.0.0, all 2,133 files come out with the right hash,
and with the names `innoextract` gives them wherever it can open the
installer, but for one capital letter. The text of the installer's script is a member, and so is the
program that does the installing, which is checked too.

Not read: files under a password, files kept beside the installer, and
versions before 5.2. Versions 6.1 to 6.6 are read by what was seen of the
ones on either side of them, and a layout that does not fit is said not to.

An Inno Setup installer accounts for its own files and nothing beside them,
as a ZIP and a 7z do since v0.7.40. One of a layout that is not read still
accounts for all of it, and says that it was not opened.

### What an MSI runs from its tables

A package can run a command line, or a script, that is in no file: it is in a
cell of its database. Both are read now. Each script is a member under its own
language, and the command lines are one more, `commands.txt`.

### What was held for nothing

- A picture in a web page inside a .NET program. .NET cuts the page into
  strings of 1,024 letters, and the picture's were taken for a payload.
- The names the C# compiler gives a program's constant arrays, which are
  SHA-256 hashes in order, one after another.
- A program whose first stretch of code is as random as a payload, for the
  512 bytes of header in the same window.

Found on Microsoft's and Oracle's own libraries, in one of the installers.

Measured with the whole tool before and after on 42,616 ordinary text files,
4,604 programs, 186 Python installers and 26 MSI packages: no verdict changed.

## Version 0.7.40 - what an installer installs

### What was missed

A program that unpacks itself was recognised and not opened. Of 29 harmless
self-extracting files made around a program this tool holds (7-Zip's own two
kinds, a ZIP behind a program, and NSIS with each of its compressions), none
was opened, and all but the two that were not compressed passed as `low`.

- **A ZIP, 7z or cabinet behind a program is opened**, wherever it starts and
  whichever way its offsets count, and so is a ZIP kept in a section of its
  own. WiX bundles are opened container by container.
- **NSIS installers are opened** (`nsis.py`): LZMA, BZip2 and Deflate, in one
  stream or file by file, 32 and 64-bit. NSIS leaves the checksums out of BZip2
  and a field out of Deflate, so both are read here where Python's own
  libraries stop. Files have the names the installer's script gives them, and
  the strings of the script, with the commands it runs, are a member too.
- **MSI packages are opened** (`msi.py`): their cabinets, and the programs and
  scripts they run while they install. Only their outline was read before.

The 28 without a password are all held now, by the file that deserves it.
Of 36 real NSIS installers, every file comes out whole and by its name.

What cannot be opened says so: Inno Setup's data, RAR, and an archive with a
password on it.

### What was held for nothing

- Of 186 ordinary installers made with Python's old `bdist_wininst`, **184 were
  held** for the ZIP behind them, which starts a little after the program does
  and was taken for a payload. 9 are held now, each for a file inside.
- Of 26 ordinary MSI packages, 13 were held for the random bytes of their own
  cabinets and signatures. 3 are now, for a program inside.

### What an archive accounts for

Random bytes behind a program are not held when an archive accounts for them,
and the archive's outline used to be enough. Now it is where its files are:
bytes between two files of a ZIP, in no stream of a 7z, or in a file that is
encrypted or packed in a way nothing here reads are judged for what they look
like. A self-extracting file with a password is held for that reason.

### Several files at once

`scan` and `corpus` take `--jobs N`. Each file is analysed in a process of its
own, and the output is the same in the same order. With two at once, 186
installers take half the time. `--jobs 0` is half of the processors; the
default is still one. A file that ends its process, by using all the memory
there is, costs only itself, and is reported as not analysed.

A file that another program has locked no longer ends the scan of its whole
directory. It is reported, and the scan exits 2 if nothing else was found.

Measured with the whole tool before and after: on 42,616 ordinary scripts,
pages and data files no verdict changed, and on 4,604 programs one did:
ExifTool, which is no longer held for the ZIP behind it.

## Version 0.7.39 - checked against other tools

Every fact this tool states was compared with what an unrelated tool says of
the same file: LIEF on 4,604 Windows programs, `readelf` on 700 Linux ones,
7-Zip and `tar` on archives made for it, and Python's own arithmetic.

Hashes, sections, timestamps, entry points, .NET, TLS and debug information
agreed on every program, section entropy to the third decimal, and 1,581
differences over overlays were signatures, which are not one. The rest were
faults here, and are fixed:

- **Imports after the first 8,192 were not reported**, nor were the libraries
  they are from. `pefile` stops there, so 8,192 imports of nothing hid what a
  program can do. The table is now read directly when that happens: 34,103
  imports in the longest. Exports past 4,096 are counted too.
- **The libraries an ELF needs were missing** when its string table was over
  256 KiB: 6 of 700.
- A program with a signature table that holds no signature was `signed`.

### 7z, and its relations

- **7z archives are opened.** They were recognised and left, because unpacking
  one was thought to need a decompressor this tool does not take. LZMA and
  LZMA2 are in Python, and so are all of 7-Zip's filters for programs but one,
  which is written out here. In 16 settings of 7-Zip every file comes out with
  its own hash. PPMd is not read, and an encrypted archive says so.
- **XZ, BZIP2 and, on Python 3.14, Zstandard** are opened as gzip is. Until now
  a `.tar.xz` said nothing at all, not even that it had not been read.
- **Deflate64** in a ZIP is read. Windows opens such a file by double-clicking.

A 7z is one long stream, so what is worth opening is chosen before any of it
is: with more files than the budget has room for, what runs comes first.

### Strings in a table

The obfuscator most used on JavaScript moves every string into an array,
shuffles it, and asks for each by a number, with base64 or RC4 on top. Of 60
harmless scripts it made at ten settings, 15 were held. `tables.py` puts the
strings back where they are used, by reading and not by running: 60 of 60 are
held now, and all 102 that two older versions of it made. Ordinary code put
through the same settings, 162 files, is not held.

A script that keeps its strings in such a table and names something that
starts programs is `script_hidden_command`.

### Also in scripts

Sums of plain numbers are worked out, `-bxor` included, and checked against
Python's on 72,000 of them. The letters PowerShell can take from
`$env:ComSpec`, `$PSHOME`, `$ShellId` and its preferences to spell a command
are known, and so are batch slices such as `%a:~3,1%`.

Measured with the whole tool before and after on 42,616 ordinary scripts,
pages and data files and on 4,604 programs: no verdict changed.

## Version 0.7.38 - a script taken apart

### What was missed

An obfuscator changes how a command is written and not what it is. `IEX`
becomes `'I'+'EX'`, or `I`E`X`, or three numbers, and no line of the script
has a word any rule looks for. Of 36 test scripts taken apart the ways the
public tools do it, 10 were held, 7 of them only by a YARA rule for the first
letters of a program in base64.

### The change

`folding.py` puts the strings of a script back together: strings joined with
`+` or `&` or added a line at a time, PowerShell ticks, `-f` and `[char]`,
VBScript `Chr`, JavaScript `fromCharCode` and escapes, batch carets and `set`,
names given one constant, lists of character codes, and commands written
backwards or in base64. Up to three times over, because they are used on top
of each other. Nothing is run or evaluated: each spelling has one fixed
rewriting, on a text of bounded length.

The rules a script is read by are then asked again:

- a dropper's shape that is only there once the strings are together is
  `script_dropper`, `medium`, and says so;
- a command such as `WScript.Shell` or `powershell` that is only there then is
  `script_hidden_command`, `medium`. It was written so that a search for it
  finds nothing.

Files written in text are looked for in the same way, so a program cut into
strings of any length, with a letter between them, with a letter replaced, or
written as character codes is `program_as_text`. Random-looking data that only
appears when strings are joined counts in what Windows runs and nowhere else.

35 of the 36 are held now. The last has a letter in every three with nothing
in the script that takes it out.

Measured with the whole tool on 42,616 ordinary scripts, pages and data files,
before and after: no file changed verdict, and `script_hidden_command` is on
none. Text files take about 40% longer to read; programs do not.

### Also

- The suite passed on GitHub on its first run: Windows, macOS, Ubuntu, Debian,
  Fedora, Arch and ARM.

## Version 0.7.37 - what a script carries

### What was missed

Most of what is mailed today is a script or a web page that carries the next
stage as text and puts it back together when opened. Of 140 test files, a
harmless program or random bytes written ten ways in fourteen kinds of file
(PowerShell, VBScript, JavaScript, batch, HTA, HTML, SVG, Python, shell, XML,
text, shortcuts, Word documents), 14 were held, all by one YARA rule for one
spelling. Without `yara-python`, none. The reading of encoded text added in
v0.7.34 and v0.7.36 looked only inside programs.

### The change

`written.py` reads text of any kind for files written in it: base64, plain,
in pieces, backwards or with its characters escaped, hexadecimal, and lists of
numbers. It is asked what it stands for:

- a program, as it is, compressed or XOR-ed: `program_as_text`, `medium`, in
  any kind of file, and the program is opened and analysed as a member;
- an archive, a document, a disk image or a script: `file_as_text`, `info`,
  and opened the same way, so that what it does is said about it;
- random-looking data of no known format: `encoded_data`, `medium` in a
  script Windows runs and `low` in other text;
- any of these in a page that builds a download from its own text:
  `html_smuggling`, `medium`.

Pictures, fonts, WebAssembly, sound and certificates are what text in a page
is for, and are read to their end before they are taken for that.

110 of the 140 are held now. The other 30 are random bytes in plain text,
XML, a shortcut's tail and JavaScript that asks for nothing of Windows, all
reported at `low`.

Measured on 42,616 ordinary scripts, pages, style sheets, documents and data
files from 40 public repositories and 144 npm packages: 2 are held for this.
One is a list of test programs in hexadecimal, and one a certificate altered
on purpose in PowerShell's own tests.

A program written as text in a program is `program_as_text` too. Being
ordinary code it is not random-looking, so in hexadecimal, as numbers or
backwards nothing said anything about it.

### Also: scripts that run what they decode

`script_dropper` knows six more shapes: PowerShell loading an assembly from
base64 or running what it decompresses, `certutil` decoding to a program,
Python and JavaScript running what they decode. None of the 42,616 files has
any of them. A long script is now read at both ends, not only the first MiB:
code can come after the payload.

### Also: what repeating every scan with small changes turned up

2,276 files were scanned again in other block sizes, under other names and
with zeros after them. The first two changed no verdict. The third did:

- 5,000 zeros after a script made it a binary, and it was not read;
- a program for Linux whose header points past its end is `no_section_headers`
  until zeros are added there.

### Also: v0.7.36 on Windows

One of its tests failed there, rightly. The last of many strings was dropped
when it was under 48 letters, so an archive lost its end; 23 of 100 sizes did
it, and Python on Windows compresses to one of them. v0.7.36 was not published
on its own. The suite is now also run with the compression library Windows
has, and on GitHub at every push.

## Version 0.7.36 - a payload written some other way

### What was missed

A program carrying an encrypted payload as text was held only when the text
was one run of base64. The same payload as hexadecimal, in the URL-safe
alphabet, in base85, cut into short strings, as a list of numbers, as UUIDs,
IP or MAC addresses, with a zero after every byte or as two halves of each
byte was said to be nothing, wherever in the program it was put. Several of
these are what published loader generators write.

### The change

`encoded_data` (`medium`) now covers all of them, in ASCII and UTF-16, across
the strings of a .NET program too. Text is read back and judged as the bytes
it stands for, 4 KiB at a time, so that what lies beside it does not matter.
Base85 is judged as it stands: every program has an alphabet of its own for
it, and nothing written is that even.

Measured on 4,604 distinct Windows programs from 416 public packages (10.4
GB), a set scanned for the first time for this release: 4 hold base64 that
v0.7.35 holds already, and the new shapes add none. What they had to be told from:

- tables of 16-bit numbers and lists of hashes, which are as random as a
  payload but small, or go up in equal steps;
- PySide's own Python files, a ZIP in base64 strings. An archive in text is
  judged by its files: one that runs, is encrypted or is random-looking
  itself makes it a payload;
- character set tables in the `iconv` library, as even as base85, where every
  other letter hardly changes;
- a 12 KB font in base85 in the Dear ImGui library, by its size;
- WebAssembly in base64 in Node.js, random-looking for 11 KiB at most.

Letters added after a base64 payload to bring its average down no longer
hide it. The search is linear in what it reads: an earlier draft of one
pattern, tried again at every letter, took 80 s over 100 KB.

Still not held: a payload written as words, one with something other than
zeros between its bytes, strings of under 48 letters, base85 under 16 KiB,
numbers under 8 KiB and zeros between under 16 KiB.

The extractor's data changed with it: `base64_payloads` is `payloads`, and
each span and the finding's evidence say which form it was written in.

### Also: a full disk is not a clean file

With no room to unpack an archive the report said `incomplete` and the exit
code was 0, the same as for a clean file. A scan this computer cut short now
exits 2, unless something was found, which is still 1. That covers a full
disk, no memory, no temporary directory, and members an antivirus removed
before they were read, which Windows users will see most. A member that does
not fit costs only itself: the ones after it are still unpacked. Reports
list what was cut short in `unfinished` (schema 1.8).

Error texts in the JSON report could quote the temporary directory. The
envelope had them removed; now they are not written.

### Also: installing on Linux

- `setuptools>=68` was wrong: the package's licence field needs 77.
- Python 3.8 failed on a `TypeError`. It is told that 3.10 is needed.
- The README says how to install on Ubuntu, and which versions were tried.

## Version 0.7.35 - a big payload, and archives that do not hold together

### What was missed

A small program with random-looking data appended was `high_file_entropy`,
`low`: 2 of the 6 loader-shaped test programs still missed. Nearly every
installer has that shape, so the shape alone cannot be the finding.

### The change

An installer has to find its own data, so the data says what it is and how
long. `installers.py` asks for that, by lengths and checksums that have to
agree: NSIS, Inno Setup, WiX Burn, 7-Zip, RAR, cabinet and ZIP, beside the
PyInstaller archives and carried programs already read. What is left of the
overlay is looked at window by window, and 64 KiB or more of it as random as
encrypted data (`pe_unexplained_overlay_bytes`) is `unexplained_overlay`,
`medium`. Data after an installer's own is judged the same way.

Measured before it was built, on 59 distinct programs from a Downloads folder
and 1,955 from Program Files: 26 of the 30 such overlays are accounted for.
The other four are two signed programs nothing here recognises, one held
already, and an Inno Setup installer whose table's checksum does not hold.
Checked against real NSIS, 7-Zip and ZIP files and the 51 RAR archives of the
`rarfile` project's tests: 46 end where the reader says, two have encrypted
headers, two are volumes of a set, and one is a RAR 2 variant it cannot walk.

A payload inside a well-formed installer is that installer's data, and is not
opened here.

### Also: a picture in base64 that starts a letter late

`encoded_data` held 5 ordinary programs, not the 2 measured. .NET writes a
string's length before it, and the length can be a base64 letter, which
shifts what the run decodes to; and icons were not read as pictures. A run is
now tried from each of its first four letters, and an icon has to be covered
by its frames, the hot ones PNG.

### Also: what attacking the tool turned up

Some 345,000 damaged files, made from 1,536 of 21 formats, gave no crash, no
hang, no file left behind and no path in an envelope, and 27 files built to
use up time or memory stayed inside the limits. Traced over 1,591 samples,
the tool started no process, opened no connection and wrote only to its own
temporary directory; a test now asks the interpreter for the same on every
platform. What did work, all of it older than this release:

- One changed byte in any member of a ZIP left the whole archive unopened and
  the report at `info`, beside a dropper that other programs extract. So did
  a wrong checksum, two names for one file, a ZIP joined to another, a file
  the directory leaves out, no directory at all, and in gzip a wrong checksum
  or anything after the end: 13 of 20 malformed archives hid what was in
  them. `zips.py` reads each member by the header beside its own data, keeps
  what can be read of one that is damaged, and looks for files the directory
  does not list (`archive_unlisted_files`, `low`). Every one of the 20 is now
  opened. A TAR is read past a header that does not hold, too.
- 1,500 text files in front of a dropper in a ZIP, TAR, cabinet or disk image
  used up the budget, and the dropper was never opened: 47 of 60 files the
  gate held were let through. When the budget does not cover a container,
  what Windows runs is now opened first, then documents and archives, and
  the last quarter is kept from the rest for what the opened files hold.
  Files of those kinds that were still not opened are counted, as
  `archive_unopened_files`, `low`.
- A program padded with zeros past 512 MiB was not parsed. What the PE and
  ELF parsers read does not grow with the file, so they have ceilings of
  their own (`pe_max_parse_bytes`, `elf_max_parse_bytes`, 4 GiB).
- 145 bytes of ZIP could ask for 4 GiB of memory, by naming the size of an
  LZMA dictionary; and a damaged TAR was tried as LZMA, with its first file's
  name read as the header. A dictionary is now no larger than what is read,
  and a TAR is opened as a TAR only.

### Not found

Payloads written as hexadecimal, URL-safe base64, base85, lists of numbers,
UUID or address strings, words, or with quiet bytes between the random ones.
How often ordinary programs carry those is measured with this release.

## Version 0.7.34 - a payload written as text

### What was missed

14 of the 64 loader-shaped test programs carry random bytes as base64 and
raised no more than `secret_candidate`, `low`. Base64 of encrypted bytes is
three quarters as random as the bytes, so the entropy pass passes over it.

### What it would cost

Measured before it was built: of 1,955 distinct programs in Program Files, 2
carry a base64 run that decodes to 4 KiB or more of random-looking data of no
known format. Of 59 in a Downloads folder, none does. Certificates, pictures,
text and tables in base64 are common, and are not that.

### The change

A new stream extractor, `encoded`, decodes each base64 run in a program that
stands for 4 KiB or more (`base64_min_decoded_bytes`), ASCII or UTF-16, line
breaks allowed, and judges the bytes. As random as a hot window and not a
picture walked to its end, they are `encoded_data`, `medium`. A program is
looked at every 1 KiB and read in full only where that lands in text, so most
of a file costs next to nothing.

Not found: the URL-safe and other alphabets, a payload in pieces shorter than
the limit, and base64 of data that is not hot. A whole program in base64 is
still the `base64_encoded_pe_header` YARA rule's.

### Also: a clean carried program no longer holds its host

v0.7.33 opened carried programs, but the entropy pass still counted their
hot bytes against the program around them. A Windows DLL kept after the last
section, in a section of its own or past a virtual size held its host for
the DLL's own signature: 6 of 16 test programs carrying a clean one. A hot
window that is half or more in a carried program is now that program's, and
is judged in its own report by where it is there (`hot_in_members`). Only
when every program found will be opened: with recursion off, at the depth
limit or without the budget for them, nothing is explained.

### Tests

21 new cases, among them: every way a run is written; the shortest one at
every place it can lie; pictures, and a payload after one; runs across blocks
and too long to wait for; a payload beside a carried program; a program that
will not be opened.

A test given a long value is now named after its size, not the value: two of
the new ones had names past the 32,767 characters Windows allows in an
environment variable, where pytest keeps the name, and could not start there.

## Version 0.7.33 - a carried program is opened

### Why

v0.7.32 says when a program carries another one, and holds it only when the
carried one is hidden under a key. One stored as it is stays `low`, because
ordinary software does it: 11 of 63 programs in a Downloads folder and 8 of
2,000 in Program Files. What tells a dropper from an installer is what the
carried program is, and nothing looked.

### The change

Each program `embedded` finds is opened as a member, as the files in a ZIP
are: "program N.exe" or "program N.dll", analysed as a file of its own, under
the budget and depth limit every container shares. One hidden under a key is
decoded first. A program that carries a loader is now held because of the
loader; one that carries a clean library is not.

- Where a carried program ends is read from its own section table, and its
  certificate table when it has one. What an unsigned one carries after its
  sections is not included, because nothing tells it from what follows.
- One inside another is left for the outer one's analysis. One inside an
  archive that is already opened is that archive's member.
- One that runs past the end of the file is analysed as far as the file goes,
  and the report says so.
- `archive.embedded_programs` counts opened, nested, cut short and
  unreadable. The key is used and never reported.
- `archive_recursion` off turns this off too.

### Tests

19 new cases, among them: the member is the carried program byte for byte
under every key length; a program longer than one block; a signed one with
data before its signature; one inside another; one in a ZIP already opened;
headers that lie.

## Version 0.7.32 - a program hidden inside a program

### What was missed

Of the 64 loader-shaped test programs, 16 carry a Windows DLL XOR-ed with one
byte. The 2 in the certificate table are held since v0.7.31; the other 14
raised nothing at all, because XOR with a short key leaves data no hotter
than the code it came from.

### The change

A new stream extractor, `embedded`, looks for a whole program inside a
program. Two bytes encoded with the same key byte keep their difference
whatever the key is, so the sentence linkers put in every DOS stub is
searched for by the differences of its bytes sixteen apart, once, for every
repeating key of 1, 2, 4, 8 or 16 bytes. Finding it gives the key, and the
hit counts only when the bytes before it decode to a DOS header that points
at a PE header that makes sense. An encoder that leaves zeros and its own key
byte alone is followed too.

- `encoded_program`, `medium`: a program under such a key.
- `embedded_program`, `low`: a program stored as it is, which installers do.

It adds about 3 ms a MiB, in the pipeline's one read, and is limited to
programs (`embedded_program_families`). Base64 is left to the
`base64_encoded_pe_header` YARA rule, which already holds a program in base64
wherever it is kept. Not found: a program whose DOS stub was removed, keys of
other lengths, and encodings other than XOR. The key is never reported, only
its length.

### Also

The entropy pass skips a signature up to its 8-byte boundary. v0.7.31 scored
the up to 7 bytes of padding, which belong to no section, and so moved one
Program Files program's last hot window out of the section it is in and held
it.

### Tests

26 new cases: every one-byte key; each key length; both linkers' sentences;
zeros and the key left alone, including when the key is `M` or `Z`; the
sentence without a program; six headers that make no sense; programs across a
block boundary; a flood of sentences; the padding.

## Version 0.7.31 - what a certificate table carries after the signature

### What the test programs found

64 harmless loader-shaped test programs (8 places a payload is kept, 4 ways
it is encoded, a small and an ordinary host) were held 22 times. Eight of
the misses had the payload inside the certificate table, after a real
signature copied from a signed program: nothing fired at all, whatever the
encoding. Since v0.1 the entropy pass skipped the whole table, because a
signature is random by nature, and the table's length is a field the file
sets. Windows checks the signature without bytes after it unless its strict
padding check (EnableCertPaddingCheck) is on, so they can be changed or
added without breaking it.

### The change

`signature_extent` reads the first WIN_CERTIFICATE entry's DER header and
returns how long the signature really is. The entropy pass now skips only
that (`signature_range`, read through the pipeline's handle); everything
after it in the table is scored like any other byte. A signature whose DER
cannot be read (not a SEQUENCE, indefinite length, longer than its entry)
excludes nothing, so making it unreadable buys a payload nothing.

The certificate data now has `signature_bytes`, `after_signature_bytes`,
`after_signature_zero` and `after_signature_entropy_ratio`. A new finding,
`data_after_signature`, names non-zero bytes after the signature beyond the
alignment padding: `medium` from `pe_after_signature_bytes` (16 KiB), `low`
below, since some installers write a download tag of a few hundred bytes
there. `certificate_range` still names the whole table for the overlay and
PyInstaller checks, which need where it starts.

The `build_certificate` fixture now wraps its names in a DER SEQUENCE, and
`build_signature(content, after)` builds an entry with bytes after its
signature.

### Tests

Nine new: the signature's length from its DER (short and long forms);
unreadable signatures; a plain signature carries nothing; random bytes
after it are scored and held; XOR and base64 payloads after it are held by
size; a download tag is low; zero padding is not named; an unreadable table
is scored whole. Four tests now build a real signature entry instead of
random bytes, and expect the exclusion to be the signature's length. Six
mutants each fail a test.

## Version 0.7.30 - data a section carries past what is mapped

### What the drills found

Nothing left in the hot sections that still hold Program Files programs
decodes: no LZMA, zlib or deflate at the start of any unexplained resource
or hot run, or after a custom header of up to 256 bytes, and no format
header. What is left there is data of no format this tool can read.

All 4 programs held in Downloads by `section_entropy_high` alone are signed
and have a resource section that is almost all bytes on disk past the
section's virtual size: 1 to 16 MiB at 0.99 of random, with no header,
which the loader never maps and the program must read from its own file.

Building that shape showed a gap. A payload placed past the virtual size of
a large ordinary section was held only `low`: the entropy pass counted it as
inside a standard section, where compilers keep constants. The same payload
appended as an overlay is `medium`. Hiding it inside a section was the
better place.

### The change

A section's range for the entropy pass now ends where the loader stops
mapping it: its virtual size rounded up to a page (the file's own
SectionAlignment is not used, because the sample sets it), or its raw size
when the virtual size is zero. A hot window past that is outside the
program's standard sections, as an overlay's is.

Each section now reports `unmapped_bytes` and, when there are 256 or more,
`unmapped_entropy_ratio` over their first MiB. A new finding,
`unmapped_section_data`, names sections carrying at least
`pe_unmapped_section_bytes` (4096) such bytes: `low` when they are at the
section threshold, `info` otherwise. All-zero padding is not named. The
fixture's fourth section element may now be smaller than the body.

### Tests

Eight new: the mapping rule; a section's span ends where mapping does; a
payload past a cool section's virtual size is held medium and named low; the
same payload mapped stays low; a stub with most of the file past its virtual
size is held; padding is not named; quiet data is information; a huge
SectionAlignment does not stretch what is mapped. Mutants: the span ending
at the raw size, no page rounding, naming zero padding, and naming quiet
data low each fail a test.

## Version 0.7.29 - nothing left behind for a scanner to find

### What happened

Malwarebytes reported three files in pytest's temp folder as
Malware.Heuristic: the `a.exe` fixtures of three tests that build
deliberately odd PEs (no imports, a random writable and executable section).
They were left by one run eleven days earlier, along with twelve other test
directories, although `tmp_path_retention_policy = "failed"` should have
deleted every passed test's directory. pytest deletes with errors ignored,
and on Windows a file an antivirus engine has open to scan cannot be
deleted, so a test torn down milliseconds after writing an executable can
leave it behind without a word.

### The change

`tests/conftest.py` removes a passed test's directory itself before pytest
does, retrying a held file for up to two seconds. A failed test's directory
is kept, as the policy says. Nothing in maltriage changes.

### Tests

Two new: a directory refused three times is removed on the fourth attempt;
one refused for good is given up on after the retry time. Checked by hand
that in a run with a failing test, the passing test's files are gone and the
failing test's are kept.

## Version 0.7.28 - managed resources after padding

### What the run found

v0.7.27 released 13 programs in Program Files (3.0% to 2.4%, as expected)
and 2 of the 3 ordinary .NET test programs it was expected to. The third,
three libraries compressed with raw deflate the way bundlers embed them,
stayed held with the section exactly as hot as before: only the first two
libraries had been read.

The C# compiler pads each managed resource to 8 bytes. maltriage read the
next length straight after a value, so after the first value of odd length
it read the padding and part of the real length as one huge number and
stopped. Every value after that one was never looked at, in any .NET
assembly with more than one managed resource. The drill behind v0.7.27 had
the same walk, so its count of programs with "a third or less explained"
may include programs whose later resources were never read.

### The change

After each managed resource the reader moves to the next 8-byte boundary,
when the bytes skipped are zeros and the length found there fits in what is
left; otherwise it reads on straight after the value, so a writer that
packs values back to back is still read. The test fixture now pads values
as the compiler does.

### Tests

Five new: values of odd length padded to 8 bytes are all read; values
packed back to back are too; a packed value whose next length starts with
a zero byte, or whose padded place would read a small plausible length, is
not misread; several deflated libraries after an odd-length one explain
their section; random bytes after padded compressed data stay medium.
Mutants: not moving to the boundary, moving whenever the skipped bytes are
zeros, and moving without checking them each fail a test.

## Version 0.7.27 - what a .NET assembly's resources hold

### What the drill found

15 of the 60 programs held in Program Files were .NET assemblies held only
by `section_entropy_high` on the section carrying their managed resources.
A drill read those resources: each raw manifest resource, and each value
inside the `.resources` files WinForms and WPF write. Of the 15, 13 hold
mostly PNG pictures (stored as streams, byte arrays and serialized
Bitmaps), and what is left once those are taken out is below 0.80 of
random; 3 have a third or less explained and stay hot. Across the 2,000
programs, ordinary .NET software carries the same: PNGs, GIFs, text.

.NET test programs built on Windows with its own C# compiler gave the other
side. Ordinary shapes (pictures in a `.resources` file, a ZIP and a GZIP,
libraries compressed with raw deflate the way bundlers embed them) and
loader shapes (random bytes as a raw resource, as a byte array in a
`.resources` file, as a static array in the code, and as the pixels of a
real PNG) were all held at v0.7.26.

### The change

For a hot section of a .NET assembly, the managed resources are read where
they lie (the CLR header's resource blob; inside each `.resources` file,
the ResourceReader layout: header, type names, name positions, data
section, and each value by its type code), and what explains itself is
taken out before the section is judged, as v0.7.22 does for a resource
directory:

- a PNG, GIF or JPEG walked to its end, also one inside a serialized
  object (found in the value's first 256 bytes);
- a ZIP or cabinet by its own structure, which is now also opened and its
  files analysed as members ("resource N.zip/...");
- GZIP or raw deflate data, only in the parts that decode and compress:
  each 16 KiB of input must inflate to at least 1.1 times as much. Data
  deflate stored rather than compressed, which is how random bytes or a
  payload goes through it, is not explained.

A random byte array, a random raw resource, deflate-stored random data, or
a payload beside the pictures keeps the program `medium`; so does a random
static array, which is not a resource at all. Random bytes as the pixels of
a real PNG are a picture, and a picture rule explains them: that limit is
the same one v0.7.17 stated for images, and the test program for it is in
the corpus to show it rather than to pass.

The section's data says `managed_resources`, the finding names what it
took out, and its wording now says "it declares" for the resource directory
and managed resources alike.

### Expected

Program Files from 3.0% to about 2.4%: up to 13 of the 15. The .NET test
programs: the three ordinary ones with resources released, the blob-raw,
blob-resources and blob-field loaders still held, blob-picture released (the
stated limit). Packed controls and documents unchanged.

### Tests

1,344 pass, and one skips where PyInstaller is not installed. 10 new test
cases, including a fixture that writes `.resources` files as ResourceWriter
does, checked against the drill's separate reader, which read Windows'
own ResourceWriter output. Mutation testing: 6 mutants, 4 killed; the two
survivors are clamps the code applies twice.

## Version 0.7.26 - a large resource section is judged on what was scored

### What the drill found

Five programs in Downloads were still held by `section_entropy_high` on
their resource sections after v0.7.25. Four have no ZIP or cabinet of
64 KiB or more among their resources: their heat is resource data of no
format anything here reads, and they stay held. The fifth has a resource
section of over 256 MiB that is one ZIP, which v0.7.25 found, believed and
opened; but a section larger than `pe_region_entropy_bytes` (16 MiB) is
scored on its first 16 MiB only, and v0.7.22's rule skipped any section not
scored whole, so the ZIP was never taken out of it. In Program Files no held
program's resource section is over 16 MiB, and the two with cabinets had
them accepted.

### The change

A section scored in part is now judged on the part it was scored on: the
declared pictures and archives are clipped to those bytes and their
histogram taken out of that part's histogram, which is exact for what was
scored, the only thing `section_entropy_high` ever said anything about. The
finding says so ("over the first 16,777,216 bytes it was scored on"). A
payload among the scored bytes still holds the program; bytes past the
scored part were not judged before and are not now.

### Expected

Downloads programs from 12.7% to 11.1%: the one installer. Program Files
and the packed controls unchanged, since no held program there has a
resource section over 16 MiB.

### Tests

1,334 pass, and one skips where PyInstaller is not installed. The test that
pinned the old skip now checks both sides of the new rule, and one more
builds the drill's shape: a resource section that is one ZIP, scored in
part. Mutation testing: 3 mutants over the clipping and the skip, all
killed.

## Version 0.7.25 - archives in a program's resources, and cabinets

### Why

In v0.7.24's Downloads run, 7 of the 10 held programs were signed
installers held by `section_entropy_high` on their resource section alone,
and what made it hot was archives: a ZIP under a named resource type (273 MB
of them across the seven) and cabinets under RT_RCDATA. Nothing in
maltriage had looked inside either, and the cabinet format was not known
at all.

### Cabinets

`cab.py` reads Microsoft Cabinet files (MS-CAB): header, optional reserved
space and neighbouring-cabinet names, folders, the file list (names in
code page 437, or UTF-8 when flagged), and each folder's data blocks,
uncompressed, MSZIP (each block "CK" and a raw deflate stream primed with
the 32 KiB before it) or LZX (`lzx.py`, the window from the folder's type).
Quantum folders are reported and not read; files that span into another
cabinet of a set are reported and not read. A `.cab` is a container now:
`MSCF` is its signature, and each file in it is analysed as a member.
Folders are decompressed up to `cab_max_decompressed_bytes` (64 MiB).

### Archives in resources

The pipeline reads a PE's section table and resource directory through the
handle it is already reading with (three levels, each directory once,
bounded), and believes a resource is an archive only by the archive's own
structure: a ZIP whose end record is inside the resource and whose central
directory ends where that record begins, or a cabinet whose header
describes a cabinet that fits. Such a program is a container: each archive
is opened where it lies, without copying it out, and every file in it is
analysed as a member named "resource N.zip/..." or "resource N.cab/...".
`resource_archive` (`low`) says how many archives and files there were.

`section_entropy_high` on the resource section now takes out the archives
as well as the pictures (v0.7.22) before judging what is left: a section
hot only because of declared pictures and archives, whose files are
analysed, is `low`. A payload beside them, bytes that only start like an
archive, an end record that does not match its directory, or a cabinet
header that claims more than its resource holds, keep it `medium`. The
section's data now says `archive_resources`, `declared_resource_bytes` and
`entropy_ratio_without_declared` (renamed from `..._without_images`).

### Checked

- The cabinet fixtures (stored, MSZIP, LZX) and a cabinet written by the
  independent `cabarchive` library read the same, file by file (MD5), as
  `cabextract` (libmspack). A test does that where `cabextract` is
  installed.
- On Windows, this release's run has makecab write real MSZIP and LZX
  cabinets of System32 programs and checks every byte, then reads the
  cabinets under C:\Windows.

### Expected

Downloads programs: up to the 7 held by their resource sections released,
at least the 3 the drill showed falling below 0.80; held ones may appear if
a file inside an installer is itself held, which is a finding about that
file. Program Files: a little lower. Packed controls unchanged.

### Tests

1,333 pass, and one skips where PyInstaller is not installed; the three
`cabextract` checks skip where it is not. 14 new test cases. Mutation testing: 11
mutants, 9 killed; the two survivors are a file-size check the section
check already makes, and the end-relative seek of the window onto a
resource, which `zipfile` does not need to find the end record.

## Version 0.7.24 - a report to open in a browser

### What is new

`maltriage scan --html report.html` writes the scan as one page, in the
dark navy style of ShadowSnip: a header with the severity filters as
buttons (All, High, Medium, Low, Info, each with its count), a search box
and the gate's verdict; the files on the left as a table (number, name,
type, size, severity, findings) with the selected row outlined in blue;
the selected file on the right with its hashes, each finding with its
severity, detail and evidence, the members inside it to step into and back
out of, and what came back short; and a status line. It works at phone
width too.

### What it is careful about

- It fetches nothing: no fonts, scripts or images from anywhere. A
  Content-Security-Policy allows only the page's own script, named by its
  hash, and no other source of anything.
- Everything taken from a sample (file and member names, finding details,
  evidence) is data. It travels as JSON inside a
  `<script type="application/json">` block with `<`, `>` and `&` escaped, so
  nothing in it can close the block, and the page puts it on screen with
  `textContent`, never as markup.
- No path. A file is named by its file name, a member by where it sits in
  its container. The folder it was scanned from, with the user name it
  carries, is not written. The JSON report still has it.
- At most 20,000 files and members are drawn; past that the page says how
  many it left out.

### Tests

1,319 pass, and one skips where PyInstaller is not installed. 4 new tests:
every file and no path, hostile names staying text, nothing fetched and the
policy's hash matching the script, and members drawn inside their container
up to the bound. Mutation testing: 5 mutants over the escaping, the path,
the policy and the bound, all killed. Checked in Chromium at desktop and
phone width with no script errors, and with a file named to inject markup.

The first build of this release named a test file with `<`, `>` and `"`,
which Windows refuses, so the release stopped at its tests there and
nothing was tagged. The test now puts the same text where a sample really
carries it on any system: a member's name inside a container and a
finding's detail.

## Version 0.7.23 - what a PyInstaller program carries

### Why

The packed controls gained a PyInstaller program in v0.7.22's run, and it
was one of the two maltriage did not hold. What it read was PyInstaller's
bootloader, which is the same in every PyInstaller program, and an overlay
of compressed bytes. Everything the author wrote is in that overlay: the
scripts as compiled code, the Python runtime, extension modules and data
files, in an archive PyInstaller appends to the bootloader. It is also the
usual wrapper of Python information stealers.

### What it does now

The pipeline looks for PyInstaller's 88-byte cookie in the last 4 KiB of a
PE, ELF or Mach-O file, or of the bytes before its Authenticode signature
when it is signed, through the handle it is already reading with. The
cookie is believed only if the archive it describes starts inside the file
and keeps its table between its data and the cookie. Such a program is then
a container: its archive's members are listed, inflated and staged, and
each is analysed as a child under its own name, the way a help file's pages
are. What a member says about itself reaches the gate on its own, so a
program bundled under a document's name holds the bundle.

`pyinstaller_bundle` (`low`) says what was found: the Python version, how
many files of each kind, and the entry scripts the author wrote, as opposed
to PyInstaller's own boot scripts and run-time hooks. `low`, because how
many ordinary programs are PyInstaller programs is a number no corpus here
has given yet; the Program Files run will.

Not opened: the second archive inside, of library modules ("PYZ"), whose
index is a marshalled Python object, and `marshal` is not safe on untrusted
bytes. It is analysed as one member. Scripts are not decompiled; their
strings are read like any file's. Members are bounded by the archive budget
like every container's; an entry whose data lies outside the archive, a
table entry that runs past the table, and a member that does not inflate
are each reported and left out.

### Checked

- A real PyInstaller 6.22.3 one-file program built here (Linux, Python
  3.13): all 12 table entries match PyInstaller's own reader by name and
  length, and the entry script's URL is found in its child.
- Where PyInstaller is installed, a test builds an archive with its own
  writer and checks every member against its own reader.

### Expected

Packed controls: the PyInstaller control is opened, but its script only
prints a line, so it is still not held: recall 44 of 46, unchanged. Program
Files: `pyinstaller_bundle` gives the first count of PyInstaller programs
there. The gate may rise a little if a bundled library was itself packed,
which is a finding about that member, and the per-file keys will say so.

### Tests

1,315 pass, and one skips where PyInstaller is not installed. 11 new
test cases. Mutation testing: 10 mutants over the reader and its wiring, all
killed.

## Version 0.7.22 - the pictures in a program's resources

### What the drill found

`section_entropy_high` alone held 45 of 2,000 ordinary Program Files
programs. A drill looked inside each hot section, counts only:

- 19 were a native program's `.rsrc`. Across the held programs, the
  resources were mostly pictures: 1,787 PNGs, 13 MB in named types alone. Taken out, 8 of the 19
  sections fell below 0.80 of random. The other 11 stayed hot, held by
  resources of no format this tool reads (a custom type 256 of 14 MB,
  type 234, `RT_RCDATA`), which nothing in the file explains.
- 15 were a .NET assembly's `.text`. All 15 fall below 0.80 without their
  managed resources, and none does without only the ones whose first bytes
  name a format. Those resources are where a .NET loader keeps an encrypted
  payload, and there is no .NET control yet to say what releasing them
  costs, so they are left as they are.
- 10 were `.data`, `.rdata` and `.rodata` holding no format header at all.

The same drill on the packed controls: the `.rsrc` stub has no resource
directory, and its section stays hot whatever is taken out.

### The change

For the section that holds the resource directory, when it is hot, the
directory is walked (three levels, as the loader reads it, each directory
once, at most 65,536 entries, and at most four times the section's size in
resource data looked at), and every PNG, GIF and JPEG it declares inside
the section is walked to where its own structure ends. The section's
histogram less those pictures' is scored. If every hot section in a program
is hot only because of such pictures, `section_entropy_high` is `low`, and
says how random the section is without them; otherwise it is `medium` as
before.

So a payload in a resource beside the pictures still holds the program,
as do bytes after a picture's end inside its resource, random bytes behind
a PNG signature, a resource whose data lies in another section, a picture
hung below the third level, and a section with no directory. A section
scored only in part (over `pe_region_entropy_bytes`) is judged as before,
because the subtraction is exact only on a whole histogram.

Reported on the section: `image_resources`, `image_resource_bytes` and
`entropy_ratio_without_images`.

### Expected

Program Files from 3.4% to about 3.0%: up to 8 of the 45, fewer if some of
the 8 were released in the drill by cabinet or other archives in their
resources, which this rule does not take at their word. Packed controls
unchanged.

### Tests

1,305 pass. 12 new test cases, nine of which fail on v0.7.21; the other
three pin what stays `medium`. Mutation testing: 11 mutants, 9 killed. The two
survivors are the visited-directory set and the entry cap, each a bound on
work that the depth limit and the other bound also keep finite, so neither
changes a result a test can see.

## Version 0.7.21 - a PDF stream has to be the PDF's

### What a review found

Since v0.7.19 a hot window inside one of a PDF's streams has been `low`,
because a stream's bytes are the PDF's own compressed data. But a stream was
found by searching the raw bytes for `>> stream` and the next `endstream`,
anywhere in the file: inside another stream's data, and after `%%EOF`. So a
payload appended to a PDF with an object's worth of text either side of it
was "a PDF stream", and its hot window went from `medium` to `low`. On 60
real PDFs with 40 KiB of random bytes appended that way, the 29 where the
payload stood out at all were all `low` on v0.7.20.

### What a stream has to be now

Its bytes are a region only when all three hold:

- The PDF's cross-reference lists it. The newest `startxref` is read, then
  every section its `/Prev` and `/XRefStm` name, classic tables and
  cross-reference streams (with their PNG predictors) alike. The object at
  a listed offset must carry the listed number, must not start inside
  another stream's data, and must end before the last `%%EOF`.
- It is a whole object: `N G obj`, a dictionary read with its strings,
  hex strings, comments and nesting (so `>> stream` inside a string is
  text), `stream`, data to `/Length` (direct, or through the object it
  refers to), `endstream`, `endobj`. A missing or wrong length falls back
  to the first `endstream`, which can only end it early.
- Its bytes decode as the filter it declares, and the region stops where
  they stop: `/FlateDecode` to where the deflate data ends, `/DCTDecode` to
  the JPEG's end of image, `/JPXDecode` through its boxes and tile parts.
  Random bytes do not inflate. A stream with no filter, one whose filter has
  no structure to check (CCITT, JBIG2, LZW, Crypt), or any stream in an
  encrypted document is scored.

A file whose cross-reference does not read has no regions and is scored as
before v0.7.19. Its streams are still found, by reading objects in order,
so its attachments are still counted.

Names are read with their `#xx` escapes decoded, so `/Embedded#46ile` is
an embedded file, and a file specification inside a compressed object
stream now names its attachment too. Every cost is bounded per file: the
dictionary text read, the bytes inflated, the cross-reference rows undone,
and the `endstream` search, which is shared between objects.

### What it does not judge

What a stream that decodes decodes to. Deflate can store bytes without
compressing them, so a payload in stored blocks, inside an object the
cross-reference lists, is still a region, as random bytes in a PNG's image
data have been since v0.7.17. `filetype.pdf_streams.not_compressing` counts
the deflate streams of 1 KiB or more that decode to no more bytes than
they hold, so a corpus can say how often that is ordinary before a rule is
built on it. On 501 distinct PDFs on the build machine, mostly TeX
documentation, none has one.

### Reported

`filetype.pdf_streams`: streams found, regions, whether the
cross-reference was read, whether the document is encrypted, and the count
above.

### Measured here

The same 501 PDFs: the cross-reference read on all but one, and no
severity changed against v0.7.20. The walk took 0.8 s for all of them
(41 MB). The 29 appended payloads above are `medium` again, wrapped in an
object or not, deflated or not.

### Tests

1,293 pass. 31 new test cases: appended stream syntax with and without its own
`%%EOF`, an incremental update that is the PDF's, an unlisted object, a
wrong number, stream syntax inside another stream even when the table
points at it, an object listed past the last `%%EOF`, no filter, filters
with nothing to check, deflate followed by random bytes, JPEG and JPEG 2000
to their ends, an encrypted document, an unreadable cross-reference, name
escapes, an attachment named in an object stream, strings and nesting in a
dictionary, indirect and wrong lengths, free entries in a table and a
cross-reference stream, agreement with qpdf on tables and cross-reference
streams, the size floor on the count of streams that do not compress, and
six hostile files read in bounded time. Mutation testing: 23 mutants over
the new guards, all killed.

## Version 0.7.20 - the text between a PDF's streams

### What v0.7.19 got wrong

v0.7.19 was expected to take the documents corpus from 5.8% held to under
1%. It took it to 5.3%: two PDFs released, fourteen still held. A drill over
those fourteen found every stream (the streams found matched every `stream`
keyword in every file), nothing after `%%EOF`, and no attachment holding
any of them. What held them was the allowance this release had added: a
hot window could lie outside the PDF's streams by a sixteenth of itself,
and in 62 windows more than that did.

Every one of those bytes was between two streams or before the first:
dictionaries and object headers between small compressed pictures and
fonts, 513 bytes to 8 KiB to a window, at 0.3 to 0.7 of random. Several
small streams to a window add up their gaps past any fixed share.

### Judged on their own

The bytes of a hot window that lie outside every declared region are now
taken together and judged on their own. Up to a sixteenth of the window is
an edge whatever it holds, as before. More than that counts as outside only
if those bytes are themselves as random as a hot window, for their own
length. The text between a PDF's streams is not; random data appended after
an image or a PDF, or placed between its streams outside any stream, is.
Program sections keep the strict rule from v0.7.14.

### Expected

The documents corpus from 5.3% to under 1%, this time because the drill
says what each held window holds.

### Tests

1,262 pass. Two of the three new tests fail on v0.7.19: quiet text between
regions, and a PDF of many small streams; the third checks that random
bytes in the same place still count. Mutation testing: six mutants, five
killed; the survivor changes what an empty list of regions answers, which
the extractor never asks.

## Version 0.7.19 - a PDF's streams are the PDF's

### What the sweep showed

Every corpus was run again on v0.7.18, to check that the v0.7.x changes
had released files and held none new. They had: Program Files programs
3.4% (no content changed), shortcuts 0.0% (none changed), disk images 75%
to 40% (one released, by v0.7.8's section rule), documents 6.3% to 5.8%
(one released). Nothing anywhere was newly held.

What the documents still held was one thing: `entropy_hotspot`, alone, on
16 files, 15 of them PDFs. A PDF is text structure around streams, and
nearly every stream is compressed (page content, fonts, pictures), so a
PDF of mostly plain text with one embedded font or picture is "a hot
window in an otherwise low-entropy file". The sixteenth was an Office
document whose ZIP container stored its XML and deflated the rest.

### Streams as regions

`pdf.py` finds every stream (the `stream` keyword after a dictionary, to
the first `endstream` after it) and the file type extractor publishes each
as a region the format declares, as it does for an image's data and an
icon's frames. A hot window inside the PDF's streams is `low`, "every one
inside a PDF stream the file declares"; bytes outside every stream, such as
data appended after `%%EOF`, are scored as before. Searching for
`endstream` rather than trusting `/Length` can only end a region early,
never late, which is the safe direction.

An embedded file is the one stream left out. It is somebody else's file
carried inside, and PDF delivers attachments that way, so a hot one stays
`medium`, and `pdf_embedded_file` (`low`) counts them. A stream is an
embedded file if its dictionary says `/Type /EmbeddedFile` (optional in the
format) or if a file specification's `/EF` names its object; a file
specification inside a compressed object stream cannot be seen, which is
the gap.

The streams found agree byte for byte with qpdf's raw stream data, where
pikepdf is installed, on a document with a page, a picture and an
attachment, written with and without object streams.

### A window across a region's edge

Windows are cut at fixed offsets and a PDF's streams are wherever the
writer put them, so a window across the start or end of a stream holds a
few bytes of dictionary or `endstream`. Such a window was "outside" the
regions. Up to a sixteenth of a window (512 bytes at the usual 8 KiB) may
now lie outside; more is data of its own. Program sections keep the strict
rule from v0.7.14.

### ZIP containers

A hot window in a ZIP or gzip container is its members' since this
release, as it already was for TAR, disk images, OneNote and help files:
`zip` and `gzip` join `member_analysed_families`. An Office document stores
its XML and deflates the rest, and the container repeated at `medium` what
each member says for itself.

### Expected

The documents corpus from 5.8% to under 1%: the 15 PDFs and the Office
document, unless a PDF carries an attachment or appended data, which is
what should still be held.

### Not changed

The 4.8 GB ISO the sweep found in Downloads was not opened: it is above
`max_parse_bytes` (512 MiB), and the corpus says so ("incomplete: archive
on 1 file"). A lure image is small; raising that ceiling for disk images is
a separate decision.

### Tests

1,259 pass. Mutation testing: ten mutants, ten killed; the tolerance's
bound needed a test of its own, at 400 and 2,048 bytes over an edge.

## Version 0.7.18 - binary data of no known format

### What was left

v0.7.17 took the help files from 40.4% held to 6.4%, and the all-files
Program Files sample from 3.2% to 1.8%, with nothing newly held. A drill
over what `entropy_hotspot` still held named the parts:

| held part | files |
|---|---|
| `.nkp` (instrument presets) | 13 |
| `.wav` | 10 |
| `.pak` (resource packs) | 3 |
| `.wv` (WavPack audio) | 2 |
| `.qch` (Qt help) | 1 |
| an icon with a hot window outside its frames | 1 |
| a DLL with a hot window outside its standard sections | 1 |

and in the help files, 8 GIFs (copies across 3 help files) whose walk
reached the trailer with between 257 bytes and 4 KiB after it.

### The inconsistency

The first five are binary data in formats this tool does not identify. A
file like that made entirely of random bytes has always been
`high_file_entropy`, `low`. The same file with a quiet header in front of
its compressed or sampled data was `entropy_hotspot`, `medium`, "possible
embedded packed or encrypted payload". The second shape is the more
ordinary one: it is what audio, presets and resource packs look like.

### The rule

In a file whose family is `unknown` and whose first 4 KiB do not read as
text, `entropy_hotspot` is now `low`, "in binary data of no format this
tool knows, where nothing says what its bytes should look like".

Not changed:

- a file whose first bytes read as text: a binary block in text is a shape
  of its own and stays `medium` (the bundled `packed.bin` is one);
- every identified format: programs keep v0.7.14's location rule, images
  and icons their declared regions, containers their members;
- data appended past an identified format's end, such as the 8 GIFs above,
  which is the shape the region exists to catch.

`entropy_hotspot_unknown_mode` sets it: `low` (the default) or `medium`
(the rule before this release). The entropy data adds `family` and
`reads_as_text`.

### What it gives up

A payload hidden in a quiet binary file of a format this tool cannot
identify, in the one case where the file is not wholly random. That file
cannot run on its own; what loads it is a program, and the program is
scored by its own rules.

### Expected

On the all-files sample, about 0.4% held: the icon, the DLL, and the
programs `section_entropy_high` holds. The help files stay at 6.4%, held by
the GIFs with bytes after their trailer.

### Tests

1,246 pass. Five tests that pinned `medium` on binary data of no known
format now pin `low`, or set the old mode; the bundled `small_dropper.bin`
is `low` and `packed.bin`, which starts as text, is still `medium`.
Mutation testing on the new conditions: four mutants, four killed.

## Version 0.7.17 - an image's data is the image's

### What the help files showed

The first run over ordinary help files (94 `.chm` files under Program
Files and `C:\Windows\Help`) held 40.4% at the gate, every one by
`entropy_hotspot` and nothing else. A drill named the members: 406 GIFs and
4 JPEGs, almost all a few kilobytes, "1 of 4 windows" hot in a file whose
whole entropy was 0.6 to 0.9 of random. That is what a small image is: a
quiet header and palette, then a few hundred bytes of LZW or Huffman-coded
pixels. The finding said "possible embedded packed or encrypted payload"
about the picture itself.

The help file reader was not involved: those members would have said the
same as loose files, and the all-files Program Files run in v0.7.10 had
217 PNGs, 51 JPEGs and 6 GIFs among the files `entropy_hotspot` could reach.

### Where an image ends

`images.py` walks each format to its end by its own structure: a PNG's
chunks to IEND (the first must be IHDR), a GIF's extension and image blocks
and their sub-block chains to the trailer, a JPEG's segments and the
entropy-coded data after each scan (stuffed bytes, restart markers and fill
bytes skipped) to the end-of-image marker. The file type extractor
publishes `(0, end)` as the region the format declares, exactly as v0.7.7
did for an icon's frames, and the entropy pass already knows what to do
with one:

- every hot window inside it: `low`, "every one inside the image data the
  file declares";
- any hot window past it, which is data appended to a picture: `medium`, as
  before.

A structure that does not hold (a truncated image, an unknown GIF block, a
PNG whose first chunk is not IHDR) gives no region, and the image is scored
exactly as before. So does one larger than `image_max_walk_bytes` (64 MiB).
The walk reads the image once more in the header phase; images are small.

The walkers agree with Pillow, where it is installed, on a PNG, a baseline
and a progressive JPEG, and a still and an animated GIF, each with bytes
appended after it.

### Expected

The 38 help files held should be released, and loose images in a
directory should stop reaching the gate. Both to be confirmed by a run.

### Not changed

`archive_max_entries` (1,000) stopped the listing on 6 of the help files,
which hold thousands of pages; those files say so ("came back short"). Of
the 16 `.chm` files not identified, 14 were empty and 2 did not start
with a help file's header at all.

### Tests

1,241 pass. Mutation testing: ten mutants, nine killed; the survivor lets
the GIF walker skip a block it does not know, which then runs out its
iteration limit and returns the same `None`.

## Version 0.7.16 - help files, opened

### Why

A `.chm` has been recognised since v0.7.7 and never opened. Windows opens
one with hh.exe, which renders its pages with the browser engine and lets
them script ActiveX, and it has been a delivery format for as long as it
has existed (ATT&CK T1218.001): a page of VBScript, or an HTML Help control
told to open a "shortcut" that is `cmd.exe` with arguments, which needs no
script at all.

### What is read

`chm.py` reads the ITSF header, the ITSP directory and its PMGL chunks
(index chunks are skipped, the listing chunks hold every name), and both
content sections. Section 0 is stored as is. Section 1, where a compiler
puts the pages, is one LZX stream, so this release brings `lzx.py`: an LZX
decoder for that stream, following the format as libmspack implements it,
with 32 KiB frames, the reset interval from the help file's control data,
verbatim, aligned and uncompressed blocks, repeat offsets, and the x86 call
translation.

Everything in it is hostile input: every Huffman table is checked before
use, a match may not reach before the start of the output, a block may not
run across a reset point, and the output stops at
`chm_max_decompressed_bytes`. A stream that goes wrong part way returns what
was decoded before it did, with the reason.

### Checked against chmlib

chmlib is an independent decoder, and three sources were read by both:

- help files compiled by Free Pascal's `chmcmd`, which writes verbatim
  blocks: every file identical;
- the help file WinRAR ships, 276 files with a directory index chunk and
  an aligned block: every file identical;
- the test suite's own fixture writer, which stores frames as uncompressed
  blocks: every file identical.

Two tests repeat the first and third on any machine with `chmcmd` and
`extract_chmLib` installed, and skip elsewhere. A small encoder in the
tests reaches the paths real files rarely do: aligned offsets through a
tree that is not flat, a stored block whose header ends on a word
boundary, an odd stored block's padding, repeat offsets, the longest
match, and call translation both ways.

### Members and findings

Every user file is staged under the archive budget and analysed as a child
under its own name: pages go to the script reader, images and programs to
theirs. Internal files (`::DataSpace/...`, `/#SYSTEM`, `/$OBJINST`) are not.
`chm` joins `member_analysed_families`, so a hot window at the container is
a member's.

| key | severity | what it says |
|---|---|---|
| `chm_shortcut_command` | medium | an HTML Help control (`adb880a6-...`) whose `Command` is `ShortCut`, naming the program only if it is a known interpreter |
| `chm_embedded_program` | medium | a program inside the help file |
| `chm_scripted_page` | low | pages carrying script; what the script does is each page's own analysis |

On the WinRAR help file: 276 members, no container finding, nothing at the
gate.

### Tests

1,226 pass. Mutation testing: 23 mutants of the decoder, the reader and
the findings, all killed. Four survived the first round (the aligned path,
the stored-block padding word, and both halves of the call translation),
and the tests above were written to kill them.

## Version 0.7.15 - two shapes that run nothing

### What was measured

v0.7.14 took 2,000 Program Files binaries from 19.0% held to 4.8%, with
none newly held. A drill over the 90 distinct programs still held counted
what holds each one:

| held by | programs |
|---|---|
| `section_entropy_high` alone | 45 |
| `no_imports` alone | 20 |
| `entropy_hotspot` alone | 4 |
| `secret_candidate` alone | 2 |
| two or more together, mostly writable and executable sections | 19 |

Two of those have an answer in the file's own structure, and this release
takes them.

### `no_imports` in a DLL that runs nothing on load

All 20 were the same shape: a DLL with a code section, no entry point and
no imports, every one signed. The finding's argument is that code with no
imports must resolve the system API itself at runtime, which is what a
packed stub does on load. A DLL with no entry point has no `DllMain`, and
with no TLS callbacks nothing runs before one either: its code runs only
when a host calls an export, and code that calls no system API at all is a
library of pure functions (codecs, maths, data tables linked `/NOENTRY`).

So `no_imports` is now `low` in a DLL with no entry point and no TLS
callbacks, saying so. An entry point, a TLS callback, or an executable
rather than a DLL keeps it `medium`. It is not dropped, because a
sideloaded DLL whose export walks the loader's lists for its API is the same
shape, and an analyst should still see that.

### `google_api_key` is low

The two files `secret_candidate` held alone were signed Chromium-based
programs carrying a Google API key. Google issues those keys to be
embedded in pages and apps and restricts them by referrer or package, not
by secrecy. v0.7.12 recorded that the rule stays `medium` until it holds a
file alone; after v0.7.14 it did, so it joins `private_key_block` in
`RULE_SEVERITY` at `low`. Every other vendor format stays `medium`.

### Expected

About 3.7% of the same 2,000 held (96 files less 22), to be confirmed by the next
run and its diff.

### Not decided: `section_entropy_high` in a data section

The largest group left. Of the 45 programs it holds alone, 20 have a hot
`.rsrc`, 15 are .NET assemblies whose `.text` is hot (managed code and its
embedded resources share that section), and 10 have a hot `.rdata`, `.data`
or `.rodata`. Lowering it for sections that are not executable would free
about 30 programs, but on the packed controls the stubs with a random block
in `.data` and in `.rsrc` are held by this finding and nothing else since
v0.7.14. That is a recall question, and is left open.

### Tests

1,197 pass. Mutation testing on the new conditions: four mutants, four
killed.

## Version 0.7.14 - a hot window, by where it is in a program

### What was measured

On 2,000 programs from Program Files, `entropy_hotspot` held 318 at the
gate and 289 by itself; lowering it would take the rate from 19.0% to 4.5%.
A drill that recomputed every hot window (agreeing with the extractor on
all 312 distinct contents) found that in 188 of them no hot window was in a
resource at all: they were in `.rdata`, `.text` and `.data`, constant data
compiled into signed programs. In the overlay, the headers or a section no
toolchain names, they were rare: about a dozen programs.

The other side came from packed controls, built on the measuring machine:
ten ordinary Windows programs, each packed with UPX 5.3.1 twice, and five
synthetic stubs that hide 96 KiB of random bytes in `.data`, `.rsrc`,
`.rdata`, the overlay, or in place of the code. Recall was 25 of 25. Every
UPX copy was held by `known_packer_section`, `writable_executable_section`
and `entry_point_in_writable_section`, most by `section_entropy_high` too,
and `entropy_hotspot` was never the only reason. It alone held two stubs:
the block in `.rdata` and the block in the overlay.

### The rule

In a PE, `entropy_hotspot` is now scored by where its hot windows are:

- every one wholly inside the program's standard sections
  (`pe_standard_sections`): `low`, "every one inside the program's
  standard sections, where compilers put constant data";
- any one outside them (the overlay, the headers, a section whose name no
  toolchain uses, a window crossing into one of those): `medium`, as
  before.

`entropy_hotspot_pe_mode` sets it: `location` (the default), `medium` (the
rule before this release) or `low`. Anything else is reported by
`validate_config` and read as `location`. Files that are not PEs are scored
exactly as before. The finding carries `outside_standard_sections` as
evidence, and the entropy data `hot_outside_standard_sections`.

What this gives up, stated plainly: a program whose only oddity is a random
block in a standard section. On the controls that is one stub of 25 (the
`.rdata` block; the `.data` and `.rsrc` blocks fill their sections and are
held by `section_entropy_high`). A block in a section that is mostly
something else would be missed the same way. No labelled malware has
priced it.

### How the sections are known

The entropy pass runs in the stream phase and cannot ask pefile, so the
file type extractor reads the section table from the header, as it already
did for the signature's range, and publishes each section's name and raw
range, clipped to the file. A section that claims the overlay as its raw
data has made it part of the image, as the loader would.

`_RDATA` joins `pe_standard_sections`: MSVC writes it for read-only CRT
data, and it was in 4 of the 312 held programs.

### A region fix on the way

With the Authenticode signature cut out of the scan, window positions past
it are short by its length, and until now any regions a format declared
were dropped on such a file rather than mapped. Each window is now mapped
back to file ranges across the cut, and the regions and the section spans
are both checked against those.

### Expected

On the same 2,000 programs, about 5% held instead of 19.0%: the 4.5% that
lowering the key outright would leave, plus the dozen or so programs with a
hot window outside their standard sections. To be confirmed by the next run
and its diff against `progfiles-v0712.json`.

### Tests

1,192 pass. The new tests build quiet programs with a random block in each
place, signed and unsigned, and every mode; one older test that pinned the
dropped regions now checks the mapping. Mutation testing: ten mutants, nine
killed; the survivor drops the second half of a window split by the
signature in the region check, which no format can reach today (only icons
declare regions, and an icon is not signed).

## Version 0.7.13 - the other half of the counterfactual

### Why

`entropy_hotspot` is the largest lever this project has measured. On
2,000 programs from Program Files it alone holds 289 at the gate, and
lowering it would take the rate from 19.0% to 4.5%. A drill placed every
hot window in those programs: only 11 had all of theirs inside a resource
of a known format (PNG, ZIP, a font), so explaining resources the way
v0.7.7 explained icon frames would move the rate about half a point. In
188 no hot window was in a resource at all; they were in `.rdata`, `.text`
and `.data`, constant data compiled into signed programs, which nothing in
the file format declares.

So the decision is the one it always was: what lowering the key would
miss. The counterfactual could not say. It counted benign files only, by
design (a caught malicious file must never make a key look expensive), and
offered nothing for the malicious side even when a corpus had one.

### What it says now

With malicious files in the corpus, each row also states the change's
effect on recall, counted the same marginal way:

- lowering a key: the malicious files it fired on at the gate, the ones it
  alone holds, and recall after;
- raising a key: the malicious files it fired on below the gate, the ones
  nothing else holds, and recall after.

On five synthetic stubs alone (random bytes in `.data`, `.rsrc`, `.rdata`,
the overlay, or in place of the code), beside one ordinary program:

```
    medium  entropy_hotspot     fires on 0, unflags 0 -> 100.0%; malicious: fires on 5, misses 2 -> recall 60.0%
```

The two it alone holds are the blob in `.rdata` and the blob in the
overlay; the other three also have a section whose own entropy is high.

The benign counts are kept apart and unchanged, a key that fires only on
malicious files is now a row too, and a benign-only corpus reads exactly
as before. The JSON adds `malicious_files_fired_on`,
`malicious_files_it_alone_catches` or `malicious_files_it_would_newly_catch`,
and `recall_after` to each row, and `malicious_files` and `current_recall`
to the analysis.

### What it is for next

A corpus of packed controls: ordinary programs packed with real packers,
and synthetic stubs in the shapes packers leave, labelled `malicious` in
the sense "the gate should hold this". Nothing in it is malware. It cannot
give recall on real threats; it can say which packing shapes reach the gate
only through `entropy_hotspot`, which is the part of the decision a benign
corpus cannot reach.

### Tests

1,177 pass. The five new tests build corpora of both labels and check
each side of each row, and that the malicious counts never reach the
benign ones.

## Version 0.7.12 - a key at the severity it fired at

### What the Program Files baseline showed

The first PE baseline on v0.7.10's stable sample read, among its rows,
`medium secret_candidate 7.5%`, and in the counterfactual a key to lower,
"fires on 150, unflags 0". A drill re-analysed those 150 files: 148
carried `secret_candidate` at low (a random token, or a name beside a
value) and 2 at medium (a Google API key, in two signed binaries that
`entropy_hotspot` holds anyway). The real medium rate was 0.1%.

The corpus harness kept one severity per key, the worst it reached on any
file, and reported every file the key fired on under it. That is right for
a key whose severity is fixed, and wrong for the keys whose severity
depends on what they found: `secret_candidate` by rule, `entropy_hotspot`
low inside a container whose members were analysed, `yara_match` by rule.
The per-file gate was never affected; what was wrong was the description
of why files were held, which is what a severity decision is read from.

### At the severity it fired at

Each file now counts toward a key at the key's worst severity on that
file, and the result keeps the counts by severity:

- the findings table has one row per key and severity. A key with one
  severity is one row, as before;
- the counterfactual puts a key on each side where it fired: lowering
  counts the files where it reached the gate, raising the files where it
  did not. Each side's marginal count was already right, file by file;
  only the placing and the "fires on" figure were not;
- the JSON keeps `severity` (the worst) and `fired`, so `maltriage diff`
  and older results read as before, and adds `by_severity`, worst first;
- each `--per-file` record adds `gate_keys`: which of its keys reach the
  gate on that file. The key list alone could not say, for the same
  reason.

### Not changed

No finding's severity. The two Google API keys are in signed Chromium
builds, where such keys are public by design; at 0.1% and always co-held
they do not justify a rule change yet.

### Tests

1,172 pass. Three of the five new tests fail on v0.7.11: the table, the
counterfactual and the per-file record each reported a mixed key at its
worst.

## Version 0.7.11 - files in OneNote

### Why

Early in 2023, with macros blocked in documents from the internet and disk
images marked, OneNote became a delivery format for a season: a page with
a picture of a button saying "double-click to view", and under the picture
an embedded `.hta`, `.bat`, `.vbs`, `.wsf`, shortcut or program. OneNote
opens an embedded file with whatever Windows associates with its
extension, after one warning. A `.one` file was not recognised at all.

### What is read

A section file (MS-ONESTORE) is a revision store, and reading all of it is
a large job. Two small structures say what matters, and `onenote.py` reads
only those:

- each embedded file's bytes are a `FileDataStoreObject`: a fixed header
  GUID, a 64-bit length, the data, padding to 8 bytes, and a fixed footer
  GUID. Each is found by its header and checked by its footer; a length
  past the end of the section is cut to it and said, and a missing footer
  is said;
- each file's extension is in a declaration, `<ifndf>{GUID}` followed by
  the extension, and the GUID is tied to the bytes by a 0x094 node: a
  reference to the object's offset, in one of sixteen formats, and the same
  GUID.

The 0x094 nodes are found by their header in one pass, and believed only
if the size the header gives is the size its own formats make and the
offset is one where a file was found. Declarations are read wherever they
are and kept only for a GUID such a node gave, so filler declarations
cannot crowd out the real one. Nothing inside an embedded file's bytes is
read as either structure: a section embedded in a section is that member's
to read, and a decoy declaration inside a file cannot rename it. An
extension is kept only if it is one (a dot and up to sixteen letters and
digits), because it reaches member names and findings. A file declared with
two extensions keeps both, and whichever OneNote believes, a runnable one
is reported.

### Files are members

Each file is staged under the same budget as a ZIP's members, named
`embedded file N` with its extension, and analysed as a child. So an
embedded program is read by the PE reader, a script by the script reader,
a shortcut by the shortcut reader, and a program filed as `.pdf` is that
member's `extension_mismatch`, as it would be in a ZIP. The section's
files are published as member extents, so a YARA match wholly inside one
is the member's, and `onenote` joins `member_analysed_families` so a hot
window inside an embedded image is `low` at the section.

### What it says

| key | severity | what it says |
|---|---|---|
| `onenote_runnable_file` | medium | an embedded file whose extension Windows runs when it is opened (the list `rtf_embedded_executable` uses) |
| `onenote_embedded_file` | low | any other embedded file, by extension |

### Not done

The page text, the picture over the file, and the revision history are not
read. A section is read whole up to `onenote_max_bytes` (256 MiB), and at
most 256 files are taken from it.

### Measured

Nothing yet. A section exported from OneNote's desktop app is the benign
corpus this needs: notebooks with attachments say how often an ordinary
page carries a file Windows runs.

### Tests

1,167 pass. The fixture writes only the structures the reader reads, in
every reference format; mutation testing left two survivors, both
equivalent (the node id check, which the header scan already enforces,
and the findings' format guard).

## Version 0.7.10 - a sample that stays put

### What the Program Files runs showed

v0.7.8 took the Program Files gate from 47.1% to 19.1%, and the diff said
so file by file. The next run, on a release that changed nothing in the PE
reader, said 18.6%, and its diff against the first shared only 867 of the
2,000 files. Between the runs, 66 files had been added to a directory of
13,111: software updates. `--limit` drew its sample with a seeded random
choice, which redraws the same sample only while the directory is
unchanged, so those 66 files replaced more than half of it. A before and
after comparison was mostly a comparison of different files, and the half
point between the two runs was that churn and nothing else.

### Ranked by path

Each file is now ranked by a hash of its path, and the lowest `--limit` of
each label are taken. A file added to the directory either ranks inside the
sample and displaces one file, or does not; a file removed frees one place.
The rest of the sample stays where it was, so a diff between two runs
compares the same files except for the ones that changed. The order files
are listed in makes no difference, and the path is compared without case
and with either slash, the way Windows compares it, so one directory named
two ways is one sample.

It is still not the first `--limit` files, for the reason it never was: the
first files of a sorted system directory are a coherent group, not an
arbitrary one.

### One reshuffle

A sample drawn by this release differs from one drawn by an earlier one, so
the first diff across the change compares mostly different files, once.
Take a new baseline with this release and compare later runs against it.

### Tests

1,116 pass. Two of the four new tests fail on the seeded draw: a few files
added to the directory, and the same files listed in a different order.

## Version 0.7.9 - objects in RTF

### Why

RTF has no macros, so an embedded object is the mechanism it has, and
since 2017 that has meant three things above all: an Equation Editor
object built to exploit it (CVE-2017-11882, CVE-2018-0802), an `OLE2Link`
object that fetches a remote document when the file opens (CVE-2017-0199),
and a Packager object holding a file someone will be asked to double-click.
RTF was recognised by its signature and never opened.

### What is read

`rtf.py` finds every object and decodes its hex. Lures mangle that hex,
because Word is forgiving and analysers were not, so the reader does what
Word does with each trick:

- a document starts `{\rt`, and Word opens `{\rtxa` as readily as
  `{\rtf1`, so the signature is now `{\rt`;
- whitespace, line breaks and stray characters inside the hex are skipped,
  and a pair split across them is joined;
- control words inside the hex are skipped, and `\binN` inserts N raw bytes
  where it stands;
- a nested group is part of the hex unless it is a destination (`{\*...}`
  or a known one such as `{\pict ...}`), which is skipped;
- an odd digit at the end is dropped;
- `\objdata` is read wherever it is, inside an `\object` group or not, and
  a second one in an object is an object of its own.

The decoded data is an OLE1 object (MS-OLEDS 2.2): a class name, a format,
and native data. For most classes the native data is an OLE2 compound
file; for Packager it is a file and its name, read with or without the
leading size some writers put first.

### Objects are members

Each object's payload is handed to the archive extractor and staged under
the same budget as a ZIP's members: the compound file, or Packager's file
under its own name. So an embedded Word document is read by the OLE reader,
a packaged executable by the PE reader, a packaged shortcut by the shortcut
reader, each as a child. A Packager label that climbs out of its directory
(`..\..\x.exe`) is staged by its last part: it is the name the file is
dropped under, not a path in a container.

### What it says

| key | severity | what it says |
|---|---|---|
| `rtf_equation_object` | medium | an Equation Editor object, by class name or by the compound file's class id |
| `rtf_ole2link_object` | medium | an `OLE2Link` object |
| `rtf_embedded_executable` | medium | a Packager file whose name Windows runs when it is opened |
| `rtf_embedded_object` | low | any other object, by class |
| `rtf_object_autoupdate` | low | an object marked `\objupdate`, which loads without a click |

Equation Editor was removed from Office in January 2018, so an object of
its class in a document today exists for the exploit. Lures rename the
class in the RTF and in the OLE1 header; the compound file inside still
carries the editor's class id, and that is checked too. An embedded chart
or spreadsheet is what objects are for, and stays `low`.

### How it was checked

oletools' `rtfobj`, an independent reader, agrees on class names, the
packaged file's name and bytes, and the native data, through line wrapping,
`\par` and `\'20` between digits, the `{\rtxa` header and an object with no
`\objclass`. Where they part, `{\*\x ...}` groups inside the hex, rtfobj
reads nothing and this reader skips the ignorable destination, as Word does.

Hostile input: every truncation and 1,500 mutations, seventy objects, a
decoded size over the limit (said, not silent), nesting five thousand deep,
and a document of 400,000 tiny control words read in bounded time.

### Found on the way

A mutation run was interrupted mid-mutant by a time limit and left one in
the source: linked objects read as though they carried native data. The
full suite then passed with it in place. A grep for the mutation's marker
found it, and a test now feeds a linked object the header fields that
follow it in a real file, which the mutant reads as garbage.

### Tests

1,112 pass. Every mutant of the reader and its findings was killed.

## Version 0.7.8 - what held Program Files at the gate

### The measurement

The roadmap had waited on a Program Files corpus since v0.4.3. Run on
2,000 executables and DLLs sampled from 13,111 on one Windows machine:

```
gate (medium+): flags 47.1% of benign files
medium  virtual_size_mismatch      22.7%   lowering it alone: 28.6%
medium  entropy_hotspot            16.1%                      39.1%
medium  known_packer_section        8.2%                      42.2%
medium  no_imports                  7.5%                      41.5%
```

Nearly half of ordinary installed software was held. A drill over 600 of
them printed counts of what held each one and why, never a name:

```
virtual_size_mismatch   137 of 145 swollen sections were .data, writable, not executable
known_packer_section     58 of 60 hits were the section name .edata
no_imports               35 of 37 were DLLs with no entry point and two or three sections
```

All three were defects.

### `.edata` was a packer

`.edata` was in `pe_packer_sections` and in `pe_standard_sections` both, and
the packer finding reads the first. It is the export directory's standard
name, which GCC, MinGW, Delphi and Borland linkers all write, so every
binary built by one of them was "a known packer's conventional layout" at
`medium`. It is a standard name now, and a test fails if the two lists ever
share a name again. Two lists answering one question, and disagreeing, is
a shape this project has met before.

### `.data` holds `.bss`

`virtual_size_mismatch` was meant to find the room an unpacker reserves to
unpack into: a section much larger in memory than in the file. Microsoft's
linker folds `.bss` into `.data`, so `.data` has that shape by design, and
the rule took any initialised section. Code is unpacked into a section that
will run, so only a section that is executable or declares code counts now.

### .NET assemblies have no imports

A .NET Core or later assembly has no import table and, as a DLL, no entry
point: the runtime loads it and compiles its IL. `no_imports` argued that a
binary with no imports must resolve its API at runtime with instructions of
its own, which is not true of IL. The runtime header is now read, checked to
be the size it says and to point at metadata starting `BSJB`, and an
assembly gets `managed_assembly` at `info` instead. A CLR directory entry
alone is not enough, because it is one field a packed native binary could
set to buy its way out of the finding.

### What it does not touch

`entropy_hotspot` held 79 of the 600, almost all signed and without an
overlay, so the hot windows are inside the image: compressed resources,
most likely. That is the open decision it has been since v0.4.3, and it is
now the largest holder on Program Files. It needs a labelled malicious
corpus to price, not a change made on benign files alone.

### Predicted

From the drill sample: `virtual_size_mismatch`, `known_packer_section` and
`no_imports` each fall to a handful, and the gate falls from 47.1% to
around 15%, most of what is left held by `entropy_hotspot`.

### Tests

1,078 pass. Every mutant of the change was killed: the executable-or-code
condition and each half of it, skipping `no_imports` for managed code, the
`managed_assembly` finding, the header size check, the metadata signature,
reading the header at all, and `.edata` back in the packer list.

## Version 0.7.7 - icons and help files

### What the unrecognised members were

After v0.7.6 analysed every member of four real disk images, three images
were still held at the gate by `entropy_hotspot` on a member this tool did
not recognise. A drill printed the first four bytes of each, which say what
a format is and nothing about the file:

```
00 00 01 00   twice   a Windows icon: autorun.ico, which install media carries
49 54 53 46   once    "ITSF", a compiled HTML help file
```

The guess before the drill was cabinet and WIM files. It was wrong, and
the drill is why that did not matter.

### Icons

An icon is a small directory and the images it points at, and since Vista
its large frames are PNG files. So an icon is a mostly plain bitmap file
with compressed regions in it, which is exactly the shape `entropy_hotspot`
looks for.

Its magic number is four bytes, `00 00 01 00`, too weak to call a file an
icon on. A signature may now have a validator (`filetype.VALIDATORS`) that
must accept the structure behind it before the signature counts, and the
icon's checks its directory against the file: a frame count, a zero
reserved byte in every entry, and every frame inside the file and past the
directory. A file that starts like an icon and fails any of that is still
`unknown`.

The frames are then published as regions the format declares, and the
entropy extractor checks each hot window against them. A hotspot whose
every hot window lies inside a frame is the frame's own compression and is
kept at `low`, saying so. A hot window anywhere else (after the last frame,
say) keeps the finding at `medium`, because no image accounts for it. The
data now carries `hot_outside_format_regions` for every file, `None` when
the format declares no regions. If a span is ever cut from the stream, as
a PE's signature is, window positions stop being file offsets and the
regions are dropped rather than trusted.

### Compiled HTML help

`ITSF` and version 3 is identified as `chm`. It is a delivery format of its
own (`hh.exe` runs the scripts inside one), and until now it was
`unrecognised_format`. It is not opened yet: its content is LZX-compressed
inside an internal directory, and reading it is a release of its own.

Its whole-file entropy finding is withheld like a ZIP's, and so is an
icon's. Its `entropy_hotspot` is not: a CHM is a plain directory around
compressed content, which is the PDF's shape, and `entropy_hotspot` on PDFs
is an open decision waiting on a labelled malicious corpus. The CHM joins
it there rather than being decided differently on the strength of one file.

### Predicted for the four images

The image held only by its icon is released; the other icon's image is
still held by an executable; the CHM's image is still held by its CHM and
its executables. Three of four, from four.

### Tests

1,070 pass. Every mutant of the change was killed: each validator check,
using the validator at all, publishing the frames, a window wholly rather
than partly inside a frame, `None` without regions, `== 0` rather than
falsy, merging adjacent frames, the CHM version bytes, and dropping regions
when a span is cut.

## Version 0.7.6 - what four real disk images said

### The measurement

v0.7.5 was run on every disk image on one Windows machine: four, three ISO
and one UDF, 557.7 MB. All four were held at the gate. `disk_image_lure`
fired on none, as predicted, and the ISOs' own `entropy_hotspot` was `low`,
as intended. A drill that printed keys, rule names and the reader's notes,
never a name, said what held each one and why the reader came back short:

```
image 1: udf, 107 MB    entropy_hotspot on the image (not opened, so the image's own)
image 2: iso, 142 MB    virtual_size_mismatch on a PE member, entropy_hotspot on a member
                        note: the listing stopped at the budget, so finding no macro
                        project is not evidence that there is none
image 3: iso,  50 MB    yara_match embedded_pe_header on the image
image 4: iso, 259 MB    yara_match embedded_pe_header on two OLE members (both MSIs)
                        note: the same
```

Three of those lines were defects.

### One large member stopped the walk

A member larger than `archive_max_member_bytes` (64 MiB) was analysed up to
the limit, and then the walk stopped, so every member after it was never
analysed. Installer media always has one large file. The note that said so
was wrong twice over: it blamed "the budget" without saying which limit,
and it was the macro caveat, which is about OOXML and has nothing to say
about an ISO.

The walk now goes on past an oversized member, under the total budget, and
says how many members were analysed only up to the limit. When the total
budget is what runs out, the walk stops as before and the note names the
total limit. The macro caveat is said only of a ZIP. ZIP and TAR get the
same change: an oversized member stopped them too.

### An image counted its members' YARA matches again

An ISO stores its members as they are, so an executable in one matched
`embedded_pe_header` twice: on the member, and on the image. The archive
extractor now publishes where its members are, and a YARA match whose every
offset lies inside members of a container whose members are analysed (ISO,
FAT, TAR) is kept at `low`, saying so. A match with any offset outside
every member, in an image's free space for instance, keeps its severity,
because no member's report will carry it.

### A PE inside an installer package is the package working

Both MSIs matched `embedded_pe_header`: an MSI carries its custom actions as
executables. A rule can now declare, in `expected_in`, the kinds of file in
which its match is the format working (`rules/AUTHORING.md`), and a match
in one is kept at `low` and says so. `embedded_pe_header` declares `msi`.
A PE inside a Word document is still `medium`.

### Found on the way

A YARA finding's `first_offset` evidence read `offset` from a string match,
which has only `offsets`, so it was always `None`. It is the first offset
now.

### What this does not change

The PE keys holding images 2 and 4 by their members, `virtual_size_mismatch`
and `entropy_hotspot`, are the open decisions they were on the binary
corpora: installers trip them, and only a labelled malicious corpus prices
what lowering them would miss. Four images is a sample that says the lure
key is quiet on these and that an image is held by what is inside it.

### Tests

1,059 pass. Every mutant of the change was killed: the total budget check,
the oversized count, the ZIP-only caveat, the extents from images and from
TAR, publishing them, the total limit's note, `expected_in` matching only
the declared kind, every offset rather than any, never raising a severity,
calling the placement at all, the `first_offset` fix, the OLE kind, and the
rule's own declaration.

## Version 0.7.5 - disk images

### Why images

Windows marks a file from the internet, and before November 2022 the files
inside a mounted image did not inherit the mark. So after macros were
blocked, one of the commonest deliveries for a while was an `.iso` or an `.img`
holding a shortcut and the DLL it starts, the DLL hidden so that the
person who mounts the image sees one icon. Until this release an image was
`unrecognised_format`, and its members were never looked at.

### What is opened

Two formats are opened, by `disk.py`, which reads their own structures
and nothing else:

- **ISO 9660**, from the Joliet tree when there is one (that is where
  Windows writes long names), from the primary tree when there is not. A
  file whose existence flag is set is one Explorer does not show.
- **FAT12, FAT16 and FAT32**: the boot sector's parameters, the allocation
  table, directories with their long names (checked against the short
  name's checksum, so an orphaned long name names nothing), and the case
  flags Windows uses for an 8.3 name. The hidden attribute is the one
  Explorer reads.

Members are handed to the archive extractor, staged under the same budget
as a ZIP's, and analysed as children, so the shortcut inside an image is
read by v0.7.3's reader and the DLL by the PE parser.

Three more are recognised and not opened, with the reason said: UDF (an
image with no ISO 9660 tree to fall back on), VHD and VHDX (a partitioned
volume, usually NTFS).

An ISO's mark is at 32 KiB, past the 4 KiB header. The pipeline now reads
its header as far as the furthest configured signature reaches (capped at
1 MiB), whatever `header_bytes` says. It is still one slice of the one
read. The image signatures come last in the table, so a polyglot cannot
turn the PE parser off by writing `CD001` at 32 KiB: the first match wins.

### What it says

| key | severity | what it says |
|---|---|---|
| `disk_image_lure` | medium | a visible shortcut, and hidden files beside it |
| `disk_hidden_files` | low | hidden files, and no visible shortcut |

Neither half is unusual alone. Installers ship shortcuts, and an image can
hide a file for an ordinary reason. A shortcut on show with the rest hidden
is an arrangement made for someone who will double-click the one thing they
can see, which is why it is the only image key at the gate.

**`entropy_hotspot` on a container whose members are analysed is now
`low`.** A hot window in a TAR, ISO or FAT image is a member's bytes, and
the member's own report carries whatever that earns. At `medium` on the
container it was the same window counted twice, and on install media,
which is mostly compressed, it would have been most images. The families
are in config, `member_analysed_families`. TAR is included, which changes
its behaviour too.

### How it was checked

Real images were made by independent tools and read back: xorriso (with
and without Joliet), pycdlib (with the existence flag set) and mkfs.fat
with mtools (FAT12, FAT16 and FAT32, long names, a subdirectory, a hidden
DLL). Every member's name, size, hidden flag and bytes matched. The test
builders `build_iso` and `build_fat` are read correctly by xorriso, mtools
and fsck.fat in turn; the first version of `build_fat` was not, and the
reader had agreed with it, which is why both directions were checked.

Hostile input: every truncation and 1,500 mutations of each format, a
directory that contains itself, a cluster chain that loops, a chain that
ends before its file, a boot sector that is not FAT, a reader asked for
bytes outside the image. Directory count, depth, directory size and the
allocation table read are capped.

### Two corrections to v0.7.4

**The URI item layout was wrong.** v0.7.4 read a two byte data size at
offset 4 and the URI from 6. Measured on 588 URI items from one machine,
the URI began at offset 8 in every one, with a data size of zero: the size
is four bytes. Every URI in that corpus had been found only by the search
by scheme. The direct read now uses the four byte size; the search stays
as the fallback.

**Recent is not mostly web documents.** The v0.7.4 notes said those 588
shortcuts were SharePoint and OneDrive documents. They were not. By
scheme: `ms-actioncenter` 266, `ms-photos` 236, `ms-screenclip` 28,
`https` 24, `ms-screensketch` 16, `ms-gamingoverlay` 7, `ms-settings` 5,
and eight others. They are Windows app activations, notifications above
all, and 25 of 588 were web addresses.

### Tests

1,046 pass. Every mutant of the new code was killed but one: reading the
URI item's data size as two bytes rather than four is equivalent on every
valid item, since the item itself cannot be larger than 65,535 bytes.

## Version 0.7.4 - what Recent is made of

### What the shortcut corpus showed

v0.7.3 was measured on every shortcut on one Windows machine: both Start
Menus, the Desktop, and `Recent`, 1,291 files.

```
gate (medium+): flags 0.0% of benign files
came back short: lnk on 622 file(s)
low  mutexes_present          benign 2.2%
low  lnk_interpreter_target   benign 0.5%
```

The gate and `lnk_interpreter_target` were as predicted (six shortcuts:
PowerShell, its ISE and the command prompt). The other two lines were
defects, and a drill that printed only counts and shell item classes, never
a name, said which:

```
588  lnk: a shell item of class 0x61 was not read    root folder, then a URI
 31  lnk: a shell item of class 0x74 was not read    root folder, then CFSF delegates
  4  classes 0x00, 0x01                               a device, a control panel item
 29  shortcuts with \Local\ somewhere in them        = mutexes_present, exactly
```

### Shortcuts whose item list ends in something else

**Recent is mostly web documents.** Opening a document from SharePoint or
OneDrive leaves a shortcut whose item list is a root folder (Internet) and
a URI item, with no `LinkInfo`. v0.7.3 read neither, so 588 shortcuts had
no target at all. A URI item is now read: the URI follows a data block
whose size the item states, in UTF-16 when its flags say so (libfwsi), and
is accepted only if it reads as a scheme and a colon. If it is not there,
the item is searched for one, so a data block of a different size still
gives up its URI rather than nothing.

**Files under the user's folder are wrapped in delegate items.** Explorer
writes `%USERPROFILE%` as a root folder and each folder and file beneath it
as a `CFSF` delegate holding an ordinary file entry, two GUIDs, and the
extension block with the long name after them. These are read, with the
long name found by the item's own pointer to its extension block first:
the GUIDs are 32 arbitrary bytes and can hold the block's signature.

**Root folders are read.** Known ones become the start of the path (This
PC, Internet and Network become nothing; the user's folder becomes
`%USERPROFILE%`; Documents becomes `%USERPROFILE%\Documents`) and any other
is written the way the shell writes a parsing name, `::{GUID}`. A volume is
read only when its flags say it has a name, so a phone's volume, which has
a GUID where a drive letter would be, is no longer read as one.

**An item that is not read is a gap only when nothing else names the
target.** v0.7.3 said `came back short` for every unread item, including
on shortcuts whose `LinkInfo` had given the whole path. Unread classes are
now listed in `unread_items`, and they are a problem only when neither
`LinkInfo` nor the environment block names the target, because then the
item list's own path stops short or never starts.

### `mutexes_present` on paths

The mutex pattern began with `\b`, and `\b` sits between `\` and `L`, so
every `AppData\Local\...` in every file was a named mutex. The 29 shortcuts
holding `\Local\` were exactly the 29 it fired on. It now refuses a match
straight after a path separator or a word character. This is older than
shortcuts: every corpus measured before this release counted these, at
`low`.

### Tests

1,013 pass. Every mutant of the new reading was killed: where a root starts
the path, `::{GUID}` for unknown roots, the volume name flag and its 20
byte field, the delegate signature and its inner file entry, a URI
replacing what came before, the data block offset, the Unicode flag, the
search by scheme, the item pointer and the signature fallback, the rule for
when an unread item is a problem, `unread_items` in the report, and both
halves of the mutex lookbehind.

## Version 0.7.3 - shortcut files

### Why shortcuts

When Office began blocking macros in files from the internet, the
attachment that replaced the macro document was, more often than not, a
shortcut: `invoice.pdf.lnk`, usually inside an archive or a disk image,
starting `powershell -w hidden -enc ...` when opened. Explorer never shows
the `.lnk` extension, even with extensions turned on. Until this release a
shortcut was `unrecognised_format` and nothing else.

### What it reads

A shortcut starts with its header size and a class identifier, twenty bytes
no other format starts with, so it gets a magic number and a family, `lnk`.
The new `lnk` extractor reads the structure (MS-SHLLINK) from the one pass
the stream extractors share, keeping at most `lnk_max_bytes` (1 MiB):

- **the target, from every place a shortcut names one**: the shell item
  list, the `LinkInfo` block and the environment block. They need not
  agree, and a shortcut whose item list says Notepad and whose environment
  block says PowerShell is reported as both. A reader that trusted one
  place would be a reader told which place to trust.
- the working directory, the icon location (from either place it can be),
  the window it asks for, and the machine name of the computer it was made
  on, from the tracker block. These are paths and a host name, reported
  through `safe_text` the way member names are, because they are what an
  analyst pivots on.
- **the arguments, which never reach a report**, for the reason a script's
  text does not. Their length and the longest run of whitespace in them do.

The shell items store an 8.3 primary name, `POWERS~1.EXE` for
`powershell.exe`, which says nothing about what runs. The long name is in
an extension block whose layout moved twice between Windows versions; it is
read for every version, found from the pointer each item keeps to it, and
preferred, because it is the name the shell resolves.

### What it says

The command line, target and arguments together, is handed to the script
reader from v0.7.2, so a shortcut needs no dropper rules of its own and
cannot disagree with a script about what a dropper is. Two things are done
to it first:

- **whitespace is collapsed**, so arguments padded with spaces or line
  breaks to push the command out of the Properties dialog push nothing out
  of reach of the shapes;
- **for a `cmd.exe` target, the caret is removed**, because
  `p^o^w^e^r^s^h^e^l^l` is `powershell` to cmd.

| key | severity | what it says |
|---|---|---|
| `lnk_dropper` | medium | the command line has the shape of a dropper, named |
| `lnk_interpreter_target` | low | it starts PowerShell, cmd, mshta, wscript and the like |
| `lnk_padded_arguments` | low | a run of 64 or more whitespace characters, or any line break, in the arguments |
| `lnk_document_icon` | low | it starts an interpreter wearing a document's icon or a document program's |
| `lnk_hidden_window` | low | it asks for no window, or starts an interpreter minimised |
| `lnk_appended_data` | low | bytes after the shortcut's terminal block |

Only the shape is at the gate, as with scripts. Every Start Menu has a
PowerShell shortcut, Git's shortcuts start a shell, and nothing in the
other four keys is something an ordinary shortcut never does. Each may
earn a higher severity on a measurement; none has one yet.

### Measured

77 real shortcuts from a Windows Start Menu (the others there are hard
links Windows shares between profiles, which the device bridge would not
read):

```
gate (medium+): flags 0.0% of benign files
benign families: lnk 77
```

No `lnk_` key fired on any of them. Every field was compared with
LnkParse3, an independent parser, on all 77: arguments, icon, working
directory, relative path, LinkInfo path, environment path and machine name
agreed on every one, and the long names read from the shell items agreed
with the LinkInfo path on all 63 shortcuts that have both. pylnk3, a third
implementation, writes shortcuts that this reader reads, and reads the long
names out of `build_lnk`'s for extension block versions 3, 7, 8 and 9.

A larger benign set is on every Windows machine: the Start Menu of the
current user, the Desktop, and `Recent`, which holds a shortcut for every
document opened lately.

### Hostile input

Every truncation of a shortcut, 3,000 randomly mutated ones, an item list
claiming 65,535 bytes, a `LinkInfo` claiming 4 GiB, a string count past the
end and a chain of a thousand extra blocks are read without raising, and
the result says what was cut short. The item count, the block count and the
bytes kept are capped, and every offset the file supplies is checked
against what was read.

### Found on the way

**A test constant shadowed another 2,800 lines away.** The shortcut tests
defined `_CMD` for cmd.exe's path; the DDE tests had defined `_CMD` for a
DDE field, and six of them failed reading a path where a field should be.
Caught because they failed. A test function defined twice would not have
been: the first silently stops running. A test now fails if any
module-level name in the test file is defined twice. There were none
before this release.

### Tests

990 pass. Every mutant of the reader was killed: the extension block
offsets and pointer, the printable check, the alignment after an odd
length name, whitespace collapsing, caret removal, reading every target,
the padding threshold, line breaks, the icon rule, the minimised rule,
appended data, the dropper's severity, the block cap, the read limit and
its note, the Unicode `LinkInfo` path, the ANSI strings, the family gate,
`safe_text` on paths, the environment and icon blocks, the machine name,
unread shell items, and the terminal block.

## Version 0.7.2 - script files

### Why scripts, and why now

Since Office began blocking macros in files from the internet in 2022, most
first-stage attachments have been scripts or shortcuts to them: `.ps1`,
`.vbs`, `.js`, `.hta`, `.wsf`, `.bat` and shell. None of them has a magic
number, so until this release every one came back `unrecognised_format`
and nothing else, however plainly it said what it was for. Of 21 delivery
formats probed after v0.7.0, none reached the gate, and scripts were the
largest share of that gap.

### What it reads

A new stream extractor, `script`, reads any file nothing else identified
(`unknown`, or `script` by its shebang). It takes its bytes from the one
pass every stream extractor shares, decides from the first 4 KiB whether
the file is text at all, and keeps at most `script_max_bytes` (1 MiB). A
binary costs one small check and no buffer. Text is decoded with its byte
order mark if it has one, and as UTF-16 if it has none and half its bytes
are NUL, which is how PowerShell often saves.

The language is the one with the most distinct features in the first
256 KiB, and needs two: one keyword is a mention, two are a dialect. It is
reported, and the corpus counts families by it (`script-powershell`,
`script-batch` and so on) rather than lumping them as `unknown`.

### The rule: what a script can do is ordinary, one shape of it is not

The rule is the VBA scanner's. A build script that downloads a tool, an
installer that starts a process, a logon script that hides its window:
each is a line in somebody's repository. So capability stays below the
gate:

| key | severity | what it says |
|---|---|---|
| `script_dropper` | medium | the script has the shape of a dropper, named |
| `script_execution` | low | it can start a process (PowerShell, `cmd /c`, `WScript.Shell`, ...) |
| `script_hidden_window` | low | it asks for no window |
| `script_download` | info | it can fetch from a network |

What reaches the gate is a dropper's shape, specific enough that an
ordinary script does not take it by accident:

- a PowerShell download cradle: `IEX` and a download verb in one statement,
  either order;
- an encoded PowerShell launch: `-EncodedCommand` or any prefix of it, with
  a base64 argument;
- base64 decoded and handed to `Invoke-Expression`, on one line;
- a Windows binary fetching a URL: `certutil -urlcache`, `bitsadmin
  /transfer`, `mshta http`, `regsvr32 /i:http`, `rundll32 javascript:`,
  `msiexec /i http`;
- a Windows Script Host write-and-run: an HTTP object, a stream written to
  disk, and a `Run` or `ShellExecute`, in one script;
- a download piped to a shell: `curl | sh`, `base64 -d | sh`, `sh <(curl`.

The text never reaches a report. What is reported is the language and names
from the module's own lists, as with VBA.

### What it measured, and what it costs

Over 923 real scripts from the PowerShell, PowerShellGet, PSReadLine and
Chocolatey repositories:

```
gate (medium+): flags 0.3% of benign files
benign families: script-powershell 848, unknown 54, script-shell 11,
                 script-batch 5, script 4, script-jscript 1
medium  script_dropper    benign 0.3%
low     script_execution  benign 43.1%
```

**The three are real download-and-run installers**: Chocolatey's
`setup.ps1`, and the PowerShell repository's `install-powershell.sh` and
`download.sh`, which pipe a download to a shell. That is the key's honest cost, and it is stated rather than tuned
away: an installer that fetches and runs code from the internet has the
shape of a dropper because it is one, and the only thing separating it
from a bad one is whose server it trusts. Nothing here can know that.

Two earlier false positives were removed by reading more carefully, not by
narrowing the shapes:

- **Comments.** Two of the early matches were an official install
  one-liner quoted in help text. Whole-line comments, and PowerShell `<# #>`
  blocks that open a line, are now blanked before the shapes are looked
  for. Only whole lines: a `#` in the middle of a line may be inside a
  string, and stripping from it would let `$a = "#"; IEX (iwr ...)` hide
  the rest of the line.
- **Same line.** A Microsoft test decodes the EICAR string and, two lines
  later, invokes an `echo` of it. Decoding and invoking now have to share a
  line, as the one-liners that do it are written.

`script_execution` at 43.1% is why it is `low`: nearly half of all
PowerShell starts a process.

### What was slower than it should have been

- **One regex with a gap is quadratic.** The first version wrote each shape
  as `IEX[^\n]{0,200}?DownloadString`, which retries the gap at every `IEX`:
  4 MiB of `IEX ` took 33 s. Each shape is now a chain of parts with no gap
  inside any part, each part found once in one linear pass, and the parts
  paired by position with a binary search. The same 4 MiB is about a
  second a MiB at worst, and the cap is 1 MiB.
- **Ordinary text paid for every pattern.** A megabyte of plain
  PowerShell took 1.2 s, nearly all of it in patterns that cannot match a
  file without a particular word in it. Every shape and every capability
  now names the literals it needs, and is skipped when the case-folded
  text lacks them, as the v0.7.1 secret rules are. The same megabyte takes
  0.14 s; a megabyte containing every literal at once, 0.66 s. A test
  checks every answer is the same with and without the literals, in every
  case form `re` treats as equal, and another walks all of Unicode for
  characters `re` matches to an ASCII letter that case folding does not
  take to it: there are two, `\u0130` and `\u0131`, and they are folded by
  hand.
- **The first version read the file twice.** It was a random-access
  extractor that opened the file again and decoded a megabyte before
  deciding whether it was text. The v0.1.2 test that every file is opened
  once and read once caught the first, and the peak memory test the
  second.

### Tests

944 pass. Every shape has a control that reaches the gate and ordinary
scripts that do not; help text, a `#` mid-line, decoding and invoking on
different lines, parts too far apart, one feature alone, and fetching and
running without writing each have a test that fails if the rule they
depend on is removed. Every mutant of the gap bound, the two-feature rule,
the write part of the WSH shape, the UTF-16 heuristic, dropping a binary's
buffer, the dropper's severity and the literal tables was killed.

## Version 0.7.1 - the rest of every long string

### What the document corpus showed

The v0.7.0 run over 273 documents said `came back short: strings on 1417
file(s)`: 1,417 of about 3,975 files and parts. The note was true and
understated. A printable run longer than `strings_max_length` (1,024 bytes)
gave its first 1,024 bytes to every reader in this extractor and the rest
to nothing, and an OOXML part is usually one run from start to end. So for
every `.docx`, `.xlsx` and `.pptx`, a URL, address, path or credential more
than a kilobyte into a part was never looked at:

```
document.xml   10,216 bytes
before   urls: the namespace in its first line
after    urls: that, and https://deep-link.example/report, 10 KB in
```

The ceiling was meant to bound memory, and it did; it also bounded what was
read, which nobody chose. The retained-string cap had the same side effect
one level up: indicators came from the first 2,048 strings kept, so a file
with more strings than that was searched in part.

### Reading it all, in bounded memory

**Every indicator pattern excludes spaces, quotes and angle brackets from
its value.** No URL, address, path or email can contain one. So a long run
is now handed over in blocks of the ceiling, and each block is read up to
its last such break, with the unfinished token carried into the next. Every
token is read exactly once and whole, with the character before it as
context. Nothing is read twice, and no half value has to be explained away.

Only a single token longer than the ceiling with no break in it (a base64
blob, say) is still cut, and only that is now reported:

```
strings: 1 token(s) longer than strings_max_length with no break in them
were read only up to it, setting aside 1 indicator(s) left incomplete by
the cut
```

The v0.5.4 rule still applies to it: a value against the cut is half of
something, and is counted as a fragment rather than reported. A long run
that is read in full says nothing, so the 1,417 should fall to the handful
of parts that hold an unbroken blob.

Indicators, secrets and API names are now collected as runs arrive, over
every string, rather than afterwards over the retained list. The retained
cap shortens the listed text (`strings_include_text`) and nothing else, and
says so only when the text is listed.

### What it cost, and how much of that was avoidable

Reading all of a part is more work than reading its head. The first version
took 19 MiB of XML-like text from 1.9 s to 13.2 s, and nearly all of that
was avoidable:

- **Exact pre-filters.** Every secret rule and every indicator pattern has
  a substring its matches must contain (`AKIA`, `ghp_`, `://`, `@`, `:\`).
  A rule none of whose substrings is in a stretch of text cannot match it,
  so it is not run. A substring test is a scan at memory speed, and the
  rules' leading lookbehinds defeat the regex engine's own literal shortcut.
  The email pattern alone tried sixty four characters at every word before
  failing on `@`. Tests hold each hint list in step with its patterns, with
  an example match per rule, so a rule added without a hint fails.
- **A regex where a byte loop was.** Finding where a long run ends walked it
  a byte at a time in Python, 1.3 s per 5 MB. That loop was in v0.7.0 too.

```
19 MiB of XML-like text      v0.7.0  1.94 s   v0.7.1  2.19 s
19 MiB with no break in it   v0.7.0  1.99 s   v0.7.1  0.45 s
```

### Three chunk-size dependencies, found by fuzzing before release

This extractor's one promise is that its result does not depend on how the
file was read in chunks. A fuzzer compared every result at chunk sizes of
1, 2, 3, 7 and 64 bytes against the whole file, over random mixes of ASCII,
UTF-16, breaks, indicators and long tokens. The first draft failed it, and
each failure became a test:

- **A final block of exactly the ceiling** was marked last when the run was
  held whole in one buffer and not last when it arrived across chunks, and
  the token reader cuts the two differently. Whole blocks are never last
  now, on either path.
- **A half pair held over a chunk boundary.** A printable byte after the
  last UTF-16 pair, with a boundary right after it, was kept as part of the
  run because only the next chunk showed no NUL follows. A UTF-16 run has
  an even length, and an odd one now ends on that byte.
- **A UTF-16 run starting right after printable ASCII**, which the pattern
  forbids. The path for a long run that reaches the buffer's end took its
  start from a backwards walk that never asked the pattern. This one is from
  v0.4: the text it wrongly included used to be cut away as a fragment, so
  it never showed. The pattern now says where the run starts.

On ASCII, no result depends on the chunk size. On mixed ASCII and UTF-16,
17 of 1,000 random inputs still do, against 23 for v0.7.0 on the same
inputs, and every remaining case gives the same answers on both versions:
it is the ambiguity this class has documented since v0.4, a UTF-16 string
that begins right after ASCII with no NUL between.

### What will move on a corpus

`urls_present`, `ipv4_present`, the path keys and `secret_candidate` read
more of every document, so their rates should rise. None of them is at the
gate, so the gate should not move. `maltriage diff` against the v0.7.0 run
will show which files changed and why.

### Tests

Fifty more than v0.7.0, 900 in all. Five old tests encoded the old cut
and were rewritten to the new behaviour with their intent kept: a half
value is never reported, and now fewer values are halved.

Seventeen mutants. Seven were caught at once. Four became tests: a half
pair at the end of a long run, the same at the end of the file, an offset
after a dropped token, and the context tier for names other than
`password`. One only costs speed and is held by the hint and timing tests.
Four are equivalent. **One I called equivalent was not:** emitting a final
block of exactly the ceiling as not-last changes nothing in a single
buffer, so no test failed, and it was the first of the three chunk-size
bugs above. The fuzzer found what the reasoning missed, and the three fixes
each fail their test when reverted.

## Version 0.7.0 - what changed between two runs

The first v0.7 item. Since v0.5.17 every release was checked the same way:
run the document corpus again with `--per-file`, then compare the two JSON
files by SHA-256 for files that changed their keys or severity, files added,
and files gone. That was done by hand each time, and a check done by hand is
the one that gets skipped when it matters.

```
maltriage diff OLD.json NEW.json [--json PATH] [--show N] [--fail-on-new-flags]
```

On the real document runs from 1 November, it reports exactly what the hand
comparison found: one shared file whose `yara_match` disappeared (the run
without YARA), and ten files added (three PDFs, four `.docx`, three cloud
placeholder stubs), one of them held at the gate.

### What it compares

- **Content, not names.** The unit is the SHA-256 the per-file records are
  keyed by, so a file renamed or moved between runs is the same file, and a
  file edited is one gone and one added. Neither input carries a name or a
  path, and neither does the output.
- **Copies count.** Two copies of a content are two files, as in every rate
  the corpus states, and one copy arriving or leaving is one file.
- **Severity as well as keys.** A release that raises a key's severity
  changes no keys on any file, and moves files across the gate. That is the
  change a diff most needs to show, and a test holds it.
- **Selections.** Two runs over different extension selections are two
  different populations, and the diff says so above every number.

Files newly held at the gate are listed first, then those released, then
the rest, twenty by default; `--json` writes every one.

### For CI

`--fail-on-new-flags` exits 1 when a file the gate did not hold is now held,
whether it changed or arrived. Released files and quiet runs exit 0. An
input written without `--per-file`, or one that is not a corpus result at
all (a manifest, say), is a usage error that says which and what to do.

### Tests

Fifteen new, 850 in all. Twelve mutants; two survived a first pass and
became tests: a copy arriving, and a severity change with the same keys.

## Version 0.6.8 - a sweep for costs an author can multiply

The readers doubled between v0.5.16 and v0.6.7, and v0.6.5 found a
quadratic field reader only because the code around it was being read for
another reason. So this release is a deliberate pass over every reader,
in two halves.

### Fuzzing found nothing

Every reader was fed damaged copies of valid input: the suite's fixtures,
and the oletools test files written by Office, with bytes flipped, length
fields set to 0, 0xFFFF, 0x7FFFFFFF and 0xFFFFFFFF, runs deleted and runs
repeated. Ten targets, from the OLE2 reader as a whole down to the BIFF12
record walker on its own:

```
cases          about 94,000 (five seeds)
crashes        0 outside the errors each reader raises on purpose
slower than 2s 0         worst single call 35 ms
peak memory    at the configured read limits, nowhere else
```

That is the result a parser built on bounded walks should give, and it is
also the limit of fuzzing: a random byte rarely builds the input that makes
honest code do a lot of work. Every problem below was found by reading.

### Reading found four

| Where | What an author could do | Before | After |
|---|---|---|---|
| VBA stomping check (v0.6.7) | 4,096 compiled strings, each searched across a 4 MiB source | 8.9 s per module | 0.27 s |
| VBA line count (v0.6.3) | a module of nothing but `Attribute` lines, popped from the front of a list | quadratic: 0.8 s at 2 MiB | 0.03 s at 4 MiB |
| Excel 4 reader (v0.6.4) | forty relationship files differing only in case, each re-reading one workbook | 11.3 s, and one macro sheet reported forty times | 0.29 s, one sheet |
| `.ppt` objects (v0.6.6) | thirty two objects of 8 MiB of zeros, returned as one list | 264 MiB from a 266 KiB file | 24 MiB |

**The stomping check** now tokenizes the source once into its string
literals and comments, as the p-code stores them (a doubled quote is one
quote; a comment runs from its apostrophe to the end of the line), so a
compiled string is a set lookup. One the tokenizer misses, a `Rem` comment
for instance, falls back to a search of the source, and those are capped at
64 per module. Past the cap the check says it came back short rather than
calling the module either stomped or clean.

**The Excel 4 reader** read every relationship file that named a macro
sheet, and member names compare without case. Each workbook part is now
read once, and the `.xlsb` DDE reader does the same for external links:
two relationships to one link are one link.

**The `.ppt` reader** returns its objects one at a time, and all of them
together may inflate to `ppt_max_total_bytes` (64 MiB), past which it stops
and says so.

### The pattern

Three of the four are the same mistake: a bound on each item and none on
how many items, which is the lesson the PE extractor learned about its
section table. A cap on
a module, a part or an object is not a cap on the work when the number of
them is also the author's to choose.

### Tests

Seven new, 835 in all, each holding one of the costs above. All seven fail
against v0.6.7.

## Version 0.6.7 - what the compiled lines say

v0.6.3 caught a stomped VBA module when its source could not account for
the number of compiled lines, and said what it could not catch: a decoy with
exactly as many lines as the code it replaced. This release reads what the
compiled lines contain, and catches that decoy when it changed a string.

Named v0.6.7 rather than v0.7.0 because it finishes a v0.6 item. v0.7 is
the measurement release, and its first item, a labelled malicious corpus,
is not something this repository will ever hold.

### Strings, found without opcodes

Each entry in a module's line table gives a line's length and its offset
from the end of the table. Inside a line, a string literal or a comment is a
two-byte length followed by that many bytes, padded to keep the line a run
of 16-bit words. Decoding the opcodes around them would say exactly where
each string is, but opcode numbers change between VBA versions, and
`pcodedmp`, which has the tables, is GPL while this project is MIT. So
nothing was taken from it but structural facts, and the strings are found
by shape: a printable run of at least four bytes behind a length that fits
exactly, on a word boundary, inside a line.

**Inside a line, not anywhere in the p-code.** v0.6.3 measured the whole
module header and found printable noise in every real module (`Offi@`,
`}`^V2`). Inside the lines there was none. Across eight real Office modules
(versions 0x97 and 0xAF, one of them out of a `.ppt`), the strings found
were exactly three, a comment and two literals, and each is in its source.

### The check

A module whose compiled lines hold a string its source does not is
`vba_stomped`, `literals differ`. The source is searched for the string as
it is and with its quotes doubled, since that is how VBA writes a quote
inside a string. On real compiled code from the oletools set, `Modul1`
with its own source passes, and with a decoy of the same three lines and a
different message it is caught, which v0.6.3 could not do.

A decoy cannot keep a payload's URL, command line or encoded blob without
keeping the payload in plain sight, which is why strings are the half of
the compiled code worth reading first.

The report gains a count of compiled strings per module, never the strings.

### What still passes

A decoy that keeps every line and every string of what it replaced and
changes only what the code does with them. Seeing that needs the opcodes.

### Tests

Eleven new, 828 in all. Ten mutants; one survived a first pass (reading at
odd offsets) and became a test of word alignment.

## Version 0.6.6 - what a presentation keeps inside itself

A `.ppt` keeps nearly everything in one stream, `PowerPoint Document`, as a
tree of records. Its VBA project is one of them, and so is every embedded
object, each a compound file of its own, usually zlib-compressed. So until
now a `.ppt` with macros reported none, and one carrying a Packager object
reported no package, though the readers for both were already here.

### Reading it

The record tree is walked iteratively, with a depth limit, a record budget,
and every child clipped to its parent: a container that claims two
gigabytes is read for as long as the stream lasts and no further. Each
`ExOleObjStg` record is inflated behind its declared size, which is capped
before it is trusted, and the compound file inside is handed to the OLE2
reader one level down and no further, so a presentation embedded in a
presentation is not opened.

**PowerPoint writes the zlib stream without its end marker.** The oletools
`sample_with_vba.ppt` inflates to exactly its declared 10,240 bytes and then
simply stops, so reaching the declared size is success. Falling short of it
is said.

An encrypted presentation is marked by an `EncryptedSummary` stream, and
the records after that are ciphertext. It is now `ole_encrypted`, and its
records are not walked.

### On the real files

- `sample_with_vba.ppt`: `ole_macros`, and its one module matches the
  source `olevba` extracts, by SHA-256
- the five `.ppt`, `.pps` and `.pot` files with embedded objects:
  `ole_embedded_package` on every one
- `encrypted.ppt`: `ole_encrypted`

That makes every encrypted file in the test set reported, 18 of 18 across
`.doc`, `.xls`, `.ppt` and every OOXML format, and none of its 99 files
comes back short.

### Tests

Fifteen new, 818 in all. Fourteen mutants; one survived a first pass, a
child record not clipped to its parent, and the test written for it shows
what that costs: reading record headers past the end of the stream.

## Version 0.6.5 - a link in a binary workbook, and two readers made honest

### DDE links in .xlsb

A `.xlsb` keeps its external links as BIFF12 records rather than XML, so the
v0.5.18 pattern never saw one: the oletools `dde-test.xlsb` reported nothing.
Each linked source opens with a `BrtBeginSupBook` record whose type says
what it is, and type 1 is a DDE link whose first string is the application
Excel starts. The second string, the topic, is the command line, and stays
in the sample.

The external link parts are found through the workbook's relationships, not
by name, and a DDE-shaped record in a part some other relationship points at
is not read as one. Relationship targets resolve as OPC resolves them:
relative to the part, or from the root when they start with `/`.

`dde-test.xlsb` now reports `ooxml_dde_command`, which makes every DDE file
in the test set found, in all eight formats that have one.

### The OOXML field reader was quadratic

Found while reading the code this release extends, not by a report. The
v0.5.18 reader built each field's instruction by adding every `instrText`
piece to a string, which copies the string each time:

```
before   1.3 MiB of pieces   0.32 s     after   0.03 s
         5.1 MiB             10.53 s            0.11 s
                                       12.1 MiB   0.26 s
```

A part is read up to 8 MiB and a document may hold many parts, so one
crafted `.docx` could hold a scan for minutes. The `.doc` reader in v0.6.2
was written with lists from the start, after the same thought; this one
predated it. Both now keep the pieces of an instruction as a list and join
them once, when the field closes. A test holds a 6 MiB part under five
seconds.

### Both field readers read too-deep fields anyway

Writing the test for the OOXML reader's new nesting cap found that the cap
in the `.doc` reader did not do what it said. A field opened past the cap
was skipped, but its text and its dividing mark were not: they went to the
field around it. So a `DDEAUTO` too deep to read was read anyway, as part of
its parent, and the "nested deeper" note never fired once the fields closed.
Both readers now skip everything inside a field past the cap until it
closes, and carry on reading after it.

### Tests

Ten new, 803 in all. Twelve mutants across the three changes. Five survived
a first pass: two became tests (a skipped field that never stops being
skipped, and a record read from a part that is not an external link), one
was a guard that could not change the outcome and was removed rather than
kept untested, and two are equivalent (ASCII XML cannot spell a two-byte
BIFF12 record type, and a check made redundant by the stack it guards).

One test of mine was itself wrong: it patched bytes inside a finished ZIP
and changed nothing, so it failed on correct code. The writer takes a
parameter now.

## Version 0.6.4 - macros that are cells

Before VBA, Excel's macros were formulas on a sheet of their own, and Excel
still runs them. From 2020 to 2022 they were how a large share of malicious
workbooks ran (Qakbot and Emotet among them), because a scanner looking for
a VBA project finds none: the code is cells. Until this release maltriage
reported nothing on any of them. The oletools test set has one harmless
Excel 4 sample saved six ways, and v0.6.3 said nothing about any of the six.

### Three facts, no formula evaluation

- **A macro sheet exists.** In a `.xls` the sheet table marks its type, and
  so does the sheet's own BOF record. They are separate fields, and either
  is enough here, since a reader trusting one would miss a file that set
  only the other. In a `.xlsm` or `.xlsb` the workbook's relationships point
  at a `macrosheets/` part.
- **It is hidden, or very hidden.** Very hidden is a state Excel's own
  menus cannot undo, which is what a sheet nobody is meant to see is set to.
  The finding says how many of each.
- **A name starting `Auto_Open` points into the workbook.** Excel runs it on
  open. It matches the prefix, so `auto_open2` and `AUTO_OPENxyz` run too,
  and droppers use exactly that; `MyAuto_Open` and `Auto_Close` do not.

| Key | When | Severity |
|---|---|---|
| `xlm_macro_sheet` | any Excel 4.0 macro sheet | `low` |
| `xlm_auto_open` | a macro sheet, and a name Excel runs on open | `medium` |

The split is the VBA one. A macro sheet in an old finance workbook is
ordinary; one Excel runs because the file was opened is what the campaigns
shipped. An `Auto_Open` name with no macro sheet is nothing.

The formulas never reach the report. A test plants a marker in a macro
sheet and checks the whole report for it.

### Three containers, one answer

A `.xls` is BIFF records in the `Workbook` stream (`Book` for Excel 5, whose
names start a byte earlier). A `.xlsm` is XML, read by local name so the
relationship prefix is the author's choice, with the workbook found through
its relationships rather than by name. A `.xlsb` is BIFF12, binary records
whose type and size are variable-length integers. Each reader returns the
same shape and one function writes the findings, and a test saves one
workbook all three ways and checks the three reports say the same thing.

### Measured on the real samples

```
excel4_sample_macro.xls                 xlm_auto_open  xlm_macro_sheet
excel4_sample_macro.xlt                 xlm_auto_open  xlm_macro_sheet
excel4_sample_macro_excel5_format.xls   xlm_auto_open  xlm_macro_sheet
excel4_sample_macro.xlsm                xlm_auto_open  xlm_macro_sheet
excel4_sample_macro.xltm                xlm_auto_open  xlm_macro_sheet
excel4_sample_macro.xlsb                xlm_auto_open  xlm_macro_sheet
```

All six at the gate. **olevba reports the first three and not the last
three**: it does not look for macro sheets in OOXML. Nothing fired on the 15
other workbooks in the set.

### `.xls` encryption

A `FILEPASS` record in the workbook globals means everything after it is
encrypted, the sheet table included. It is now `ole_encrypted`, and the
reader stops there rather than reading ciphertext as sheet types. All three
encrypted `.xls` files in the test set report it; none did before.

### Tests

Twenty one new, 793 in all. Fifteen mutants; one survived a first pass and
taught something. A BIFF12 decoder that forgets to clear the continuation
bit reads a two-byte size correctly whenever the second byte is odd, and a
first test record of 431 bytes happened to have an odd one. The test now
uses 301 bytes, which separates them, and says why.

## Version 0.6.3 - the code that runs is not the code shown

Office stores every VBA module twice: as compiled p-code and as source.
When the document opens in the Office version that compiled it, the p-code
is what runs. A stomped document has its source replaced after compiling,
with something harmless or with nothing, so every check that reads the
source reads a decoy. That includes `vba_auto_exec`, `vba_execution` and
`vba_autorun_execution` from v0.5.20, which is why this was the gap v0.6.0
named.

### What was measured before anything was built

The p-code format is undocumented. `pcodedmp` is the reference, and it
locates a line table in each module (a dword at 0x19, a table opening with
0xCAFE, a line count four bytes in). Two questions were put to the seven
real Office modules in the oletools test set, from Office versions 0x97 and
0xAF:

- **Does the line table match the source?** Exactly, all seven: the count
  equals the source's lines with the header attributes left out.
- **Are the printable strings in the p-code all in the source?** No. Every
  "absent" run was binary noise from the p-code's own structures (`Offi@`,
  `}`^V2`). A rule built on raw strings would have fired on every real file.
  Literals are in there, but finding them means decoding opcodes, and the
  opcode numbers change between versions.

So the check is the line table, and the strings idea is recorded as the
reason it is not.

### The check

`vba_stomped`, **medium, at the gate on its own**, when a module's compiled
code has lines and either:

- the source holds no code at all (`source missing`), or
- the source cannot account for the number of compiled lines
  (`line count differs`)

On its own because the decoy is harmless by design, so nothing that reads
the source can find anything, and because Office never writes this: the two
disagree only when a tool rewrote one of them.

It is deliberately slow to fire:

- **A range, not a number.** Whether a `_` continuation is one compiled line
  or several, and whether trailing blank lines and attributes inside a
  procedure count, is not documented. Any count those choices allow is
  accepted. Header attributes are never lines, so a decoy cannot pad its
  way to a match with them.
- **Compiled to no lines is ordinary.** Office leaves a module uncompiled
  until it is needed, so source with an empty line table is not flagged.
  Code with nothing shown is the technique; the reverse is not.
- **Version 0xFFFF is not judged.** MS-OVBA has a writer store it to mean
  "recompile from source", so that p-code never runs. VBA5 (Office 97)
  projects are not judged either; their header is laid out differently.
- **A source cut at the cap is not judged.** It has fewer lines than it
  compiled to, for an honest reason.
- Mac projects store p-code big-endian, and are read that way.

### Proved on real compiled code

The `NewMacros` p-code from the Office-written `oleform-PR314.docm`,
paired with its own source, a two line decoy, and an emptied source:

```
honest : not stomped
decoy  : line count differs
empty  : source missing
```

and nothing fired on any of the seven real modules as they are.

### What it does not catch

A decoy with exactly as many lines as the code it replaced. Comparing what
the lines *say* needs a p-code disassembler, which is what `pcodedmp` is,
and that is v0.7. The changelog says so because a check that is easy to
pass should not be read as one that is hard to pass.

### Tests

Fourteen new, 772 in all. Thirteen mutants; two survived a first pass and
became tests: p-code long enough to have a table but without its magic, and
header attributes counted as lines.

## Version 0.6.2 - the fields in a .doc

### First, the whole v0.6 reader against real Office files

The positive controls in v0.6.1 were built by this project's own writers, so
they proved the path and not the formats. `oletools` keeps a set of harmless
test documents written by Office itself (99 files once its zipped ones are
unpacked: DDE tests, encrypted documents, embedded objects, VBA forms,
external links), and v0.6.1 was run over all of them before anything here
was written. Nothing was committed; the repository holds no sample files.

What it read correctly, first time:

- DDE in `.docx`, `.docm`, `.xlsx` and `.xlsm`: `ooxml_dde_command` on all four
- Every encrypted OOXML document: `ole_encrypted`
- Embedded package objects in Word and Excel, both formats
- External links in every OOXML format
- **Real Office VBA.** The four modules of `oleform-PR314.docm` came out
  byte for byte the source `olevba` extracts, by SHA-256. Until now the VBA
  reader had only met projects this suite wrote.

What it got wrong, fixed here:

- **A note that fired on every encrypted document.** Each claimed one more
  FAT sector than the file could use, and v0.5.19 called that a problem, so
  every one of them came back short. Office and the encryption tools
  allocate a sector or two more than they need, which is harmless. The note
  now fires only when a header claims more FAT sectors than the file has
  sectors of any kind.
- **DDE in a `.doc` was not read at all**, which v0.5.18 said. It is now.

What it does not read, recorded in the roadmap: DDE in `.xlsb`, Excel 4
macros, VBA and embedded objects inside a `.ppt`, and `.xls` encryption.

### Reading the text of a .doc

A `.doc` keeps its text in the `WordDocument` stream, but not in order and
not in one encoding. The header says which of two table streams is live and
where the piece table is in it; the piece table maps runs of characters to
offsets in the stream, each run either UTF-16 or one byte per character.
Fields are in the text: 0x13 opens one, 0x14 divides instruction from
result, 0x15 closes it, and they nest.

So a field is read the way the OOXML reader reads one, with the same helpers:
the instruction is what sits between the opening and dividing marks, a
nested numeric `QUOTE` contributes its value and any other nested field its
cached result. The findings come from one shared function, so a `.docx` and
a `.doc` say the same thing about the same field. The keys are
`ole_dde_command` (medium) and `ole_dde` (low), named for the format as
`ooxml_macros` and `ole_macros` are.

On the real files it agrees with `msodde`: `DDEAUTO` and `DDE` naming
`cmd.exe` in the Office 2003 and 2016 tests, `DDEAUTO` in the Office 2013
UTF-16 Korean one, nothing in `harmless-clean.doc`.

**It also finds one `msodde` does not.** `msodde` reads the `WordDocument`
bytes as they lie. A field split across a one-byte piece and a UTF-16 piece,
stored in the opposite order, is two fragments in two encodings there and one
field through the piece table. A test holds both halves of that.

An encrypted or obfuscated `.doc` (the header flags stay readable) is now
`ole_encrypted`, as an encrypted OOXML document already was.

### Bounded, and one bug the tests caught first

The piece count, the text length and the streams read are capped. A field
flood (half a million unclosed fields around four million characters) stays
under 64 MB, because instructions are kept as lists of runs rather than
strings grown a character at a time, and nesting stops at 64.

The first version shared one flag between the piece cap and the text cap,
so a document with too many pieces was read for exactly one of them. The
piece cap test failed on its first run.

The text never reaches a report. What is recorded is its length, the piece
count, and the fields as names from this project's lists; a test plants a
marker in the body and in a field's command line and finds neither.

### Tests

Nineteen new, 758 in all. Seventeen mutants; four survived a first pass and
each became a sharper test: a piece's length taken from the wrong start, the
nesting cap, a `QUOTE` with no cached result, and the FAT note's threshold.

## Version 0.6.1 - what ran and came back short

### The measurement v0.6.0 was tagged without

The document corpus, rerun on the v0.6.0 code:

```
corpus: 237 benign
  benign distinct contents: 206 of 237 (31 are copies)
  benign manifest: 237 of 228, 1 MISSING, 10 not in the manifest
  gate (medium+): flags 6.3% of benign files
  benign families: pdf 144, ooxml 70, unknown 23
```

**Both predictions held.** `ooxml_dde_command` and `vba_autorun_execution`
fired on none of it, and no `ooxml_`, `ole_` or `vba_` key fired at all.
Compared file by file against the v0.5.16 run by SHA-256, not one of the 227
files both runs saw changed its keys or its severity, so v0.5.17 to v0.6.0
cost nothing on ordinary documents. The ten files new since the manifest are
three PDFs, four small `.docx` files and three cloud placeholder stubs; the
one missing is the stub that appeared between two runs a week earlier. The
manifest named both, which is what it is for.

The first attempt ran without YARA (the system Python, not the 3.13 virtual
environment), and the report said so on every file: `incomplete: yara on
3612 file(s)`. The rerun inside the environment brought `yara_match` back on
the one PDF it fired on before.

The older formats, for the first time:

```
corpus: 5 benign
  restricted to .doc, .xls, .ppt, .docm, .xlsm, .msg
  benign families: ole-word 4, unknown 1
  gate (medium+): flags 0.0% of benign files
```

Four real `.doc` files read as `ole-word`, with no `incomplete` line. That
looked like the OLE2 reader reading them cleanly. It was not evidence of it.

### The sixth time one question had two answers

The corpus counted `report.errors`: analysis that never ran. It did not
count what `Report.thin()` collects, every extractor's `parse_errors` and
`warnings`: analysis that ran and stopped short. The envelope has counted
both since v0.5.15. So the corpus could say "the OLE reader was missing" and
could not say "the OLE reader gave up on this file", and the second is the
only thing a first run of a new parser on real files needs to know.

The corpus now counts both, apart, because they are different claims about a
rate. The second line looks like this (the counts here are made up):

```
  incomplete: yara on 3612 file(s)
  came back short: ole on 1 file(s), strings on 40 file(s)
```

Once per extractor per file, members included, however many notes it left.
The JSON gains `partial`, always present.

**Expect the new line on every real corpus.** The strings extractor already
says when a run was longer than `strings_max_length` and only its start was
read, which is how a URL past the cap would be missed, and ordinary
documents have long runs. That was always true and always in the envelope;
the corpus report now says it too.

This is the same defect class as the corpus gate (v0.5.5), the exit code
(v0.5.11), the envelope's severity (v0.5.14) and its "fully examined?"
(v0.5.15), and the manifest's sets (v0.5.17). Each was found by asking what
a number means before believing it.

### Tests

Six new, 739 in all. Five mutants, all caught.

## Version 0.6.0 - documents

The tag for the document release. Most of it shipped already, piece by piece
as each was ready: OOXML identification (v0.5.10), external relationships
(v0.5.16), DDE fields and links (v0.5.18), the OLE2 reader (v0.5.19), and
VBA source with its triggers (v0.5.20). This release adds the last trigger
kind and puts the rest under the number the roadmap gave it.

### A control that runs a macro by being drawn

Once scanners learned `AutoOpen`, droppers moved to ActiveX controls. A
control on a document raises events in that document's module, and some
fire with nobody touching anything: an `InkPicture` raises `Painted` when it
is drawn, a `Frame` raises `Layout`, a `WebBrowser` raises
`NavigateComplete2` when it loads. A handler for one of those runs when the
document opens, exactly as `Document_Open` does.

So a procedure named `<control>_<event>` is now a trigger when the event is
one a control raises on its own (`Painted`, `Painting`, `Layout`, `Resize`,
`GotFocus`, and the `WebBrowser` load events) and the procedure is in a
document module, where control events are raised. It joins `vba_auto_exec`,
and with a process-starting call it reaches `vba_autorun_execution`.

Three things it is not:

- **Not an event a person causes.** `CommandButton1_Click`,
  `TextBox1_Change` and `ListBox1_MouseMove` need somebody, and a form with
  a button is a form.
- **Not a procedure in an ordinary module.** `Frame1_Layout` there is a name
  with an underscore in it.
- **Not `UserForm_Resize`.** A form is shown by a macro that is already
  running, so its events are not how a document starts one.

The control's name is the sample's choice, so it is reported as
`ActiveX Painted`, never as `InkPicture1_Painted`. A test plants a marker in
a control name and checks it appears nowhere in the report.

### What v0.6 does not do

- **VBA stomping**, where the compiled p-code runs and the source is a decoy.
  Detecting it means reading p-code, which is a parser of its own; carried
  to v0.7.
- **DDE in a `.doc`**, which lives in the `WordDocument` stream behind the
  file's piece table rather than in XML.
- **Pricing.** Two document keys reach the gate, `ooxml_dde_command` and
  `vba_autorun_execution`. Both are predicted quiet on the document corpus,
  and that rerun had not happened when this was tagged. Quiet on ordinary
  documents is half of what a key needs; the other half is a labelled
  malicious corpus, which is v0.7.

### Tests

Nine new, 733 in all. Six mutants, all caught.

## Version 0.5.20 - what the macro does when the document opens

The second half of OLE2. v0.5.19 could say a document carried a VBA
project; this one reads the source out of it and says whether a macro runs
by itself, and whether the project can start a process. It reads the
project wherever it is: a `.doc` or `.xls`, and the `vbaProject.bin` inside
a `.docm`, which is where every macro OOXML document keeps its code.

### Reading the source

A project's `dir` stream lists its modules, and each module stream holds
compiled p-code followed by the source, compressed with the scheme in
MS-OVBA 2.4.1. Both are read through the chain walker v0.5.19 built, so a
stream read is bounded the way a stream listing is.

- **Decompression is capped.** A copy token is two bytes and can produce up
  to 4096, so output is capped per module (4 MiB) and per project (16 MiB),
  and a module cut at the cap says so. An 8 MB bomb that compresses to
  11 KB stops at the cap in a third of a second.
- **Every token is checked before it is used.** A copy reaching before the
  start of its chunk is an error, not a read of whatever is there.
- **PROJECTVERSION says 4 bytes and carries 6.** The specification says so,
  and a reader that trusts the size field reads the rest of the `dir`
  stream two bytes out of step and finds no modules. A test pins it.
- **Names come from the UTF-16 record** where there is one, because the
  project's code page may not hold the name at all.

`oletools` was the reference, as `olefile` was for the container. The suite's
compressor round trips through `olevba`'s decompressor on two hundred inputs,
including raw chunks, and the source this reads from a fixture matches what
`olevba` extracts from it byte for byte. A test compares hashes wherever
`oletools` is installed. Neither is a dependency.

### The source never reaches a report

It is sample content, and this tool reports names and offsets, never
matched bytes. A module is reported as its name, kind, size and the SHA-256
of its source. A finding names entries from this module's own lists:
`Document_Open` and `Shell`, never the line they were on. A test plants a
marker string in a dropper's command line and checks it appears nowhere in
the report.

### Four keys, one at the gate

| Key | When | Severity |
|---|---|---|
| `vba_autorun_execution` | a macro runs by itself and the project can start a process | `medium` |
| `vba_auto_exec` | a procedure Office runs by name: `AutoOpen`, `Document_Open`, `Workbook_Open` and the rest of a fixed list | `low` |
| `vba_execution` | `Shell`, `WScript.Shell`, `Shell.Application`, `Win32_Process`, `powershell` and the like | `low` |
| `vba_capability` | downloads, file writes, `Declare ... Lib`, `VirtualAlloc`, `CallByName` | `info` |

A workbook that recalculates on open is ordinary, and so is a macro that
opens Notepad from a button. A project that does both starts a process
because a document was opened, which is what a macro dropper is. That is the
one combination held at the gate, and it is about the project rather than a
module, because `Document_Open` calling a routine elsewhere is the usual
shape. The prediction: it fires on none of the document corpus, which has no
macro document in it to be wrong about. Labelled macro samples are what will
actually price it.

A trigger is a declaration, not a mention. A comment that says "do not add
an AutoOpen", a call to `AutoOpenHelper` and a string containing
`Sub AutoOpen` match nothing.

### Assertions that could never fail

The VBA escape test was first written as `"\x1b" not in json.dumps(...)`, and
a mutant that removed the sanitising survived it: JSON spells ESC as six
characters, so that assertion holds for every input. The v0.5.19 stream name
test had the same line, so both now check the value itself. The suite
already knew this, in a docstring written after the same mistake once
before, and two older tests still carried the vacuous line beside a real
check; both now look for the six characters instead, and still pass.

### Not yet

Triggers from ActiveX controls (`TextBox1_Change`, `InkPicture1_Painted`),
which run on open without a document event. VBA stomping, where the p-code
runs and the source is a decoy: detecting it means reading the p-code. DDE
in a `.doc`, which lives in the `WordDocument` stream.

### Tests

Thirty one new. Thirty mutants; three survived a first pass and each became
a test: a container without its signature byte, a module named only by its
UTF-16 record, and the escape check above.

## Version 0.5.19 - a file system in a file

The first half of OLE2, the container behind `.doc`, `.xls`, `.ppt`, `.msg`,
`.msi`, and the `vbaProject.bin` inside every macro-enabled OOXML document.
Until now all of them were `ole` from the magic number and nothing more. The
DDE detection in v0.5.18 could not reach a `.doc`, and VBA was detected only
where a ZIP member name gave it away.

### What a compound file is, and why the reader is the release

A compound file is a small FAT file system. A header names the sectors that
hold the allocation table, the table chains sectors into streams, and one of
the streams is a directory of entries arranged as a red-black tree per
storage. Small streams live in a second, smaller file system inside a stream
of the first. Every number a reader needs is one the file supplies, and the
format has a long history of parsers that looped, allocated or read out of
bounds on request. So this release is mostly about reading it safely:

- **The allocation table is never built.** A header can claim a billion FAT
  sectors, and a table held as Python integers costs about thirty times the
  file. Each entry is read from the mapping when a chain needs it, and the
  sectors of the table are capped at what the file's size could use.
- **One budget for every chain, sized from the file.** A valid file walks
  each sector once. A file whose three hundred entries all point at one long
  chain would make per stream walks cost entries times sectors; they spend
  from the one budget instead, and say when it ran out.
- **Every chain and the directory tree have visited sets and limits.** A
  chain that loops, leaves the file, or outruns the table stops and says
  which. A sibling pointer back into the tree, a storage containing itself,
  and nesting past 64 levels are reported, not followed.
- **Problems are capped at fifty lines.** One line per broken stream is right
  for a damaged file and wrong for one built to have eight thousand.

No dependency, for the ELF extractor's reason. `olefile` was the reference:
the reader and the test fixtures were checked against it on files LibreOffice
wrote (a 13.6 MB `.doc` parses in 27 ms), and a test compares the two
wherever `olefile` happens to be installed.

### What it reports

| Key | When | Severity |
|---|---|---|
| `ole_macros` | a Word, Excel or PowerPoint file carries a VBA project | `low` |
| `ole_embedded_package` | `Ole10Native` streams: Packager objects, a file of any kind shown as an icon and run by opening it | `low` |
| `ole_encrypted` | an encrypted OOXML document, which nothing can see inside | `low` |

All `low`, for the macro keys' reason. The encrypted case also marks the
report incomplete, so a clean result is not read as a clean document: a
password in the body of an email is a delivery technique precisely because
scanners cannot open what it protects.

A bare `vbaProject.bin` is identified as `vba_project` and not reported as a
document with macros. Its OOXML container already said so, and saying it
twice would count one macro twice in every corpus rate.

The kind is read from the root names (`WordDocument`, `Workbook`, `PowerPoint
Document`, the Outlook property stream, `EncryptedPackage`) and, for an
installer whose stream names are encoded, from the root class id. A corpus
now reports `ole-word`, `ole-excel` and the rest as families, the v0.5.10
lesson applied one format over.

### Not yet

Stream content is not read. Extracting VBA source (decompressing the `dir`
stream and each module) is the next release, through the chain walker built
here. So are DDE fields in a `.doc`, which live in the `WordDocument` stream
rather than in XML.

### Tests

Thirty six new, on fixtures built by a writer in the suite that was checked
against `olefile`, then broken the ways a hostile file breaks: chains that
loop or leave the file, a mini chain that loops, sibling and child cycles,
pointers outside the directory, a billion claimed FAT sectors (under 16 MB
peak), shared chains, a truncated file, eighty nested storages, and a
16 MB file whose DIFAT chain runs to a second sector. Twenty eight mutants, all
caught; two survived a first pass because no fixture was large enough to
need the DIFAT chain or its second sector, and that is why the 16 MB one
exists.

## Version 0.5.18 - a field that starts a program

The last piece of the external relationships item. In 2017 documents with no
macro in them ran `cmd.exe` through a field code: `DDEAUTO`, which asks Word
to start an application and talk to it when the document opens. Excel has
the same thing as a `ddeLink`. Office asks first in both, and the prompt is
all that stands between opening and running.

### Two keys, and the first ooxml key above `low`

| Key | When | Severity |
|---|---|---|
| `ooxml_dde_command` | a DDE field or link names a command interpreter: `cmd`, `powershell`, `mshta`, `rundll32` and the rest of a fixed list | `medium` |
| `ooxml_dde` | any other DDE field or link | `low` |

A DDE field that names `Excel` is a document linking to a range in a
workbook: old, unusual, and ordinary, so it is `low` for the macro keys'
reason. One that names a command interpreter has no ordinary reading. That
is a claim, so it comes with a prediction: **`ooxml_dde_command` fires on
none of the v0.5.16 document corpus**, and the counterfactual will say if
that is wrong.

The finding names the interpreter from this project's own list and the part
it was found in. It does not carry the command line, which is the payload.

### Word builds the instruction, so this has to as well

A field's instruction is every `instrText` between its opening and dividing
marks, joined. The ways past a reader that looked at one string are the ways
Word itself allows, and each one is a test:

- **Split across runs.** `DD`, `EAU`, `TO` in three runs is `DDEAUTO`.
- **Named by another field.** `{ QUOTE 68 68 69 65 85 84 79 }` is
  `DDEAUTO`, and the name never appears in the text at all. A numeric
  `QUOTE` is evaluated; any other nested field contributes the result Word
  cached when the document was saved.
- **Character references and case.** `dd&#101;auto` is `DDEAUTO` to Word.
- **Another prefix.** `w:` is a convention, so elements and attributes are
  matched by local name. This is the opposite of the `.rels` rule in
  v0.5.16, where attributes are unprefixed and a prefixed one is a
  different attribute. The difference is the namespace, and both are right.
- **Another part name.** OPC finds the main document through a
  relationship, so every part is read, not only `word/document.xml`.
- **UTF-16**, as in v0.5.16.

What is not an instruction is not read as one: text in a field's result is
what the page shows, a field nested in a result is part of that, and
`DDEAUTO` typed into a paragraph is a word.

### What it says about what it did not read

A part larger than 8 MiB is read up to that point and says so. A listing
that stopped at the budget says that finding no DDE field is not evidence
there is none, as the macro and relationship caveats do. More than 256
fields are capped and said to be.

### Tests

Twenty one new. Twelve of the first seventeen failed against v0.5.17; the
other five are the negative cases, which are the mutants' job. Twenty two
mutants, all caught in the end. Seven survived a first pass: two only
because that run selected too few tests, one needed an assertion (the field
name's case), and four became tests: an empty `instrText` or `w:t`
swallowing the next one, a field nested in a result read as an instruction,
and text before a nested field's dividing mark read as its result.

## Version 0.5.17 - two copies of a file are two files

Asked for as a one-line addition to the corpus report. Writing its tests
found that the manifest had been comparing the wrong thing since v0.5.9.

### The manifest compared contents, and every rate counts files

The document corpus measured in v0.5.16 had 227 files and 30 of them were
exact copies of another. The manifest stored every hash, copies included, and
then read them back as a set. So a run that lost one copy of a duplicated
file held the same set of contents as the run before it, and the manifest
line said **all present** over a file count that had dropped by one.

That is the failure the manifest exists to catch: a denominator that shrinks
without saying so. It is also the fifth instance of the defect class this
project keeps finding, two computations of one question. The file count
counted files; the manifest counted contents; nothing said they were
different questions.

**The manifest now compares counts of each hash.** Losing one of two copies
is one missing file, adding a copy is one unexpected file, and `expected`
and `seen` are file counts that agree with the `corpus:` line above them.
Manifests already written need no change: they always held every hash, copies
included, and only the reading was wrong.

### The corpus report says how many of its files are copies

```
benign distinct contents: 197 of 227 (30 are copies)
```

Every rate is over files, and that stays: a CI user meets each copy, so each
copy is a file the gate either holds or passes. But a rate over 227 files is
a rate over 197 different documents, and anybody asking how widely a rule
was tried needs the second number. The line appears only when there are
copies, so it is read when it does appear. A file the run could not hash is
named as such rather than counted as a copy.

The JSON gains `distinct` and `hashed`, both counts per label. The hashes
themselves still never reach the artefact.

### Tests

Six new. Both manifest tests failed against the set comparison before it was
changed. Nine mutants, all caught: distinct counted with copies, the line
always suppressed, the singular wording, the unhashed clause dropped or
miscounted, and each of the four manifest figures put back to a set.

## Version 0.5.16 - a document that fetches something when it is opened

The first v0.6 detection. A document with no macros at all can still make
Office fetch something the moment it is opened: a template, an embedded
object, a whole subdocument. Remote template injection works this way, and so
did the Follina chain, whose payload sat behind an `oleObject` relationship
with an `mhtml:` target in a `.docx` that carried no code.

### The hard part is that every hyperlink is also one

An OOXML document declares what it points at in `.rels` parts, and any
relationship with `TargetMode="External"` points outside the file. So does
every hyperlink, and most documents have some. A rule about external
relationships would fire on most of a document corpus and say nothing.

**The rule is about what loads by itself.** Hyperlinks are counted, not
reported. These are reported, one finding per type with a count, so fifty
linked images are one line:

| Type | What it does on open |
|---|---|
| `attachedTemplate` | fetches the template: `ooxml_remote_template` |
| `oleObject` | loads the object; the Follina path |
| `frame`, `subDocument` | pull whole documents in |
| `externalLinkPath` | Excel's linked workbook |
| `image` | fetched to render; a UNC target makes Windows send a password hash to whoever serves it |

Everything else external is `info`. **All of it is `low` at most**, for the
macro keys' reason: a corporate template on SharePoint and a linked image on
a file share are ordinary, and a document corpus prices that before anything
here can fail a build. A UNC or `file:` target says, in the detail, what it
costs.

### Read with a pattern, so it has to do what Word's parser would

The `.rels` parts are read with a pattern rather than an XML parser, which
keeps attacker-shaped XML away from a parser here. That means doing what
Word's parser does before Word acts, because everything a pattern does not
decode is a way past it. Each of these is a test:

- `TargetMode="Ext&#101;rnal"` and `&#x45;xternal`: character references,
  which Word decodes. So are the type and target.
- Single-quoted attributes, attributes split across lines, any order.
- A namespace prefix on the element, `<r:Relationship>`.
- A `.rels` part saved as UTF-16, where a UTF-8 pattern sees only NULs.

Attribute names are matched exactly, prefix included. Stripping prefixes was
in the first draft and was wrong: `foo:TargetMode` is a different attribute to
Word, so stripping could only invent relationships Word treats as internal.

Relationships are read only from a document, never from a `.rels` file inside
an ordinary ZIP. They are read while the parts are staged, from at most 1 MiB
of each part, and at most 256 are kept; past that the report says the list is
partial. A walk the budget stopped says that finding none is not evidence
there is none, the macro caveat's reasoning. Targets pass through the same
display filter as every other sample-derived string.

### Verified

630 tests pass, 17 new. An older macro test asserted that no "not evidence"
message appeared at all, which was the same thing until relationships gained
a caveat of their own; it now asserts the macro caveat specifically, as its
docstring always said. Mutation testing caught 14 of 14, after one survivor:
nothing asserted that an external image was `low` rather than `info`, and an
image is the one that leaks a hash without a click.

### What I expect your next run to show

On the 61 documents: `ooxml_remote_template` on **none**, and
`ooxml_external_reference` on **at most three**, all of them images if any.
If a remote template turns up, open that document's settings before anything
else.

## Version 0.5.15 - looking for the fourth before someone else found it

v0.5.14 recorded a lesson: the same defect, two computations of one question
disagreeing, had been found three times, and each fix moved one caller onto
the shared answer without looking for the others. This release is the
search, run before an outside review had to run it. It found three defects,
and two of them are worse than the one it was looking for.

### The fourth instance: "was this fully examined?"

Every consumer of severity was already on the shared answer. The question
with the same shape that was not: whether a file was fully examined. The
human report answers it from `report.errors` and from every extractor's
`parse_errors` and `warnings`. The envelope's `incomplete` read
`report.errors` alone. So a ZIP holding a disguised PE, refused unopened by
the directory limit v0.5.14 added:

```
human report says incomplete: True
envelope: severity info, findings 0, incomplete []
```

The specification defines that envelope as "examined, nothing found". The
module's own docstring calls `incomplete` "the field that keeps the format
honest" and names `parse_errors` as one of the things it exists to carry, and
then did not carry them. Every parser that stopped short rather than raising
has been invisible to envelope consumers since 0.1.

**`Report.thin()`** is now the one computation, and both the human report and
the envelope call it. The envelope's shape did not change and a 0.2 consumer
reads more entries rather than different ones, so the version did not move.

### A member removed by an antivirus vanished without a word

`_recurse` skipped any staged member that was no longer a file, with a bare
`continue`. On Windows the usual cause is an antivirus quarantining what was
just written to the temp directory, and this project's own test runs saw
Malwarebytes quarantine 103 such files. It removes exactly the members it
recognises, so a ZIP carrying a dropper read as a clean, empty ZIP: no
children, no errors, `info`. It is the bias v0.5.9's manifest exists for, one
level down. It is now recorded as `archive.member N`, and the reason names
the likely cause.

### The envelope was already leaking

Not new code: this has been true since envelope 0.1. A member that failed to
read was recorded under `archive.<its name>`, with the exception's own text as
the reason, and that text quotes the full staging path:

```
{"source": "archive.Q3-payroll-hendricks.pdf",
 "reason": "PermissionError: ... '/tmp/maltriage-ox2ftsmv/000001/Q3-payroll-hendricks.pdf'"}
```

A filename and a machine path, on Windows `C:\Users\jhlab\AppData\...`, in
the one output that promises neither. The existing test checked a file that
read cleanly, so it never saw a failure message.

Fixed in two layers. At the source, the record is keyed by position and the
reason uses `strerror`, which does not quote the path. In the envelope, every
`incomplete` reason passes through a scrub that removes the machine's home,
temporary and working directories, quoted paths, drive and UNC paths, POSIX
paths of two or more components, and the subject's own name. One-component
names such as `/JS` survive, because a scrub that ate them would ruin the
messages it protects. **Findings are not scrubbed**: a Windows path inside a
sample is an indicator about the sample, and removing it would destroy the
finding.

This project's own rule-directory messages now quote their paths. A bare path
is cut short at its first space by anything trying to remove it, and
`C:\Cybersecutiy APPS` has one. The test for this first checked only the half
before the space, which is the half that gets removed anyway; it passed with
the quoting fix reverted, and now checks the half after.

### Eighteen long dashes every cleanup missed

You asked for none, anywhere. Three cleanups each removed what they searched
for, and each searched for a pair of hyphens with a space on both sides. A
long dash ending a line has no trailing space, so eighteen survived all three,
across twelve files, two of them comments I wrote. **A test now fails on any
of the four spellings**, so the next one fails there rather than waiting for a
fifth cleanup. The test is built so its own source contains none of them,
having first flagged itself.

### A mistake during this release, stated

To undo a dash planted to prove the guard worked, I ran `git checkout` on a
file that held uncommitted work, and it destroyed `Report.thin()`, the method
this release is built on. It was caught immediately by checking the file
before going further, and restored exactly. Test edits are now undone with a
targeted reverse, never by checking out a file with uncommitted work in it.

### Verified

613 tests pass, 17 new. Against v0.5.14, 16 of them fail, each for its
defect; the seventeenth passed there only because the old envelope dropped
parse errors altogether, and it guards the new code that carries them.
Mutation testing caught 13 of 13.

## Version 0.5.14 - an outside review, verified before it was believed

A static review of `a2ac366` by another model, which did not run anything,
reported three P1 defects in how archive members are handled. Each was
reproduced before anything changed, because a review that cannot be wrong is
a review nobody checked. **All three were real.** Fixing them turned up three
more of the same family, and one of the reviewer's mechanisms was in the
wrong place.

### 1. Two members with one name: the first was never analysed

A member's on-disk path came from its name, so two entries called
`invoice.pdf` were written to one file and the second overwrote the first.
Recursion runs after extraction, so both records pointed at the final bytes:

```
children analysed: 2 | what each child was: ['unknown', 'unknown'] | severity: info
```

The payload was first and was never seen. **Wider than reported:** on
Windows, `Invoice.pdf` and `invoice.pdf` are one file, so the names did not
even have to match.

**Each member now gets a slot directory of its own** and keeps only its base
name, so its extension still means what `extension_mismatch` needs it to.
The name decides whether a member may be written; it no longer decides
where. A new `archive_duplicate_entry` finding, at `low`, reports what is
left: every entry was analysed, but an extractor keeps one file per name, so
what a person gets depends on their tool. Exact duplicates and case-only
collisions are counted separately.

### 2. `--envelope` dropped every archive member

`to_envelope` wrote `max_severity(report.findings)`, the report's own
findings only, and emitted nothing for members. A ZIP carrying a disguised PE:

```
report.severity: high | envelope severity: info | envelope findings: 0
```

The format defines `info` with no findings as "examined, nothing found".
**This is the v0.5.5 defect in a third place.** v0.5.5 moved the corpus
harness onto the propagating `report.severity`, v0.5.11 moved the exit code
onto one shared gate, and the envelope kept computing its own answer. The
docstring on `Report.severity` has said since v0.5.5 that the envelope asks
it. It never did. I fixed this class twice and missed the third instance.

**Envelope 0.2.** Every member is a subject of its own, emitted after its
container, linked by content hash: `contained_in` on the member, `contains` on
the container. A container's `severity` is `report.severity`, so it counts
what is inside. The version moved rather than the fix landing quietly,
because the specification tells a consumer to reject a version it does not
recognise, and a 0.1 consumer would read a 0.2 container's meaning wrongly.
Member names still never leave the machine.

The module's other entry point, the list form `to_envelopes`, had the same
defect and is fixed through the same walk.

### 3. The entry limit counted only what was unpacked

**Directory and encrypted entries never touched it.** 3,000 encrypted
entries against a cap of 10 were all recorded, and `truncated` stayed false.
A new `archive_max_listed_entries` (10,000) counts every entry looked at,
separately from `archive_max_entries`, which still counts what is unpacked.

**The reviewer's mechanism was slightly off, and the real one is worse.** It
blamed `infolist()`. `zipfile` parses the entire central directory inside its
own constructor, before `infolist()` or any budget runs: 200,000 empty
entries in a 17 MB file cost 114 MB to open. No change to the loop could
reach that. **`archive_max_directory_bytes` (4 MiB)** reads the directory size
from the archive's end record first, and an oversized one is refused
unopened.

That check guards nothing unless it reads the end record `zipfile` is about
to use, and CPython's end-record search has changed between versions. So it
asks `zipfile`'s own reader, which agrees by construction, with a small
parser of its own only for a Python that removes that private function. A
test holds both to `zipfile`'s answer on four archives, including the one the
ZIP64 branch exists for: a 32-bit field claiming **100 bytes** while the ZIP64
record holds **3,331,226**. `zipfile` believes the ZIP64 record, so a check
that did not would approve the small number and let it parse the large one.

### Found while fixing, not reported

- **Tar link entries never touched the limit either.** 3,000 symlinks
  produced 3,000 refusal records against a cap of 10. `TarFile` also keeps
  every member it reads in a list, so the listing limit now bounds its memory.
- **A member named after a Windows device was skipped without a word.**
  `NUL` was written to the null device, failed `is_file()`, and was never
  analysed: the same "member hidden from analysis" as defect 1, Windows only.
- **`a.pdf:hidden` writes an NTFS alternate data stream**, and Windows strips
  a trailing dot, so `evil.exe.` lands as something else. Member base names
  are now neutralised: forbidden characters, trailing dots and spaces, and
  device names, including `COM¹` and `CONIN$`.

### A fixture that lied

The first reproduction of defect 3 said it did not exist: 11 entries,
truncated. `zipfile` silently drops an encryption flag set on write, so the
"encrypted" entries were ordinary ones and the cap worked on them. With the
flag patched into the bytes, as the existing encryption test already did,
all 3,000 were recorded. The reviewer was right and my fixture was wrong.

### Verified

596 tests pass, 36 new. Against the pre-fix code, 30 of them fail, each for
the defect it names. The rest pass on both and exist to stop the fix
over-correcting: a member keeps its extension, an ordinary archive is
untouched, a directory under the limit opens. One cannot fail on Linux at
all: the case-only collision is a Windows defect, and the Windows run is what
gives that test teeth.

Mutation testing caught 17 of 17. The first run caught 16; the survivor was
the ZIP64 branch of the fallback parser, because the ZIP64 fixture overflowed
only the entry count and the directory still fit 32 bits, so the branch was
never exercised. The understated-directory fixture above is what closed it.

## Version 0.5.13 - the escape is the signal

v0.5.12 stated a regression and did not hide it. The old
`pdf_with_automatic_action` caught `/S /J#61vaScript` beside an unescaped
`/JS`, by accident, with the same three bytes that matched every 8 MB PDF.
Removing those bytes removed the accident. This release answers it properly.

That run, re-measured: `yara_match` fell from 28 documents to 1, against a
prediction of at most 5. Four of the five the drill called "possibly real"
were chance too, which means the drill's stream detection was conservative
rather than right. The one survivor is not yet attributed.

### Why the escape, and not the name

PDF lets any character in a name be written as `#xx`, and a letter never
needs to be. A writer that spells `/JavaScript` as `/J#61vaScript` is not
escaping a delimiter or saving a byte; it is hiding the name from anything
that reads bytes, and that is the only reason to do it. So the escape is the
finding, not the name.

### The obvious rule was measured and rejected

"Any escaped letter in any name" is the natural first version. On random
data, which is what compressed streams look like:

| | 1 MB | 4 MB | 8 MB |
|---|---|---|---|
| any escaped letter, any name | 2% | 4% | 14% |
| six named, at least one escape | 0% | 0% | 0% |

The wider rule is the defect v0.5.12 fixed, at a lower rate.
**`pdf_with_escaped_name` looks at six names only**: `JavaScript`, `JS`, `OpenAction`,
`AA`, `Launch` and `EmbeddedFile`. The shortest possible match is five fixed
bytes. A name not on the list is not looked at, which is the stated price of
the 0%.

An escaped space, `/Times#20New#20Roman`, is how a font name legitimately
carries a space, and is not matched: only letters, only these names.

### "At least one escape" in a language with no lookahead

A pattern where every character may be literal or escaped also matches the
plain name, and YARA cannot demand that something occurred. So each pattern
is an alternation over where the first escape falls: every character before
it literal, that one escaped, every one after it either. Hex digits in an
escape are case-insensitive in PDF and both cases are matched.

Those patterns are machine-shaped, so the rule carries them generated rather
than hand-written. The generator lives in the test suite, and a test fails if
the rule file and the generator disagree.

### Severity and ATT&CK

**`low`.** An escaped security-relevant name has no benign reading I can
think of, and that is the same argument that took `archive_path_traversal`
to `high`. It stays `low` anyway, because the document corpus has not run
against it yet and the counterfactual is what should move it.

**No technique declared**, although T1027 is the obvious one. Every bundled
rule describes the shape of a file rather than a behaviour, and
`test_no_bundled_rule_declares_a_technique` makes that a decision.

### Verified

560 tests pass, twelve of them new. Mutation testing caught 6 of 6 with the
generator comparison deselected, so that each mutant had to be caught by a
test of what the rule does rather than by a test noticing the text changed.
The lesson is the one v0.5.12 learned from the other side: a mutant caught
for an unrelated reason proves nothing about the test meant to catch it.

### What I expect your next run to show

`pdf_with_escaped_name` fires on **none** of the 207 documents. If it fires
on one, that document is worth opening, because ordinary PDF writers do not
produce what this rule looks for.

## Version 0.5.12 - the first Windows run with YARA, and the rule it caught

Every Windows measurement before this one described a tool without YARA.
Python 3.14 has no yara-python wheel; 4.5.4 ships up to cp313. With a 3.13
environment the suite ran 537 passed and 3 skipped, against 498 and 42
before, and the corpus report lost its `incomplete` line for the first time.

The same run found two things.

### A test that had never run on Windows

`needs_yara` skipped it on every Windows run, so it never learned that
Windows refuses to create a symlink without Developer Mode or elevation. Fixed
in a separate commit: the symlink half is now conditional and the directory
half, which every platform can check, still runs.

### `pdf_with_automatic_action` was firing on compressed data

I predicted `yara_match` would fire on no documents, because the bundled
rules aim at executables. It fired on 28 of 207, 13.5%. All 28 were one
rule, on top-level PDFs:

```
pdf_with_automatic_action, by PDF size:
  < 1 MB       0 of  64  (0%)
  >= 8 MB     12 of  12  (100%)

where the matched /JS landed, per PDF it fired on:
   23  every /JS hit inside a compressed stream: chance
    5  a /JS or /JavaScript outside every stream: possibly real
```

The rule matched `"/JS" nocase` and `"/AA" nocase`: three bytes, in four case
spellings each. Compressed stream data is random to a byte matcher, and on
random data the rule fired 5% of the time at 1 MB, 36% at 4 MB and 74% at
8 MB. An ordinary view-setting `/OpenAction` is enough to satisfy the other
half of the condition, so a clean PDF carrying one 4 MB stream fired 14 times
in 20.

**It broke this project's own authoring guide.** `AUTHORING.md` says to
prefer strings of six bytes or more and to assume random data, and the ELF
rule two entries above it follows both and says why. This one did not, and it
had no test, which is how nobody noticed.

### The fix rests on the specification, not on tuning

- **PDF names are case-sensitive** (ISO 32000-1, 7.3.5). `nocase` was never
  correct, and it quadrupled the chance rate.
- **Every JavaScript action carries `/S /JavaScript`.** So the eleven-byte
  name is present whenever a real `/JS` key is, and the three-byte
  alternative added nothing but chance matches. It is gone.
- **A name ends at whitespace or a delimiter.** That is what makes
  `/AAAAAB+Calibri`, the way Word names a subset font, a font rather than an
  additional-actions dictionary.

Measured on the same random data afterwards: zero matches at every size from
0.25 MB to 8 MB, and zero in 20 on the clean PDF with a 4 MB stream.

### What it now misses, stated

The rule's meta now carries `false_positive` and `false_negative`, which it
had neither of. Three false negatives, each pinned by a test so closing one is
a decision rather than an accident:

- **A hex-escaped name**, `/J#61vaScript`, is the same name to a reader and
  invisible here. **This one is a regression, and is stated as one.** The
  first version caught it beside an unescaped `/JS`, by accident: the three
  bytes that caught it are the three bytes that matched every 8 MB PDF. Keeping
  a case-sensitive, delimited `/JS` measures at roughly 3% on an 8 MB PDF,
  which is the same defect at a lower rate. The real answer to an escaped name
  is a rule about escaped names, since no ordinary generator writes one, and
  it needs its own measurement.
- **An action inside a compressed object stream** is invisible to any byte
  matcher. Reading one means decompressing, which is v0.6.
- **Document-level JavaScript** in the `/Names` tree runs on open without
  `/OpenAction` or `/AA`, and is not matched.

### Verified

548 tests pass, eight of them new; the rule had none. Against the old rule,
the five regression tests fail and the two positive tests pass, which is the
split a fix that does not over-correct should produce.

Mutation testing caught 6 of 8 against the rule file. The two survivors are
the delimiters on `/OpenAction` and `/JavaScript`: no real name extends
either, so nothing can tell them apart, and the rule says so in a comment.

The first mutation run reported three more as caught, for the wrong reason.
YARA refuses to compile a rule whose condition leaves a string unused, so
those mutants failed `test_every_bundled_rule_compiles` before any behaviour
test ran. A mutant that does not compile proves nothing about the tests meant
to catch it. Rewritten to compile, each is caught by the test written for it.

### What I expect your next run to show

`yara_match` falls from 28 documents to at most 5, the ones the drill could
not attribute to chance. If those 5 survive, they are real JavaScript actions
in fillable forms, which is what the rule's own rationale says is common and
why it is `low`.

## Version 0.5.11 - a list from outside, and one gate instead of two

Known-good filtering, the last substantial v0.5 item, and the only place in
this project where an answer comes from outside the bytes.

### Why hashes, and not the signer

The obvious version on Windows is "signed by Microsoft", and this tool
already extracts Authenticode signer names. **It is not usable, and the
reason is a rule set long before the question came up:** Authenticode is
reported as presence and signer names only, never validity. A certificate
blob can be copied into any file. Treating an unvalidated signer name as
known-good would let a sample nominate itself, which is worse than having no
feature.

So the set is SHA-256, and the caller supplies it. A file cannot nominate its
own hash.

### What it does

**`--known-good PATH`, on `scan` and on `corpus`.** A text file of hashes,
one per line, with `#` comments; a corpus manifest from `--write-manifest` is
accepted too, since that already produces exactly this shape.

A matched file is still analysed in full and every finding is still reported
at its real severity. `report.severity` is unchanged. What the set buys is a
build that does not fail, not a file that looks clean.

The corpus report says how many files it was told to let through, because a
false positive rate computed after quietly removing files is not one. A
vouched file is also excluded from the marginal counts: it is not at the
gate, so calling it the sole cause of a flag it does not produce would put a
number in the counterfactual that no change could realise.

**A list this tool half understood is refused.** A file half of which is MD5
would otherwise load as a working set that silently vouches for nothing, and
the caller would never learn their file was wrong.

**An archive is not vouched for by a known-good member.** The file's own
digest, not any member's: an installer carrying a dropper is not known-good
because its readme is.

### One gate instead of two

`at_gate(report, gate)` now lives in `models`, and both the CLI exit code and
the corpus harness call it. v0.5.5 cost a release to find that those two had
computed the same question separately and drifted; a known-good set gives
them a second chance to drift, so they no longer each have an answer. The
gate severity is passed in rather than imported, so `models` stays the lowest
layer and the two mirrored constants stay pinned by their existing test.

### Verified

540 tests pass. Mutation testing caught 12 of 13; the survivor is a
`.lower()` that the normalised set and `hexdigest` make redundant today, kept
because it is the line that would silently stop matching if the hash
extractor ever changed its spelling, and the comment says it is not pinned.

One mutation caught a real defect rather than a missing test: a caller-built
set spelled in upper case matched nothing. `load` lowercases what it reads,
but `scan_files` takes a set from the caller and nothing obliges them to have
used `load`. Normalising inside the comparison would rebuild the set for
every file in the corpus, so it happens once, where the set arrives.

## Version 0.5.10 - a DOCX, a JAR and an APK are the same four bytes

The document corpus reported `zip 58`, which answers nothing about documents.
A ZIP magic number cannot tell a Word file from a Java archive from an
Android package, and the answer is not in the extension either, because
renaming a DOCX does not make it a ZIP.

It is in the member names, which archive recursion already reads.

### What a container turns out to be

**`container_kind`**, read from the members: `ooxml` when
`[Content_Types].xml` is present, `jar` when `META-INF/MANIFEST.MF` is, and
absent when a ZIP is just a ZIP. The corpus breakdown reports it, so 58
documents now read as `ooxml 58`.

The magic number still says `zip` for all of them, and still should. This is
a refinement drawn from bytes, not a replacement of one guess with another.

### Macros, in two findings rather than one

**`ooxml_macros`** when a compiled VBA project is present and the extension
already says it may be. **`ooxml_macros_unexpected`** when it is present and
the name says it should not be: a document whose name promises it cannot run
code, carrying code.

The second is the same shape as `extension_mismatch`, which is `high` in this
project because content that lies about what it is deserves a human on that
alone. **Both are `low` anyway.** This project does not put a key at the gate
without a false positive rate behind it, and macros do not get an exemption
for feeling dangerous. The document corpus decides, through the
counterfactual, not an argument about macros.

The two are separate keys so a corpus can price them apart. Reported as one,
the ordinary case would bury the interesting one.

### Absence of evidence

A listing stopped by the budget cannot prove there are no macros. A container
built to put its VBA project last would read as clean, so when the walk was
truncated and nothing was found, the report says the absence proves nothing.
When macros were found, it says nothing extra: there is no uncertainty left.

### Verified

527 tests pass. Mutation testing caught 12 of 12 after two genuine gaps were
closed, and both were worth having:

- A member name spelled `word\vbaProject.bin`. `zipfile` preserves whatever
  separator the container wrote, so the v0.5.0 backslash lesson applied one
  layer up and a macro-carrying document would have read as clean.
- A screenshot called `vbaProject.bin.png`. The check is the member's own
  name, not a substring of its path, and matching anywhere would report
  macros on a document that has none.

## Version 0.5.9 - a corpus an antivirus is eating

Groundwork for a labelled malicious corpus, which is what both open entropy
decisions have been waiting on. The first thing it needs is not a feature for
handling samples. It is a way to notice when they are gone.

### The problem

Standard practice for storing samples is a password-protected archive,
because that is what stops the scanner removing them. This tool cannot read
an encrypted archive, so a corpus stored safely is a corpus it cannot
measure. Stored unencrypted, the scanner quarantines files, and this project
already decided it will not recommend antivirus exclusions.

A file quarantined during a run raises `OSError`, lands in `incomplete`, and
is visible. A file quarantined between runs simply is not in the listing, and
the denominator shrinks with nothing said.

That is biased in the direction that flatters the tool. The samples an
antivirus takes first are the ones it recognised, which are disproportionately
the ones a triage tool would also have flagged. A recall figure computed over
the survivors is a recall figure over the hard cases only.

### The change

**`--write-manifest PATH` and `--manifest PATH`.** The first records the
SHA-256 of every file scanned. The second compares a later run against it and
reports what is missing, above the rates rather than below them, because a
run that lost files is a run whose denominator is wrong and that has to be
read before the numbers it produced.

```
  benign manifest: 3 of 5, 2 MISSING
```

Files added since the manifest are counted separately from files lost.
Reporting them as one number would hide a corpus that did both at once.

**`--write-manifest` is refused with `--limit`.** That combination is a
mistake which produces a plausible file rather than an error: a manifest of
500 sampled files is indistinguishable from a manifest of a 500 file corpus,
and every later run would report thousands missing.

**The manifest carries hashes and nothing else.** It is meant to be committed
beside a measurement, and a list of the filenames in a malicious corpus is a
description of somebody's sample collection. The hashes the run keeps in
memory for the comparison are deliberately absent from `to_dict`: `--per-file`
is opt-in for exactly that reason and this must not become a back door into
it.

### Also

Eight ` -- ` sequences had crept back into comments and docstrings written
since the dash cleanup, five of them in code added in v0.5.0 and later. All
mine. Replaced, with the same per-file line-count assertion the first cleanup
used after a `\s*` in the regex joined lines.

### Verified

515 tests pass. Mutation testing caught 9 of 9, including the two worth
naming: the hash list leaking into the artefact, and `missing` counted the
wrong way round.

## Version 0.5.8 - the documents were right and I was wrong twice

The document corpus from v0.5.7 drilled down to actual values. 186 files: 113
PDF, 58 OOXML, 15 cloud placeholder stubs of exactly 162 bytes each that
carry a document extension and no content.

I wrote three predictions down first. Two were wrong, and both were wrong in
the direction that means the tool is working.

### `ipv4_present` at 43.1% is signal, not noise

I predicted Office version numbers, following the `14.0.0.0` case v0.5.3
recorded as an accepted cost. The actual values:

```
     15  0.0.0.0          12  10.129.43.10     12  10.129.43.11
     12  10.129.43.9      12  10.129.43.7      12  10.129.43.6
      6  10.129.37.139     6  10.129.37.141     1  192.168.195.10
```

Those are Hack The Box lab addresses. The documents are penetration test
reports, and they are full of real addresses because that is what a pentest
report contains. Of 132 mentions across 29 distinct values, the only clear
noise is `0.0.0.0`, one date read as a quad, and possibly `13.0.0.0`. **No
change. The rule is doing its job and the v0.5.3 decision stands.**

### `unix_paths_present` at 34.5% is also signal

I predicted something structural inside OOXML, font or theme data. The actual
values are `/bin/bash`, `/etc/passwd`, `/usr/bin/sudo`, `/home/marc/.email-backup.sh`,
`/tmp/dirtypipe` and `/tmp/50808.c`. Real paths out of real write-ups, one of
them naming the Dirty Pipe exploit. **No change.**

### The URL filter is working

The top fourteen URL values are all OOXML namespaces, and every one of their
prefixes is already in `ioc_boilerplate_urls`. They appear in this dump
because it reads `report.data`, which keeps every value by design; the
finding excludes them. 8,066 mentions across 189 distinct values, and the
~45% `urls_present` rate comes from the long tail, which is hyperlinks in
documents. **No change.**

### The one real finding: PDF entropy

```
pdf entropy over 113 file(s)
  overall_ratio    min=0.631 median=0.996 max=1.000
  high_entropy_windows: 112 file(s) have at least one, max 5062
  whole-file finding withheld on 0 of 113
```

`high_file_entropy` fired on 94.7% of PDFs. A finding that fires on nineteen
files in twenty of a format is describing the format.

**`pdf` joins `compressed_families`.** This was added on measurement and the
principle argues the other way: a PDF is a text skeleton around compressed
object streams, not a compressed stream like a GZIP. The median whole-file
ratio of 0.996 settles it. The numbers stay in the report and the report says
the finding was withheld, exactly as it does for ZIP and PNG.

### What was deliberately not changed

`entropy_hotspot` fires on 4.4% of PDFs and is the entire 2.7% gate on this
corpus. It fires where the whole file is quiet and one window is hot, which
in a PDF means a text document carrying one compressed image stream.

That is an ordinary PDF. It is also the exact shape of an embedded payload,
which is what the rule exists for. The windowed finding stays at medium and
the measurement is recorded beside it. 4.4% of 113 files is five files, and
there is no malicious corpus here to weigh the other side.

### A caveat on the whole corpus

These are a security practitioner's documents. HTB lab reports, a PenTest+
study guide, exam write-ups. `ipv4_present`, `unix_paths_present` and
`registry_path_present` are all elevated for that reason, and a corpus of
invoices and meeting minutes would give different numbers for those three.
The PDF entropy result does not depend on the subject matter.

### Verified

507 tests pass. Mutation testing caught 5 of 5, including the one that
matters most: withholding the windowed finding along with the whole-file one.

## Version 0.5.7 - a home directory is not a sample of anything

The first real attempt at a document corpus failed, and the way it failed is
the release.

### What the run said

500 files drawn at random from one machine's Documents and Downloads, 31,499
files in total:

```
  gate (medium+): flags 12.8% of benign files
  benign families: unknown 426, png 34, jpeg 23, pe 6, xml 5, pdf 3, zip 3
  incomplete: fuzzy on 1 file(s), yara on 637 file(s)
```

Three PDFs and three zips. Sliced by family, every format the tool
recognises except PE flagged at zero: png 0 of 34, jpeg 0 of 23, xml 0 of 5,
pdf 0 of 3, zip 0 of 3. The entire 12.8% is 59 unrecognised files and 5
executables, and all 59 unrecognised ones are `entropy_hotspot`.

### Why, and why it is not a finding about documents

An extension census explained it. 14,099 of the 31,499 files are `.ncw`,
Native Instruments compressed audio, with thousands more `.ffp`, `.toy`,
`.sbf` and `.nki` beside them. The directory is a music sample library. The
426 unrecognised files are compressed audio, and compressed audio is high
entropy by construction.

So `entropy_hotspot` at 12.6% is not a false positive rate on documents. It
is a false positive rate on one application's cache, and retuning a severity
against it would be fitting the tool to one machine. **The counterfactual
says demoting that single key takes the gate from 12.8% to 1.0%**, which is
the largest lever this project has measured, and it is recorded here as
measured and deliberately not pulled: the files it would stop flagging are
unrecognised high-entropy blobs, which is also what raw shellcode and an
encrypted payload look like, and there is no malicious corpus here to price
that against.

Also recorded: this run had YARA on none of its 637 files, so it measures a
tool without YARA.

### The change

**`--extension EXT`, repeatable, selects the population by extension**, with
or without the dot and in any case. There were 133 PDFs and 59 DOCX in that
directory and a random draw of 500 found three of them, so without this the
measurement is unreachable.

Selecting by extension looks like a contradiction in a tool whose stance is
that a name proves nothing, and it is not one: this chooses which files to
measure and never decides what a file is. Every finding still comes from the
bytes, and `families` still reports what the bytes said. The selection is
recorded in the text report and the JSON, because a rate over a filtered
population is a different claim.

The selection is also what gets sampled from. If the directory were the
denominator, a restricted run would report a rate over files it never
opened.

A selection that matches nothing gets its own error, separate from an empty
directory: the cause is different and so is the fix.

### Verified

505 tests pass. Mutation testing caught 9 of 9 after one survivor turned out
to be a malformed mutant rather than a test gap - the edit left the original
line in place below it and changed nothing. Rewritten properly, the test
catches it. Worth recording, because a mutant that does nothing is
indistinguishable from a mutant nothing catches unless you read it.

## Version 0.5.6 - a rate has to say what it is a rate over

Groundwork for the document corpus, and it changed what I think of some
numbers already recorded here.

### Which formats, per label

**New: `families`, in the text report and the JSON.** 400 files from
`/usr/share` now read as

```
  benign families: unknown 307, xml 63, gzip 14, pdf 6, png 4, script 4, jpeg 1, zip 1
```

That is 307 of 400 files of no family the tool recognises, which is the first
thing anybody should know about the 1.0% gate rate beside it. Every earlier
`/usr/share` figure in this changelog was an average across a mixture nobody
stated, and the mixture was mostly files nothing claimed.

Every family is listed rather than the top few. A corpus that turns out to be
95% one format is the most important fact about any rate taken over it, and a
truncated list is exactly where that would hide.

**The family is what the bytes said, not what the name claimed.** `invoice.pdf`
holding a PE counts as a PE. A breakdown that believed the extension would
file every disguised sample in the wrong row, which is the opposite of what
this tool is for.

A file nothing recognises counts as `unknown` rather than null, because this
is a dictionary key and a corpus of unrecognised files is a result worth
being able to read.

### Per file

The per-file record gains `family`, deliberately not `extension`: an
extension comes from the name, and the one rule that record follows is that
it carries nothing from the name. With `family` and the member count added in
v0.5.5, one scan of a mixed directory can be sliced by format afterwards
instead of needing a staging directory per format.

### Measured and verified

No rate changes: this release adds a denominator description and nothing
else. Mutation testing caught 7 of 7 targeted mutations, including the two
that matter most - believing the extension, and leaving the breakdown out of
the artefact. 500 tests pass.

### Still open

Every OOXML document reads as `zip`, because that is what a DOCX is. The
breakdown will say `zip` where a reader wants `docx`, and telling them apart
means looking for `[Content_Types].xml` among the members. That is a real
candidate for the next release and is not in this one.

## Version 0.5.5 - the harness was measuring a gate the tool does not ship

Before collecting a corpus of ordinary documents, I checked what the corpus
harness does with a container, because every DOCX, XLSX and PPTX is a zip and
the measurement was about to rest on it.

It ignored members entirely.

### The two halves disagreed inside the same record

`main` exits on `report.severity`, which propagates from members. The harness
computed `flagged` from `report.findings`, which does not. So a zip holding a
PE named `invoice.pdf` exits non-zero in the field and was recorded here as a
clean, unflagged file with an empty key list, in the same record that stated
its severity as high.

Every rate in the harness was therefore a rate for loose files only, and said
nothing about it.

### Why no earlier measurement caught it

**800 ordinary Linux files: 3.4% were containers, and not one member reached
medium.** Both gates agreed at 0.9%, so nothing was visibly wrong. The
`.jar`, `.gz` and `.zip` files in `/usr/share` are archives of class files
and manuals, and a manual is not suspicious.

A corpus of documents is a corpus of archives. The measurement would have
been wrong exactly where it was about to be used, and the Linux numbers would
have gone on agreeing.

### The fix

`_record` walks the report and every member below it, so key firing, the
marginal counts, `flagged` and the per-file key list all describe the file an
analyst handed to the tool rather than its outermost layer. A key fires once
per file however many members raised it, which is the rule the forty YARA
matches already followed, extended through the tree. A member whose parser
failed now counts in `incomplete`, for the same reason the container's does.

`flagged` is now true for precisely the files whose `severity` reaches the
gate. That is two ways of saying one thing, which is what makes one of them
drifting something a test can catch. There is a test for the invariant over
every bundled sample, and the old constant-only test now says why pinning the
constant was not enough: the constant matched all along.

### A rate needs to say what it is a rate over

**New: `containers` and `members`, per label, in the text report and the
JSON.** 400 files from `/usr/share` reads as `15 benign file(s) held 313
member(s)`. A false positive rate over files that are each a hundred members
is a different claim from one over a hundred loose files, and the rate alone
cannot tell a reader which one they are holding.

`bytes` still counts the container's size rather than the sum of its members:
that is the input, and the members are inside it already. Counting both would
turn the throughput figure into a measure of work.

The per-file record gains a member count and no member names. A member name
is a path inside somebody's file, and that record carries no paths.

### Measured and verified

The Linux gate is unchanged at 1.2% over 600 files from `/usr/bin` and the
Python standard library, which is the expected result and not a null one: the
fix changes nothing where no member is interesting.

**Mutation testing: 9 of 9 targeted mutations caught.** Two survived the
first run, both genuine gaps - nothing walked past the first level of
nesting, and the artefact assertion was satisfied by an empty dictionary.
497 tests pass.

## Version 0.5.4 - a URL cut in half is not a URL

v0.5.3 removed the schema URLs from one DOCX and six of its members kept
firing `urls_present`. I predicted the visible header text held a real link,
and said that if the values turned out to be schemas after all then the
prefix list was missing an entry and it was a one-line fix.

Both halves of that were wrong. Every value is a schema URL, and the one
surviving the filter in each of the six files is `http://sche`.

### The cause is our own ceiling

`strings_max_length` is 1024 bytes. An OOXML part header is a single run of
namespace declarations well past that, packed end to end, so the cut lands
inside a URL far more often than not. The six members that fired are exactly
the six whose namespace block exceeds the ceiling: headers and footers carry
the drawing and 3D namespaces, while `settings.xml`, `styles.xml` and
`fontTable.xml` stay under it and correctly reported nothing.

`http://sche` matches no boilerplate prefix because it is not a URL. It is
half of one, and the half is ours. So the finding was not a false positive
about the file; it was a finding about this extractor's configuration.

### The fix is structural rather than another list entry

Whether `strings_max_length` cut a string now travels with the string, and a
value whose end coincides with the cut is set aside. It is a fragment of
something longer by construction, and no list of known prefixes could ever
have caught it: the next cut lands at a different byte.

The rule covers every indicator kind, not URLs alone. A path, a registry key
or an address against the cut is half of something for the same reason.

**Dropped from `report.data`, not counted there.** This departs from the
v0.5.3 arrangement, where a licence URL stays in the data and is excluded
only from the finding. The reason for the difference is that a licence URL is
in the file and a judgement was made about it, while `http://sche` is not in
the file at all. The one list here that claims to say what the sample holds
should not carry something this extractor manufactured.

The count is published, and appended to the `strings_max_length` line that
already reports the cut, because it is meaningless apart from it.

### What it costs

A real value that happens to end exactly on the cut is discarded with the
fragments. That is unavoidable: the bytes that would tell the two apart are
the bytes we did not keep. The count and the cut are both reported, so the
loss is visible rather than silent.

### Measured

**800 ordinary Linux files: 1.9% contained a string the ceiling cut, and none
of them produced a fragment indicator.** The Linux gate is unchanged, and so
is every key's firing rate. This defect needs URLs packed end to end with no
separator long enough to break the run, which is a document format rather
than an ELF binary. Twelve hundred Linux files never found it and one real
DOCX did.

**Mutation testing: 10 of 11 targeted mutations caught.** The survivor reads
the whole match's end rather than the value group's, which is the same byte
in every pattern currently defined, so no test can distinguish them. It is
written the careful way and the comment says it is not pinned.

## Version 0.5.3 - an indicator list half full of licences

Twenty of the twenty-nine members of one ordinary DOCX reported
`urls_present`, and every URL was an XML namespace. The same listing reported
a Word version number, `14.0.0.0`, as a hardcoded IPv4 address.

Both are the extractor reporting its own regex rather than the file.

### Measured first, over 1,200 ordinary Linux files

**URLs: 42.1% of files carried one, and 57.2% of the 1,158 mentions were
licence, standards or translation text.** `www.gnu.org` and `gnu.org` together
were 34.7% of every URL in the corpus. A namespace is an identifier and a
licence link is a legal notice; neither is somewhere anything connects.

**Addresses: of 98 distinct dotted quads, 83.9% were ASN.1 object
identifiers.** `2.5.29.15` is the X.509 key-usage extension and `1.3.6.1` is
the IANA root. Any tool that parses certificates meets these constantly.

### Three changes, two of them policy and one a plain bug

**The address pattern used `\b`, which sits happily in the middle of a dotted
run.** `1.3.6.1.5.5.7.3.1` is one object identifier and the pattern read four
addresses out of it. Lookarounds instead, which removed 32 of the 98 distinct
values without touching a single real address. That is a correctness fix: the
values were never there.

**Licence and schema URLs are counted and not reported.** The list is in
config as scheme-less prefixes, so the same notice under `http` and `https`
needs one entry. Entries for general-purpose organisations are qualified by
path: excluding all of `apache.org` would hide a real download, while
`www.apache.org/licenses/` hides a licence. Deliberately absent are
github.com, raw.githubusercontent.com and the paste sites, which host
boilerplate and payloads in equal measure.

**Object identifiers are counted and not reported**, by prefix rather than by
shape. "First octet under 3 and second under 40" describes an OID arc, and
also describes `1.1.1.1` and `1.0.0.1`, which are real resolvers that turn up
in real configuration. The prefix list has the opposite cost: an address
genuinely inside 1.2, 1.3, 2.5 or 2.16 is set aside. Priced and accepted,
because the data keeps it either way.

**Nothing is dropped.** `report.data` carries every value as before;
`urls_boilerplate` and `ipv4_oid_shaped` say how many were set aside, and the
finding's own text says so too - "3 boilerplate or identifier(s) set aside".
A count that quietly excludes things is a count nobody can check.

### The effect, on the same corpus

| finding | before | after |
|---|---|---|
| `urls_present` | 505 of 1,200 files (42.1%) | 309 (25.8%) |
| `ipv4_present` | 15 of 1,200 files (1.2%) | 5 (0.4%) |

### What is recorded rather than fixed

`14.0.0.0` is still reported as an address. It is a valid dotted quad and a
Word version number, and nothing in a string table distinguishes them. The
cost is one `low` finding on a document; a rule that caught it would also
discard a real address in 14.x. There is a test asserting the current
behaviour so the trade is visible rather than forgotten.

### Also

- `check_list` validates to the element, not just the container. A list with a
  number in it is compared against a string, never matches, and says nothing -
  the quiet kind of wrong the config accessors exist to make loud.
- Nine mutations, all caught, including the two that matter most: a code host
  added to the boilerplate list, and the arc rule rewritten as a shape rule so
  that it swallows `1.1.1.1`.
- **483 passed**, or 372 passed and 111 skipped with neither pefile nor
  yara-python.

---

## Version 0.5.2 - what one real archive taught the signature table

Four defects, all read off a single run of v0.5.1 against an ordinary DOCX
from a Downloads folder. None of them would have shown up on a fixture,
because a fixture has three members and they are all files somebody chose.

**25 of the 29 members came back `unrecognised_format`.** The signature table
had no entry for PNG, JPEG, GIF, BMP, XML or RTF: the formats a document is
actually made of. The same gap explains 53.1% on a System32 sample, which had
been read as a corpus full of mysteries rather than as a table too thin for
the platform. `<?xml` is a magic number in every way that matters here.

**The PNGs scored `high_file_entropy`**, which is the argument v0.5.1 made
about ZIPs arriving one release late. A PNG is deflate output, so the figure
measures the codec and the finding says only that the file was compressed,
which its own magic number already said. The rule now keys on a
`compressed_families` list rather than on two literals, and the list is in
config with the argument written beside it.

TAR stays off that list, because a TAR is not compressed. So does a packed
PE, which is the case the finding exists for. And the *windowed* findings are
untouched: a hot region inside an otherwise quiet file still means something,
and an appended payload in a PNG is exactly that shape.

**`(incomplete)` fired on all 29 members.** One missing optional parser,
reported once in the container's errors block and then again on every line
below it. A marker that fires on everything marks nothing. A member is now
incomplete *relative to the run*: the marker means "this one came back short
for a reason the others did not".

**And the suite went from 37 seconds to 216 on Windows.** The same archive
cases cost 0.86 seconds here. Members are unpacked into the system temporary
directory and an endpoint scanner inspects every executable-shaped file
written there, which is the scanner working rather than failing - the same
conclusion v0.4.4 reached about the pytest fixtures it quarantined.

`archive_staging_dir` moves the unpacking somewhere the machine's policy
already understands. It is a choice about where to write, not an antivirus
exclusion, and this project's position on those is unchanged. Empty means the
system temporary directory, which stays the default.

### Also

- Two mutation survivors, both tests rather than code, which is now the
  pattern rather than the exception. One was a `-k` filter that did not select
  the test meant to catch it. The other could not tell a staging directory
  that was used and cleaned up from one that was never used at all, since both
  end up empty; it watches the call now instead of the directory afterwards.
- `config_str`, with the same strictness as the rest: a path written as a
  number falls back rather than being coerced, because a staging directory the
  caller did not mean is worse than the default one.
- **473 passed**, or 362 passed and 111 skipped with neither pefile nor
  yara-python.

### Still standing from that output

`word/document.xml` scored `ipv4_present`, and in a Word document that is
almost certainly a version string: `14.0.0.0` is a valid dotted quad. Left
alone deliberately, because the fix is a measurement rather than a guess at a
pattern, and this release was already four fixes long.

---

## Version 0.5.1 - the report says what it found

v0.5.0 recursed into a real archive on the first try: a DOCX inside a ZIP,
twenty-eight OOXML parts, depth two, exactly as designed. Then it printed the
container's own findings and stopped. Thirty files analysed and none of them
mentioned.

That is a report thinner than the work behind it, which is the failure this
project guards against everywhere else, and it took running the tool on
something real to see it. A fixture has three members and reads fine with no
tree at all.

```
exam-report-template.zip  (84,265 bytes)
  type     ZIP archive (or OOXML/JAR/APK)
  entropy  7.997 overall, measuring the compression rather than the contents

  no findings

  inside (30 file(s), worst medium):
     ! setup/payload.exe                   1,536B  no_imports
       report.docx                           292B
         word/document.xml                 1,200B  unrecognised_format
         word/media/image1.png             2,008B  unrecognised_format
     ~ alerts.csv                             29B  high_file_entropy
```

One line per member rather than a report per member: thirty reports is not a
summary, and `--json` carries everything. A member whose own analysis came
back short is marked `(incomplete)`, because the errors block belongs to the
container and the absence would otherwise be invisible. The list caps at
twenty-four and says where the rest is.

**The findings header now scores the file rather than the tree.** `severity`
includes everything inside, which is right for the exit code and wrong as a
label above a list of this file's own findings: a ZIP with one low finding and
a medium member was announcing `findings (medium max)` above a single low
line.

### A compressed container is no longer scored on its own entropy

Deflate output is incompressible by construction, so every ZIP and every GZIP
scores about 8.0 and `high_file_entropy` on one carries no information. It
mattered less when a container was a single opaque file; now the members are
scored individually and the container's figure is noise sitting above them.

Withheld, not silent: the numbers stay in the report, `entropy` carries
`whole_file_finding_withheld`, and the rendered line says "measuring the
compression rather than the contents". TAR is deliberately not on the list,
because a TAR is not compressed and its entropy still describes its contents.

### One warning per run, not one per member

A missing optional parser logged an identical line for every file in the tree:
thirty on a small archive, four hundred on an installer, each naming a staging
path a release after those were taken out of the report. `scan` now quiets the
package logger unless `-v`, which is what `corpus` already did. What could not
run is still in the report's errors block, which is where a consumer reads it.

### The System32 prediction, and why it is not a verdict

v0.4.4 predicted the gate would land between 10.0% and 15.8% after the
certificate exclusion. Measured: **9.6%**, which is 0.4 points below the floor.

It is also not the controlled comparison that prediction assumed, and the
harness is what said so. The v0.4.4 run sampled 291 files from a population of
23,907; this one sampled 292 from 23,949. System32 gained 42 files in the
intervening week, so the seed drew from a different pool: a seed fixes which
files are picked from a list, not what is on the list. `signature_present`
moved from 12.0% to 9.2% and `section_entropy_high` appears for the first
time, which is a different file mix rather than a different tool.

So the direction and rough magnitude held - the gate fell from 15.8% and
`entropy_hotspot` halved from 12.4% to 6.2% - and the band is neither
confirmed nor refuted. Recorded that way rather than claimed as a success.

The `sampled_from` line, added in v0.4.3 so a sampled result could not be
mistaken for a complete one, is what made the population change visible. It
was written for honesty about sampling and paid for itself as a diagnostic.

### Also

- Two mutation survivors were tests checking the wrong thing again. The header
  test used a ZIP carrying a PE, which has no findings of its own, so the
  header was absent whatever the renderer did; the cap test read the `+16
  more` message, which printed whether or not the list was capped. The first
  is now built by hand, because it is a question about the renderer and two
  attempts to produce it from real containers failed for reasons about
  entropy. The second counts the lines.
- A TAR fixture of 40 KB tested nothing: tar pads to a 10 KB block, which
  pulled the whole-file ratio to 0.874 and under the threshold, so the test
  read a too-small fixture as the rule working.
- **461 passed**, or 350 passed and 111 skipped with neither pefile nor
  yara-python.

---

## Version 0.5.0 - opening containers, and the attack surface that comes with it

Every extractor before this one read bytes and reported what it saw. This one
is handed a structure whose author chose the entry names, the declared sizes,
the nesting depth and the compression ratio, and acts on them. The feature is
three hundred lines; the safety is most of them.

`maltriage scan installer.zip` unpacks members into a directory the tool
deletes when the scan ends, analyses each one, and attaches the result as a
child report. ZIP, GZIP and TAR. RAR and 7z are recognised and not opened.

### Four rules, stated before the code rather than after it

**Nothing an archive says about itself is believed.** A ZIP entry declares an
uncompressed size. That number is a claim by the sample and a bomb is exactly
the case where it is a lie, so every member is read through a cap and the cap
is what ends the read. The declared size is recorded and never used as a
bound, and the expansion ratio is computed from bytes actually written. A test
forges a 50 MB declared size onto a 64-byte member and asserts no bomb finding
appears.

**No member lands outside the staging directory.** Entry names are
attacker-controlled text. `safe_member_path` refuses absolute paths in either
POSIX or Windows spelling, drive letters, UNC paths, any `..` segment, and
anything whose *resolved* location is not under the root. The last check is
the one that matters: a tar can write a symlink entry and then an
ordinary-looking entry through it, and that name contains no `..` and is not
absolute. A refusal is a finding at `high`, not a skipped line in a log.

**The budget belongs to the tree, not to each archive.** A thousand archives
of a thousand small entries is the same attack as one enormous member, and a
per-container limit does not see it. Depth, entry count, bytes written and
wall-clock time live in one `Budget` passed down the recursion, and the first
to run out stops the walk and says so in the report.

**The pipeline recurses, not the extractor.** An extractor calling `analyse`
would import the module that imports it, and would own a budget spanning files
it cannot see. The extractor stages members into a directory the pipeline
created and will delete; the walk belongs to whoever owns the tree.

### Severity propagates out of a container

`Report.severity` is now the worst of a file's own findings and everything
inside it, which is the case recursion exists for: a gate scoring the wrapper
rather than its contents exits clean on an installer carrying a dropper. The
propagation is in the model rather than in the CLI because the exit code, the
corpus harness and the envelope all ask the same property the same question.

Schema 1.7 adds `children`, and `to_dict` recurses into them. `asdict` copies
fields, and `severity` is a property, so each child's own worst score would
have been missing from its dictionary while the parent's was present.

### `archive_path_traversal` is the second finding in this project to earn high

The first is `extension_mismatch`, and the argument is the same: content that
lies about what it is deserves a human on that alone. An entry naming a path
outside its own container has no benign reading, and a build script that
produces one is broken in a way worth knowing about too.

### What the report does not carry

`staged` is plumbing between the extractor and the pipeline. It names a
directory on the scanning machine, which is the leak `Report.path` already is
and the envelope exists to strip, so the pipeline removes it once the walk has
used it. A child's `path` is rewritten to `container.zip!/member.exe`: the
real path names a file deleted moments later, and the fake one says something
useful.

Caught by a test written for it, which failed on the first implementation.

**And the name in it comes from the container, after Windows said otherwise.**
The first version derived it from the staging path with `relative_to`, so the
separator was whichever one the scanning machine's filesystem uses: the same
ZIP described itself as `lib/thing.bin` on Linux and `lib\thing.bin` on
Windows. Every format here uses forward slashes internally and the ZIP
specification requires them, so the name is read from the entry rather than
from the host, and `staging_root` is gone with it.

This could not have failed on Linux, which is the fourth defect this project
has found by running the suite on Windows and the reason that machine is the
verification environment rather than this one.

### Two lessons from the mutation runs, neither about archives

**A mutation run on a tree that is not green proves nothing, and this is the
second release to learn it.** Thirteen mutations all reported "caught", every
one of them by a test that was already failing. Fixed, re-run, and this time
the harness restores the file on SIGTERM - because the previous run timed out
mid-mutation and left the mutation in the tree, which then explained two
failures that were mine rather than the code's.

**Three survivors were test gaps rather than safe code.** The `..` check and
the resolve check overlap, so removing either left the other catching every
case the suite had. The cases that separate them are now pinned: a name that
normalises back inside the root is still refused, and a symlinked directory
inside the root is caught only by the resolve. A fourth survivor was an
equivalent mutant, and is left alone and recorded.

### Also

- TAR is identified by its magic at offset 257, which is why it was absent
  from the signature table while ZIP and GZIP were there.
- `archive_max_ratio` is an integer and deliberately does not use
  `config_ratio`, which is bounded at 2.0 because it exists for entropy.
  Borrowing it would have silently clamped 200 to 2.
- The encoding guard from v0.4.4 cannot tell `zipfile.ZipFile.open` from
  `Path.open`: both are a call named `open`, and the first takes no encoding.
  Rather than loosen the rule into guesswork about receivers, a call can be
  marked `# binary API` on its own line, which keeps the exception visible in
  the source instead of hidden in the test.
- **451 passed**, or 342 passed and 109 skipped with neither pefile nor
  yara-python. 37 new tests, 14 mutations, all caught.

### What is not here

- **RAR and 7z** need a third-party decompressor. A dependency that parses
  hostile input is one thing; one that unpacks it is a larger decision,
  because the unpacker becomes the thing handling attacker-controlled
  structure and the caps here do not reach inside it.
- **Known-good hash filtering**, which is what makes a four-hundred-file
  installer readable rather than merely safe to open.
- **The hung parser.** The recursion checks a deadline between members, so a
  nesting bomb ends with a report that says it ran out of time. A single call
  into zlib that never returns is still unbounded: nothing in the pipeline can
  interrupt a C extension mid-call, and closing that needs the subprocess the
  roadmap has always said it needs.

---

## Version 0.4.5 - one module per format

`extractors.py` was 3,091 lines: a quarter of the project, eight extractors
for six formats, in one file. It is now eight modules, and `extractors.py` is
the extractor set plus the names everything imports.

| module | lines | what it holds |
|---|---|---|
| `base.py` | 225 | the three extractor kinds, `ParserUnavailable`, and the helpers more than one format needs |
| `filetype.py` | 99 | format identification from magic bytes |
| `hashes.py` | 85 | cryptographic and optional fuzzy hashing |
| `entropy_scan.py` | 188 | the windowed scan |
| `strings.py` | 543 | ASCII and UTF-16 extraction, IOCs, the run scanner |
| `pe.py` | 923 | PE structure, and `certificate_range` for phase 1 |
| `elf.py` | 703 | ELF structure |
| `rules.py` | 407 | YARA compilation and matching |

**Timed rather than prompted.** v0.5 adds an archive parser and v0.6 adds two
document parsers. Each would have made this same work larger, and a file that
grows by a format per release is not a file anybody chose - it is one nobody
got around to dividing.

### Nothing changed behaviour, and that was checked three ways

- The suite passed **412 on both sides** of the move.
- A report-level diff over the bundled samples: every field of every report,
  **byte-identical** before and after.
- A check that no name the package imports went missing from
  `maltriage.extractors`.

Line ranges were moved rather than retyped, so the concatenation of the new
modules differs from the original only in the module headers.

`extractors.py` re-exports every name the project and its suite import, for
the reason `entropy.py` did when the secret engine took its arithmetic: a
refactor that forces every caller to learn a new layout has spent its own
benefit. What it does not re-export is the format constants - `SHT_NOBITS`,
`SCN_MEM_EXECUTE`, `DIRECTORY_DEBUG` and the rest - which were only reachable
because they shared a file with everything else, and now live with their
format.

### The split found two defects, which is the argument for doing it

**Four tests were patching a name nothing read.** A monkeypatch on
`extractors_module.compile_rules` rebinds a name in the facade; the code that
calls it looks up its own module global and never sees the patch. Those tests
would have passed while testing nothing. They now patch the module that owns
the name - `rules_module`, `pe_module`, `elf_module` - and one of them
caught itself immediately: the compile-once test reported "compiled 0 times
for 8 files" the moment the patch stopped landing.

**One test had never run.** `test_per_section_entropy_separates_a_packed_section_from_a_padded_one`
was defined twice, once for PE and once for ELF. Python keeps the second, so
the PE one had been silently replaced since the ELF extractor landed in v0.3.1
-- and the suite's pass count had been counting the pair once. The ELF one is
renamed, the PE one runs for the first time and passes, and
`test_no_two_tests_share_a_name` parses the suite with `ast` and fails on any
future pair. Found by `pyflakes`, which is worth running on a file nobody has
read end to end lately.

The key-coverage test needed the same attention: it reads the source for
`mk_finding(self.name, "...")` calls, and after the split it would have read
`extractors.py`, found no keys at all, and passed vacuously. It now walks
every module in the package and asserts it found more than twenty - the
failure mode a test that greps for its own subject always has.

### Also

- **414 passed**, or 305 passed and 109 skipped with neither pefile nor
  yara-python. Two more than v0.4.4: the test that had never run, and the one
  that stops it happening again.

---

## Version 0.4.4 - a signature is not the file's content

v0.4.3 left `entropy_hotspot` as the largest remaining contributor to the
gate: 12.4% of ordinary Windows files, sole cause of flagging on 28 of the 46
the gate still caught. This release establishes what it was firing on and
stops it.

### The measurement came first, and it was not the obvious one

The first hypothesis was size: signed files are bigger, bigger files have more
windows, more windows mean more chances of a hot one. From the per-file record
of the same 291-file System32 sample, holding size constant:

| file size | signed, with hotspot | unsigned, with hotspot |
|---|---|---|
| under 32 KB | **6 of 6 (100%)** | 2 of 168 (1%) |
| 32-128 KB | 5 of 8 (62%) | 2 of 39 (5%) |
| 128-512 KB | 7 of 12 (58%) | 3 of 30 (10%) |
| over 512 KB | 7 of 9 (78%) | 4 of 19 (21%) |

Six to a hundred times the rate, in every bucket. It is not size. An
Authenticode certificate is DER-encoded hashes and signatures, so it cannot be
anything but high entropy; it is not part of the mapped image; and it is not
the sample's content in the sense the finding means. A signed 20 KB DLL is
mostly certificate by proportion, which is why the smallest bucket is 100%.
Scoring it was scoring the envelope rather than the letter.

### The phase problem, and why `ctx` was the answer

`EntropyExtractor` is a stream: one forward pass, no seeking, no idea where
anything is. The certificate range is parsed by the PE extractor, two phases
later. The obvious fix asked an earlier phase to know something only a later
one learns.

It does not, as it turns out. **The security directory is the one data
directory entry that holds a file offset rather than an RVA**, which is
exactly what makes it readable without the section table and therefore without
the random-access phase. `FileTypeExtractor` publishes the range into `ctx` in
phase 1 - the same channel it already uses for the format family, and the one
`architecture.md` has described since v0.1.2 as "each sees what the previous
one published" - and the entropy stream drops those bytes before they reach a
window or the histogram.

No new phase, and no cross-extractor findings pass. The alternative was the
correlation phase this project has declined twice, and it would have been the
wrong shape anyway: this is an observation travelling forward, not a
conclusion drawn from two extractors at once.

### Writing it opened an evasion

The first version trusted the range. A sample controls that field, so a PE
whose security directory was rewritten to say *offset 64, length everything*
made the entropy pass skip the whole file - a packed binary going completely
silent, which is worse than the false positive it was meant to fix.

The second version required the range to end at the end of the file, which
Authenticode requires. `offset 64, length size-64` satisfies that too. It
survived.

What works is structural: **a certificate that overlaps the mapped image is
not a certificate.** The section table sits in the header beside the directory
making the claim, so the last section's raw end is knowable in phase 1, and
the range must begin past it. Three checks now - past the image, ending at
the file's end, non-empty - and a range failing any of them excludes nothing,
so the failure direction is "score every byte". There is a test that builds
exactly that evasive PE and asserts the payload still scores.

### What it reports

- `entropy.excluded` names the reason, offset and size, or is `null`.
- `entropy.bytes_scanned` says how many bytes produced the figures.
- The human output appends `skipping a 6,144B signature` to the entropy line.
  A number computed over a different set of bytes than the file holds has to
  say so where it is reported, not three screens away in the JSON.

### Predicted, not yet confirmed

From the per-file data, the gate should land between **10.0% and 15.8%** on
the same seeded System32 sample - 10.0% if every hotspot on a signed file was
the signature, higher if some signed files carry a genuine hot region as well.
That run has not happened yet. It is recorded here as a prediction rather than
left out, for the same reason v0.4.3 recorded the `extension_mismatch` guess
that turned out to be wrong: a prediction nobody wrote down is not one that
can be checked.

What the suite does establish, independently of any corpus: a signed PE with a
quiet body scores no hot windows, the same random blob appended as an *overlay*
still does, a hot region inside a signed file still fires, and the evasive PE
above is scored in full.

### Also

- `FileTypeExtractor` reads the file size with `ctx.get` rather than
  `ctx[...]`. A caller handing it a bare context lost format identification
  entirely - a `KeyError` in the one extractor whose job is to say what the
  file is, because an optional key for somebody else's optimisation was
  absent. Caught by `test_family_detection`, which passes `{}`.
- That bug also made a whole mutation run meaningless: seven mutations all
  reported "caught", every one of them by my own broken test rather than by
  the test that was supposed to catch it. A mutation run on a tree that is not
  green proves nothing, and the run was repeated after the fix.
- 15 tests, mutation-verified. One mutation survives and is left alone: a
  missing size and a size of zero produce the same behaviour, which makes it
  an equivalent mutant rather than a gap.
- **412 passed**, or 304 passed and 108 skipped with neither pefile nor
  yara-python.

---

## Version 0.4.3 - the Windows corpus, and what it cost to find out

v0.4.2 could not answer four deferred decisions because it had no Windows
binaries to answer them with. This release points the harness at
`C:\Windows\System32` and answers them.

**The gate flagged 32.3% of ordinary Windows files.** Against 0.6% on Linux.
As a CI gate on Windows software this tool was unusable, and had been since
v0.2, with nobody in a position to say so. It now flags 15.8%, which is still
too high and is now a number with a list of causes attached rather than a
suspicion.

### Pointing the harness at a corpus you already have

`--benign DIR` and `--malicious DIR`, repeatable, taking the label as given
rather than reading it off a path. The `corpus/benign/` layout is right for a
corpus you are assembling and useless for one that already exists: copying two
gigabytes of Windows in order to rename its parent directory is a cost this
tool had no business imposing, and it is the reason this measurement did not
happen sooner.

`--limit N` scans at most N files of each label, drawn at random with a fixed
seed. Random rather than the first N: a sorted System32 opens with hundreds of
`api-ms-win-*` stubs, which are a coherent group and nothing like the rest.
Seeded, because a sample nobody can redraw is a measurement nobody can check -
and because it made the before-and-after below a controlled comparison on
identical files rather than two samples of the same directory.

A sampled result records what it was sampled from, in the output and in the
JSON. A rate over 291 of 23,907 files is a different claim from a rate over
23,907, and the difference has to survive into the artefact.

Symbolic links are skipped, which matters more here than on Linux: a Windows
system directory is full of hard links and reparse points, and a denominator
that counts one file twice is the one thing a false positive rate must not do.

### `api_capability` is settled, after three releases of deferral

It fires on **23.7%** of ordinary Windows binaries - 69 of 291. Promoting it
to medium would newly flag 44 files nothing else flags and take the gate from
15.8% to **30.9%**.

v0.4 wrote "when v0.7's corpus harness can state the cost, that is the release
that may change it", and that sentence has been carried, rephrased, through
three releases. The cost is stated. The severity does not move, and the reason
is now arithmetic rather than argument.

Worth keeping both numbers: **0% over 6,688 Linux files and 23.7% over 291
Windows ones.** That contrast is the clearest statement this project has of
why a corpus must match the claim being made about it.

### `no_imports` at medium was the largest single defect in the tool

52 of 291 files, and the sole cause of flagging on 48 of the 94 the gate
caught. The cause is a population that does not exist on Linux: Windows ships
thousands of **resource-only modules** - every `en-US\*.mui`, and a large
share of the DLLs beside them - with no entry point, no executable section
and no imports.

The finding's own argument excludes them. It says a binary with no imports
"must resolve them at runtime, the usual mark of a packed stub", and resolving
imports at runtime takes instructions. A module with no code has none.

So a PE with no entry point and no executable section now reports
`resource_only_module` at `info` instead. Not silence: a PE with no code is a
fact an analyst wants, and without it the absence of every import-derived
finding has no visible explanation. A stub with code and no imports still
scores medium, and a non-zero entry point defeats the exclusion, so it cannot
be used to carry code past the gate.

Measured on `C:\Windows\System32\en-US`, which is resource modules and almost
nothing else: 98.0% `resource_only_module`, and the gate at 1.0%.

### The counterfactual predicted the outcome exactly

Before the change, over the same 291 files, `counterfactual` reported that
demoting `no_imports` below the gate would take the false positive rate to
**15.8%**.

After the change, measured on the same seeded sample: **15.8%**.

That is what the marginal calculation was for. A gross count would have
predicted 32.3% - 17.9% = 14.4% and been wrong, because four of the 52 files
were flagged by something else as well. This is the first time this project
has been able to state the cost of a change before making it, and have the
number hold.

`no_imports` went from 52 files to 1. Fifty-one were resource-only; the
remaining one is a genuine no-imports binary with code, which is exactly what
the finding is for.

### What is still wrong, in order of what it costs

Over the same sample, now at 15.8%:

- `entropy_hotspot`, 12.4%, sole cause on 28. Demoting it would reach 6.2%.
  On Linux it cost 0.6%. Twenty times the rate on Windows is a fact about
  Windows binaries - compressed resources, embedded media, Authenticode
  blobs - and not yet a fact about the finding. Unmeasured: whether those
  hotspots land inside the certificate the file is signed with, which would
  be a mechanical exclusion rather than a severity change. `signature_present`
  fires on 12.0%, which is close enough to 12.4% to be worth checking and far
  from proof.
- `virtual_size_mismatch`, 5.5%, sole cause on 9.
- `known_packer_section` and `no_imports`, one file each.

### What was measured and did not settle anything

- `registry_persistence_path` costs 0.3% here - two files, promoting newly
  flags two. That reads as affordable and is the wrong corpus to read it from:
  Run keys live in installers, not in System32. It stays at low until a
  `Program Files` corpus says otherwise.
- **YARA did not run at all.** `incomplete: yara on 291 file(s)`: yara-python
  has no wheel for Python 3.14 and building it needs MSVC. So 15.8% is the
  rate *without* rules, and rules can only add to it. Whether a rule may
  declare its own severity, the question `AUTHORING.md` defers, remains
  unmeasured on Windows.
- `unrecognised_format` fires on 52.6%. That is the magic table meeting
  `.nls`, `.cat`, `.mun`, `.winmd` and the rest of the Windows data-file
  vocabulary. It is `info` and costs nothing, and it says the format table is
  thin for the platform.
- `implausible_timestamp`, 30.6%, and it is Microsoft's doing rather than the
  finding's: a `/Brepro` build writes a hash into the timestamp field instead
  of a date. The finding is correct and useless as a signal here. It stays at
  low; promoting it would reach 39.9%.

### Also

- 9 of 300 files were unreadable and counted as `incomplete` rather than
  quietly leaving the denominator, which is what that counter was added for.
- Throughput on Windows: 5.0 MB/s and 11 files/s, against 5.6 MB/s and 81
  files/s on Linux. The per-file rate differs because the files are larger,
  not because the tool is slower.
- Predictions recorded before the run, for the record: `extension_mismatch`
  would light up on `.mui` and `.cpl`. It fired **zero** times.
- 26 tests, each mutation-verified, including one that pins that a DLL with
  code and no `DllMain` - entry point zero, which is ordinary - is not
  treated as a resource module. **399 passed.**

---

## Version 0.4.2 - the corpus harness, three releases early

The harness was v0.7's headline feature. It is here instead, because six
decisions in this repository were recorded as *deferred until something can
measure them*, and all six were deferred to the same release - one that sits
behind two feature releases. A decision deferred to a release that has not
started is not deferred, it is abandoned with a citation.

`maltriage corpus <root>` runs the tool over directories named for what is in
them and reports what fired on what.

**It is built for a corpus with no malicious files in it, rather than
tolerating one.** This repository must never contain a sample, and a harness
that waits for one would have waited forever. Precision and recall need both
labels; false positive rates need only the benign half, and the benign half is
what every open severity decision here actually turns on. Where a rate cannot
be computed from what was supplied, the result carries `None` rather than a
number: a precision of zero over an empty malicious set is a lie with a
decimal point in it.

**The counterfactual is the part that answers a question rather than reporting
a number.** For every key below the gate: how many ordinary files would be
newly flagged if it were promoted. For every key at or above it: how many
would stop being flagged if it were demoted. Both are *marginal* - they count
only files where nothing else already decides the outcome. The first draft
counted gross, and gross is worse than useless here: a key that fires on two
hundred benign files but never on one that isn't already flagged is free to
promote, and the gross count named it the most expensive key in the set.

### Measured, over 6,688 ordinary files

1,020 system binaries, 1,039 shared objects, 3,000 Python standard library
source files and 1,629 documentation files. 461 MB, 82.9s, **5.6 MB/s and 81
files/s** single-threaded - the throughput baseline this project has never
had.

**The gate flags 0.6% of them.** Forty files. Two keys produce all forty:

- `entropy_hotspot`, 38 files, and it is the sole cause on all 38. Demoting it
  takes the gate to 0.0%. The population is specific and worth writing down:
  Go binaries (`runc`, `containerd-shim`, `ctr`, `git-lfs`, `age`), character
  set conversion tables (`IBM930`, `SJIS`, `BIG5`, `libJIS`), and crypto
  libraries carrying embedded key material (`openssl`, `libsoftokn3`,
  `libnssckbi`, `libfreeblpriv3`). Dense tables and compressed sections, which
  is what the finding says it detects. It stays at medium: the finding is
  correct, the rate is 1 file in 167, and the fix is a demotion rule for a
  hotspot inside an ELF data section, not a lower severity.
- `yara_match`, 2 files: `gdb` and `libbfd`. Binutils embeds header magic for
  every format it parses, so a structural rule about a header where one does
  not belong is right to fire. 0.03%.

### What it settled

- **`secret_candidate` stays at `low`.** It fires on 1.2% of ordinary files,
  and promoting it would take the gate from 0.6% to **1.6%** - nearly tripling
  it, on 69 files nothing else flags. The v0.4 argument was that anything
  higher makes every minified bundle a CI failure; the number now says so.
- **Nothing the strings extractor reports may reach medium.** `urls_present`
  fires on 35.7% of ordinary files, `unix_paths_present` on 34.7%,
  `emails_present` on 26.3%. Promoting any one of them makes the gate useless
  in a single step. This was reasoned in v0.4 and is now arithmetic.
- **`high_file_entropy` stays at `low`**: 11.0%, and all 734 marginal.

### What it cannot settle, which is the sharper finding

`api_capability` fired **zero times** over all 6,688 files - as it did over
the 6,725 in v0.4. That is not the answer to whether a capability category may
reach medium. This corpus has no Windows binaries in it, so it measures that a
Win32 vocabulary does not fire on things that are not Win32 programs, which is
the smaller claim v0.4 already made. `registry_persistence_path` never fired
either, for the same reason.

So the blocker on those decisions was never the harness. It is a corpus of
ordinary Windows binaries, and that is now a named, obtainable item rather
than a release number. The four decisions still open are open for a reason
that can be acted on.

### Also

- `--max-false-positive-rate` exits non-zero when the gate flags more than a
  stated share of benign files, so a measured rate can be pinned in CI. It
  rejects a value outside 0 to 1 before the scan rather than after it, because
  `--max-false-positive-rate 5` meaning five percent is the mistake somebody
  will make, and it would otherwise pass silently forever.
- Otherwise a corpus run exits clean. A measurement that fails a build because
  it came back with a number nobody asked a question about is a measurement
  people stop running.
- The result carries counts and rates and no paths. `--per-file` adds one
  record per file, keyed by SHA-256 and never by name, and is off unless asked
  for: a corpus report is an artefact that gets kept and compared, and a corpus
  directory is by construction a description of somebody's sample collection.
- The raw result of the run above is **not committed**. It describes a machine
  nobody else has, and a baseline file implying two runs are comparable when
  the corpora differ is worse than no baseline. The numbers live here, where
  they are read.

### The README tests were broken on Windows, and had been for a release

Found on the first Windows run of v0.4.2, in code v0.4.1 shipped:

```
UnicodeDecodeError: 'charmap' codec can't decode byte 0x90 in position 3570
```

`Path.read_text()` with no encoding uses the *locale's* encoding - UTF-8 on
Linux, cp1252 on a default Windows install. The README draws its architecture
diagram with box characters, `┐` is `e2 94 90`, and `0x90` is one of the five
bytes cp1252 leaves undefined. So two tests raised there and nowhere else.

v0.4.1 said those tests were "verified from the public clone", and they were
-- on Linux, which is exactly the point. A test that reads a file is also a
test of the environment's idea of what a file is, and this project had been
verifying one environment and shipping to two.

- Every text read and write in the package and the suite now states
  `encoding="utf-8"`. That is 18 call sites, not the 2 that failed: patching
  only the failures would have left the rest waiting for the next person on
  Windows to find them one at a time.
- A test walks every source file with `ast` and fails on a `read_text`,
  `write_text` or `open` in text mode that does not name an encoding. Binary
  mode is exempt, which is how a sample is read and why no extractor was
  affected.
- A second test pins the reproduction itself: the README must still contain a
  byte cp1252 does not define, or the first test is guarding a defect that can
  no longer occur.
- `README.md` now documents `LANG=C LC_ALL=C python -X utf8=0 -m pytest -q`,
  which reproduces the whole class on Linux. Verified: it fails on the
  unpatched call and passes on the patched one.

### A third flaky test, found the way flaky tests are found

`test_a_token_inside_a_longer_string_is_not_a_candidate` ended with
`assert secrets_module.scan(f"prefix-{token}")` on a single token, and failed
about **one run in twenty**. Measured, not estimated: over 3,000 draws, 2,558
tokens were nominated on their own and 95.0% of those were still nominated
with `prefix-` glued to the front.

`_detected_token` guarantees the *bare* token is nominated. Gluing seven
low-entropy characters onto it makes a different string with a lower entropy
ratio, so about one in twenty falls under the bar. The guarantee did not
survive the concatenation and the test assumed it had - which is exactly the
defect the v0.4 pass fixed in two other tests, in a shape that pass did not
look for.

The claim is now split. The tokenisation - that a hyphen does not split the
token, so the string is one span of 47 characters - is a fact, asserted
against `_TOKEN` and independent of any draw, and verified by removing the
hyphen from the character class. What the entropy tier then does with that
token is a heuristic, and is measured over 200 draws against an 85% bar, six
standard deviations below the measured rate. Twenty-five consecutive runs of
the secret engine tests, and four of the full suite, all clean.

- 28 tests, each verified by reintroducing the defect it exists for: counting
  findings instead of files, the gross counterfactual on both sides, a
  precision of zero for an empty set, inferred labels, marginal counts polluted
  by malicious files, a filename in the per-file record, an unreadable file
  vanishing from the denominator, and four CLI exit paths. All fourteen
  mutations were caught. **374 passed**, or 278 passed and 96 skipped with
  neither pefile nor yara-python.

---

## Version 0.4.1 - the README is an interface

A close-out rather than a feature. `__version__` and `pyproject.toml` both say
0.4.1; v0.4 itself is not finished, because reputation enrichment and offline
mode are still open, and a tag saying otherwise would be a claim this project
does not make.

**Verified from the public clone**, which is the only test that matters for a
repository somebody else might use: `git clone`, a clean virtual environment,
`pip install -e '.[all]'`, every command the README documents, and the whole
suite. 343 passed.

**The README now has tests behind it.** It documented `python cli.py scan ...`
for two releases after the package layout moved `cli.py` inside `maltriage/`,
and every command in it was broken while the suite stayed green - because the
commands in a README are an interface with nothing behind them. Three tests
close that:

- every shell line in a `bash` block must be a form this tool offers, and its
  arguments must parse. This is what catches `python cli.py` and a renamed
  flag.
- every extra the README names in `pip install -e '.[...]'` must be declared
  in `pyproject.toml`.
- the walkthrough runs for real: generate the samples, scan them, write all
  three output formats, and check the envelope carries no path.

Each was checked by reintroducing the bug it exists for. The first fails on the
historical `python cli.py`, and on `--jsonlines` for `--json-lines`; the second
fails on `.[everything]`.

The counts in the README are corrected and re-measured: **343 passed** with
every optional dependency, **247 passed and 96 skipped** with neither pefile
nor yara-python.

---

## Version 0.4 - a package, and strings

Two things, and the first exists to make the rest of v0.4 possible. Three
components on the roadmap are shared with claude-recon-agent and Shadowfax,
and a project that cannot be imported cannot share anything: "shared" would
have meant three copies that drift, which is the problem sharing was meant to
solve.

### Added

- An installable package. `maltriage/` with `pyproject.toml`, a `maltriage`
  console script, `python -m maltriage`, and the bundled rules carried as
  package data so an installed copy finds them. Optional dependencies are
  declared as extras (`pe`, `yara`, `fuzzy`, `fast`, `test`, `all`) and the
  core still has none
- `config.py` and `fixtures.py`, split out of `sample_data.py`. Every
  extractor needs the config accessors and none of them needs a PE builder,
  so a module named for its fixtures was the wrong home - the docstrings had
  been apologising for it since v0.1.2
- `StringsExtractor`: printable ASCII and UTF-16LE strings taken off the
  shared pass, with URL, email, IPv4, registry path, mutex and absolute path
  indicators drawn from them
- `strings_include_text`, off by default. The indicators are the triage value
  and are always present; the raw list is two megabytes of somebody else's
  file in an artefact that gets stored, piped and shared, and a sample that
  harvests credentials has them among its strings
- `apis.py`: a registry of Windows API names grouped into eleven capability
  categories, and the matcher that recognises them. The first shared module,
  which is what the package layout was added for. It answers "which of these
  names did you see" and the extractors decide what to say about the answer
- Capability findings from two views. `PEExtractor` reports what the import
  table names outright; `StringsExtractor` reports what appears as literal
  text, which is the only evidence there is when a sample resolves its
  imports at runtime. Both file under the single key `api_capability` with
  the category in the detail, for the reason v0.3 gave for `yara_match`
- `api_names` and `api_capabilities` in the data for both extractors, listing
  what was seen whether or not it reached the threshold for a finding
- `api_min_names_per_capability` (2) and `api_max_token_scan_bytes` (128)
- `findings-envelope.md`, envelope version 0.1. The roadmap has pointed at
  this filename since v0.4 and no such file existed: the spec was written in
  conversation and never committed, so the reference was to nothing. It is a
  draft from the constraints the roadmap did record, and maltriage is the
  first emitter, so it is a proposal for claude-recon-agent and Shadowfax to
  argue with rather than a contract
- `envelope.py` and `maltriage scan --envelope PATH`, one JSON object per file
- `evidence` and `discriminator`, optional arguments to `mk_finding`, omitted
  from the result when not given. Supplied at six finding sites so far;
  everywhere else the envelope emits an empty evidence list, and the spec says
  what that means - the emitter has not been taught this key yet, not that
  there was nothing to say
- `attack.py`, the shared ATT&CK registry: technique ids with their names and
  tactics, and the rule for when one may be attached. A registry rather than a
  mapping - it says what `T1036.008` is called, not which findings earn it
- `mitre`, a third optional argument to `mk_finding`, validated against the
  registry so an id that does not exist cannot reach a report by way of a typo
- A `mitre` key in a YARA rule's `meta`, comma separated. An id this build does
  not recognise is not attached and is reported in `parse_errors` against the
  rule name

### Changed

- `EntropyExtractor` keeps a running maximum, total and count instead of one
  float per window
- `cli.VERSION` reads `maltriage.__version__` instead of being a second
  literal. They had already drifted: `--version` said 0.3.1 while the package
  metadata said 0.4.0
- Nothing the strings extractor reports reaches medium. An installer writing
  a Run key is an installer, and `GATE_SEVERITY` is medium. Turning a string
  into evidence is the secret engine's job and then the classifier's, once
  v0.7 can measure what it costs

### Measured

The capability vocabulary was run over 6725 real files - 1610 Linux system
binaries and shared objects, 2959 Python standard library source files, and
2156 documentation files - to find out what it fires on when nothing is
wrong. Twenty-one files produced a finding, and twenty of those came from
`gethostbyname` and `getaddrinfo`.

They were the only libc names in a Win32 vocabulary, and they were correct
matches: those binaries do resolve hostnames. Being correct is not the
standard a finding has to meet. They are gone, and they belong to the POSIX
vocabulary that arrives with ELF symbol parsing, where the caller is an
import table rather than a string table.

The twenty-first was a source file that mentioned two API names in prose,
which is what led to the rule that a run containing a space is not a symbol
reference. Nothing worth matching has a space in it: not a bare name, not a
stdcall decoration, not a mangled C++ signature, not a comma-delimited pair.
Prose does. After both changes the whole 6725 produced **no capability
findings at all**.

That rule is also, measured on a 100 MB sample with 2.8 million strings,
about a third of the cost of matching - the extractor goes from 5.28s to
7.21s with it and to 8.44s without. The cheaper path and the more accurate
one turned out to be the same path, which is not usually how that goes.

What this does not measure is the Windows false positive rate, because these
are not Windows binaries. It measures that the vocabulary does not fire on
things that are not Windows binaries, which is a smaller claim. The real
number is v0.7's job, and it is why nothing here reaches medium.

### The secret engine, and what the exclusions cost

`secrets.py`, the second shared module. Three detectors: known vendor formats,
assignment context, and entropy for the formats no rule exists for.

**The engine never returns the secret**, and the rule now covers `report.data`
as well as findings, because `--json` writes the data and a report is stored,
piped and shared. There is no configuration switch and a `Candidate` has no
field to put one in.

**Offsets meant teaching the string scanner to count.** The roadmap has
promised findings that carry an offset since it was written, and
`StringsExtractor` recorded what a string was and never where it was.
`_RunScanner` now tracks an absolute file position across chunks, and an
offset is pinned to be independent of `read_chunk_bytes` exactly as a string
already was.

**The detector runs on the shared pass and the policy runs in `findings()`.**
"Lives in `findings()`, never in `parse()`" cannot be done as written:
`strings_include_text` is off by default, so by then there are no strings.
Matching happens where the strings are and produces a candidate with an offset
and no text; which candidates become findings is decided in `findings()`.

**Nine tenths of this module is exclusions, and every one was measured.**
Unfiltered, the entropy tier fired on **84.7% of 1610 Linux system binaries**.
In order of what each removed:

- Tokens that are not the whole string. A credential in a string table is its
  own null-terminated run. 70.8% to 27.5% of binaries, and 12.3% to zero on
  2959 Python source files.
- Digests, GUIDs and mangled C++ symbols.
- Tokens with every character distinct. That is an enumeration, not a draw:
  forty characters taken at random from sixty-four repeat one with probability
  about 0.999999, so not repeating is evidence the token was written out. It
  is what a base64 alphabet table looks like.
- Tokens that read like words, judged by the longest run of same-case letters
  against `log2(n) + 2`. Scaled rather than fixed, for the reason
  `expected_random_entropy` exists: a fixed bar of six rejects 12% of random
  32-character tokens and 21% of 48-character ones, while the scaled bar holds
  near 5% at both.
- A minimum length of 32 rather than 24. Three quarters of what was left were
  tokens of 24 to 27 characters, and they were symbol names.
- **And finally the one that found the rest: a token with no digit in it is
  words.** `CERT_VerifySignedDataWithPublicKeyInfo` is thirty-eight characters
  of mixed case that scores as random and contains no number. A token drawn
  from base62 omits digits entirely with probability about 0.0007 at that
  length, so the rule costs almost nothing.

That leaves **3.3% of binaries, 0% of source files and 0.3% of documentation**,
at a cost of about 15% of genuinely random tokens - and the recall is steady
from 32 characters to 48, which is what the scaling was for.

Two known-tier corrections came out of the same measurement.
`aws_access_key_id` fired on `wget` and `xkbprint`, because `AKIA` plus
sixteen uppercase characters occurs inside longer uppercase runs; every known
pattern is now required to be a whole token. And `private_key_block` is `low`
rather than `medium`: the strings extractor splits on newlines, so the rule can
only ever see the PEM header, and every TLS library on a machine contains that
header as a parser literal.

**Two flaky tests were found and fixed rather than left.** Both assumed a
random token is always detected, and one in seven is not. A test that fails
sometimes is worse than one that does not exist: it teaches whoever sees it to
re-run rather than to read.

`entropy.py` was split out of `extractors.py` in the process - the engine
needed the same maths and could not import a module that imports it - and
`expected_random_entropy` now takes an alphabet size, because a base64 token
cannot reach eight bits per character however random it is.

### The ATT&CK mapping is mostly refusals

Applied honestly to thirty-eight finding keys, the near-unambiguous rule
disqualified thirty-seven of them. `extension_mismatch` carries `T1036.008`
and nothing else carries anything.

That is the feature rather than a shortfall, and the refusals are worth the
space because each is a case somebody will reflexively want to map:

- **`known_packer_section`, `writable_executable_section`,
  `virtual_size_mismatch`, `no_imports`** are the shape of a packer.
  `T1027.002` describes software packing accurately, which is exactly the
  problem - the technique is right and the inference is not, because packing
  is the normal state of most installers and UPX is a legitimate tool.
- **`registry_persistence_path`** looks like `T1547.001`, and an installer
  writing a Run key is an installer. It is already held at `low` for that
  reason and a technique id would undo the restraint.
- **`implausible_timestamp`** is not `T1070.006`. Timestomping is about
  filesystem timestamps, and a zero PE compile timestamp is what a
  reproducible build produces on purpose.
- **`api_capability`** is refused despite `apis.py` carrying a technique per
  capability. A capability inferred from names present in a binary is not
  evidence the binary used them.

`extension_mismatch` qualifies for the same reason it is this project's only
`high`: there is no benign reason for a PE to be called `invoice.pdf`.

**The extensible half is a rule declaring its own technique**, because a rule
is a much narrower statement than a finding key. **None of the bundled rules
declares one**, and a test enforces that rather than leaving it to drift: they
describe the *shape* of a file and ATT&CK describes *behaviour*, and shape does
not survive the benign case. `embedded_pe_header` fires on any ZIP, CAB or MSI
carrying an executable, which is what those formats are for.
`base64_encoded_pe_header` fires on a MIME email attachment, because that is
what MIME does to attachments.

### Decided in the envelope

**`validated` means the emitter did work that could have falsified the
claim.** The roadmap recorded that "did the emitter compute it" was too weak
without settling what replaces it. The test that discriminates asks the
counterfactual: was there a version of this file for which the same work would
have produced no finding? A string copied out of the subject is `false` -
nothing was tested, and a file can say anything. A comparison, a computation or
a structural walk is `true`. That lands at ten keys false and the rest true,
rather than the twelve-in-thirteen `true` the roadmap was worried about.

Three findings look like transcription and are not. `ipv4_present` rejects
out-of-range octets, so `999.1.1.1` never becomes a finding. `registry_
persistence_path` quotes paths but claims they survive a reboot, which is a
membership test. `api_capability` counts names against a threshold, which is
two ways to have come back empty.

**`incomplete` is new and is not optional to the design.** The roadmap listed
no such field. An envelope carrying only findings converts "I could not look"
into "I looked and found nothing", which is the exact failure `report.errors`,
`imports_parsed`, `entropy_skipped` and every `parse_errors` message exist to
prevent. It carries `report.errors` across as `{source, reason}`.

**The envelope carries no path and no filename.** `Report.path` is resolved
and absolute, and the safety checklist records it as carrying the directory
layout and the username of the machine that produced it. This is the output
most likely to be handed to somebody else, so it is the one that must not
carry it - and a filename is little better, because a document is often named
after the person it is about. The cost is accepted: a directory scan produces
envelopes that only a hash distinguishes, and correlating one back to a file is
the caller's job, the caller being the party entitled to know the path.

**A name collision worth knowing about.** A maltriage report already has a
field called `validated`, on the certificate, meaning "was this Authenticode
signature verified against a chain" - always false, because nothing here
verifies chains. It and the envelope's `validated` are unrelated. They never
meet, because the certificate field is inside `report.data` and `report.data`
does not cross, but an emitter that later puts certificate data into `evidence`
must not carry that name with it.

**Nothing emits `mitre`.** The capability registry records a technique per
category as reference data and does not emit it, because a technique id is a
claim about adversary behaviour and `mitre` is the field a consumer is most
likely to aggregate without reading the finding underneath it.

### Reviewed

Three independent adversarial passes over the API work found six defects that
the tests and the measurement had both missed.

**`display()` did not guarantee what its docstring claimed.** It was
`SPELLING.get(canonical, canonical)`, so an unrecognised key came back
verbatim - ANSI escapes and all. The claim that no sample-derived text can
reach a report through this module was therefore true of the two callers
rather than of the function, and one refactor away from being false. It now
raises on a key it did not write.

**A token had a length ceiling, and a ceiling on a token is a hidden substring
match.** `_TOKEN` capped a token at 64 characters, so `j` * 64 followed by
`VirtualAllocEx@16` matched while `j` * 63 followed by the same text did not:
the padding filled exactly one token and left the API name starting the next.
Whether a name was found depended on its offset modulo 64, and the case that
found it was the wrong one - it is `PreloadLibraryPath` arriving by a
different route. Tokens are now whole identifiers at any length.

**`DnsQuery` could never have fired.** It is a macro; a binary imports
`DnsQuery_A` or `DnsQuery_W`, and the suffix fallback only stripped a bare
trailing letter. The fallback now also strips `_A` and `_W`. Registering both
spellings instead would have been worse: two entries for one API, counting
twice towards a threshold that means "two APIs".

**U+212A KELVIN SIGN lowercases to `k`.** `Get\u212AeyState` canonicalised to
`getkeystate`. Unreachable today because both callers decode through
`ascii`/`replace` first, which makes it unreachable rather than harmless, and
the POSIX vocabulary is going to arrive by another path. `_canonical` is now
ASCII-only.

**`categorise(view="Import")` silently selected the string index**, dropping
every name the string view excludes. A wrong answer in the shape of a right
one. Unknown views now raise.

**Two tests were weaker than their docstrings.** `test_an_ordinal_import_
matches_nothing` asserted that `"#42"` matches nothing, which no plausible bug
could break - it now drives an ordinal-only import through the real path
instead. And the `CryptUnprotectData` test survived a reordering that tried
the stripped form first, because nothing in the real vocabulary collides with
`cryptunprotectdat`; it now pins the ordering against a vocabulary built to
collide. The `", and N more"` sentence in a capability detail was executed on
every run and asserted nowhere: an off-by-one in it passed the whole suite.

### The wide-string defect, fixed

`architecture.md` has carried this as a known constraint since the API work,
described as cosmetic. The secret engine made it a missed `medium`, and that
is what moved it.

Where an ASCII string's NUL terminator sits against a UTF-16 string, the wide
pattern reached one byte too far left: the last character of `config\x00` plus
that NUL is itself a valid `(printable, NUL)` pair, so a wide `AKIA...` behind
it came out as `gAKIA...`. Known-format secret patterns require whole-token
boundaries - without them `aws_access_key_id` fired on `wget` - so a stolen
leading character puts a letter in front of the token and the guard refuses the
match. The credential disappeared and the report looked clean.

    b"\x00config\x00" + "AKIAIOSFODNN7EXAMPLE".encode("utf-16-le")

reported nothing. The same bytes with one more NUL reported the key.

**Fixed with a lookbehind rather than by filtering matches**, because
`finditer` returns non-overlapping matches: rejecting the run that starts at
`g` afterwards would not then find the one that starts at `A`, since it lies
inside the rejected span.

**Every buffer now carries the byte that preceded it.** A lookbehind has
nothing to look at when a match starts at offset zero of a buffer, so the fix
on its own would have made the result depend on where the chunks fell - the
one thing this scanner exists to prevent. The guard byte cannot seed a match of
its own: it is only printable when the carry is non-empty, and a non-empty
carry always begins with a printable byte rather than the NUL a pair would
need. Verified over 3000 randomised chunk splits across five bodies, and by
tests at chunk sizes 1, 2 and 3, which land a boundary exactly on the stolen
byte.

What it gives up is a wide string that begins immediately after ASCII text
with no NUL between them. That is ambiguous in the bytes and rare in practice,
since strings in a string table are terminated.

**One line in this fix is defensive and says so.** The carry index is held
above the guard byte, and mutation testing showed no test fails without it: for
the walk to reach the guard, the guard must be printable, which needs an empty
carry, and the only branch producing both is the skipping path. I could not
build an input that reaches it. The comment records that rather than implying
a test covers it.

### Known and not fixed

Nothing outstanding from this release. The wide-string defect recorded here
when the API work shipped is fixed above.

### Hardened

The strings extractor is the first stream extractor added since v0.1.2, and
the chunk-boundary invariant is the one it broke.

**Results depended on `read_chunk_bytes`.** The carry kept a run only when the
regex had matched and the match reached the end of the buffer - but a
fragment shorter than the minimum length can never match `{6,}`, so it was
dropped and the next buffer restarted inside the run. `MZAPPDATAROAM` split at
a 4096-byte boundary was reported as `PPDATAROAM`. A UTF-16 continuation that
resumed one byte late was emitted as a fresh run, so `wide_count` on 100 MB of
`A\x00` was literally the number of chunks. And the skip state that discards
the tail of an over-length run was never cleared by a buffer containing no
match, so an unrelated later string was thrown away as though it were a tail.
Fifty-two of sixty structured samples produced different results at different
chunk sizes.

The rule that makes it correct: **carry the trailing bytes that could still be
part of a run, not the trailing bytes that already matched one.** That covers
the matched case and the too-short case with the same code. UTF-16 parity is
carried across the skip as well, because an odd chunk size leaves the next
buffer starting on the NUL half of a pair.

**The entropy extractor had been linear in sample size since v0.1.2.** It kept
one float per window to compute a maximum, a mean and a count, all three of
which are computable in constant space. It went unnoticed because a float is
small - 2441 of them for a 20 MB sample is 80 KB, invisible beside a 1 MB
read chunk - and because the test that should have caught it compared a
200 KB sample with a 20 MB one. The stream phase has no size ceiling, so the
same list is 400 MB at 100 GB.

The rest:

- The retained-strings cap was enforced per kind, so it was a ceiling of twice
  what the config asked for, and the comment beside the default claimed the
  product as the worst case
- The fallback default in the extractor was 4096 while `DEFAULT_CONFIG` said
  2048, so an absent value silently doubled the ceiling
- A capped indicator list stated its length as a total: "128 URL(s)" when
  there were 400. It now says "at least", and every cap reaches `parse_errors`
  and the CLI, including the one that matters most - that when the retained
  list is full the indicators were drawn from a subset
- `architecture.md` still described the flat layout it had just stopped having

### Notes

Three of the tests written alongside this release did not test what they
claimed, and one of them could not have failed for any input:

- The chunk-size test's body was 1380 bytes against a 4096-byte header read,
  so the pipeline fed one chunk whatever `read_chunk_bytes` said. All four
  parametrisations ran the same code
- The terminal-escape test asserted `"\u001b" not in json.dumps(...)`. In
  Python source that literal *is* the ESC character, and `json.dumps` always
  escapes it to six characters, so the raw character can never appear.
  Adding ESC to the printable range left the whole suite green
- The over-length test asserted `>= 1`, which passes at 489 as happily as at 1

Ten further mutations survived the suite, including deleting the entire
cross-boundary carry and replacing the entropy maximum with a minimum. The
`EntropyExtractor` change under review had no coverage at all.

Both memory tests were also measuring the wrong thing. They compared a small
sample with a large one, which conflates "grows with the sample" with "reaches
its ceiling": a bounded retained list is a fixed cost a small file never pays.
They now compare two sizes that have both saturated every ceiling, warm each
path before measuring, and subtract the memory already live - because
`get_traced_memory` reports the whole process and these tests run after two
hundred others that hold their own fixtures.


## Version 0.3.1 - ELF

The last unshipped piece of v0.2's design, arriving after v0.3 because that is
when it was built rather than because it belongs there.

No dependency. The header, program header table and section header table are
fixed-layout records that `struct` reads, and there is no equivalent of
pefile's accumulated knowledge of malformed real-world files to buy. The rule
`architecture.md` states is to pay a dependency where the format is genuinely
hostile, not where it is merely binary. So there is no optional import, no
missing-parser error, and it works on a bare checkout - and every bound is
this module's own.

### Added

- `ElfExtractor`: class, byte order, ABI, type, machine and entry point; the
  program header table with per-segment permissions; the section header table
  with per-section entropy; dynamic linkage with DT_NEEDED, DT_SONAME,
  DT_RPATH and DT_RUNPATH; the interpreter; the GNU build id; and trailing
  data past everything the headers account for
- Findings at medium: `writable_executable_segment`, `section_entropy_high`,
  `no_section_headers`, `entry_point_outside_segments`,
  `entry_point_not_executable`, `packer_section_name`. At low:
  `executable_stack`, `runpath_set`, `rpath_set`, `nonstandard_section_name`,
  `large_trailing_data`. At info: `trailing_data_present`, `stripped_symbols`,
  `statically_linked`, `build_id_present`
- `build_elf` in `sample_data.py`, building a structurally valid ELF for both
  classes and both byte orders, with segments, dynamic linkage, an
  interpreter, trailing data and an optionally absent section header table.
  Verified against pyelftools, which is a test-only dependency
- `safe_text`, applied to every string either extractor takes from a sample
- A `helper.elf` bundled sample that is a real ELF, replacing the eight
  plausible bytes it used to be
- An ELF summary block in the human CLI output

### Fixed

- `stripped` and `statically_linked` are `None` rather than `False` when the
  table that would answer them was never read

### Hardened

Eight defects from the fuzzing pass, each now with a regression test. Two are
worth reading even if the others are not.

**Section names were wrong on 3181 of 3185 real binaries.** GNU ld tail-merges
`.shstrtab`, so most names are interior offsets - `.rela.plt\0` also serves
`.plt` at +5. Resolving only the offsets that follow a NUL meant
`nonstandard_section_name` fired on essentially every ELF in existence, which
is a finding carrying no information, and a crafted `sh_name` pointing into
the middle of a string evaded `packer_section_name` entirely. Names are now
read from each offset to the next NUL. Measured after the fix: names match
pyelftools on 400 of 400 files, and the finding fires on 16 of 1201 rather
than on all of them.

**A string from the sample could unprint a finding.** DT_RUNPATH, DT_SONAME,
section names and the PE PDB path are attacker-chosen text that lands in a
terminal. A RUNPATH of `\x1b[6A\x1b[0J` plus a fake findings block moved the
cursor up six lines, cleared to the end of the screen, and replaced three
medium findings with a clean-looking one. `safe_text` now strips C0, DEL and
C1 control characters and caps length, and it covers the PE strings for the
same reason. C1 matters as much as C0: 0x9B is the single-byte CSI introducer
that `ESC [` spells in two, and it survived the one path that decodes to `str`
before sanitising.

The rest:

- `e_shentsize = 0` - one two-byte field - made the section table read as
  empty with nothing recorded. The file still runs, because the kernel never
  reads section headers, so the report said `stripped: true` about a binary
  with a full symbol table while the entropy and packer-name findings vanished
  without a word. A claimed table that cannot be read is now reported
- `writable_executable_segment` counted PT_GNU_STACK, which is a flags-only
  marker rather than a mapping and which `gcc -z execstack` sets on request.
  An ordinary build earned a medium whose text was untrue in both halves. The
  finding is now PT_LOAD only, and an executable stack is its own `low`
- `section_entropy_high` fired on 8.5% of real binaries, 548 of them from
  `.debug_*` alone because DWARF is dense, and the rest from read-only tables:
  a 256-byte byte-permutation table scores above 1.0 of random while being the
  most ordered data there is, since the reference is an estimate of what a
  random *sample* reaches. The finding now requires a section the loader maps
  writable or executable, because a payload has to be mapped to run
- Every cap truncated silently. `sections_truncated`, `segments_truncated`,
  `names_truncated`, `dynamic_truncated` and `needed_truncated` now exist and
  reach `parse_errors`
- Then `dynamic_truncated` fired on every ordinary binary, because stopping at
  DT_NULL and stopping at the cap were the same test. The first is the table
  ending and the second is the extractor giving up
- `build_elf` measured a segment's file size and memory size in the same
  space, so a file containing an SHT_NOBITS section got a `p_memsz` that
  stopped short of its own contents and an entry point outside every loadable
  segment - a false medium from a builder whose docstring calls its output
  structurally valid
- `e_shstrndx` pointing at a NOBITS section decoded names out of whatever sat
  at offset zero, which is the ELF header, and reported `\x7fELF\x02\x01\x01`
  as a section name
- SHN_XINDEX - the legal way to have more sections than `e_shnum` can express
  - was read literally as no section table at all, which is a medium

### Notes

Before this release no ELF test fed the extractor a malformed file, and
fourteen of its seventeen bounds could be deleted with the suite still green.
There is now a hostile-input section modelled on the PE one.

The finding set was measured against 1201 real binaries from `/usr/bin`,
`/usr/sbin` and `/usr/lib`: **zero mediums**, `runpath_set` on 50 and
`nonstandard_section_name` on 16. `GATE_SEVERITY` is medium, so a false
medium is a false CI failure, and a finding set nobody has pointed at real
software is a finding set nobody has tested.


## Version 0.3 - pattern matching

YARA. The release where the extractor set stops being fixed by the code: a
rules directory is an extension point anybody can add to, and an extension
point is an input.

### Added

- `YaraExtractor`, a random-access extractor. yara maps the file itself, which
  is the third kind's contract exactly; `match(data=...)` needs the sample
  whole and is therefore not available to this project
- A bundled structural rule set under `rules/`: an executable header where one
  does not belong, an executable encoded as base64 or hex, a PDF that runs
  something when opened, a PDF or RTF carrying an embedded object, an OLE2
  document with a VBA project. No family signatures, because this project has
  no corpus to keep them honest until v0.7, and nothing that restates a
  finding an extractor already produces
- `rules/AUTHORING.md`, the rule authoring notes
- Per-rule-file compile isolation. One `yara.compile` over the directory loses
  every rule to a syntax error anywhere in it; a rule somebody is halfway
  through writing should disable that file and nothing else
- `carrier.pdf` among the bundled samples: a real PDF with a real executable
  in its body. No extractor sees it, because the file is what it says it is
  and the payload is just bytes inside it
- `config_bool`, strict in the same way `config_int` is

### Changed

- `analyse_directory` builds its extractor set once and reuses it, which the
  `StreamExtractor` contract has always described and no previous release had
  a reason to exercise. Compiling a rule set is the first setup worth keeping
- `SCHEMA_VERSION` to 1.4
- The CLI renders `errors` and `incomplete` as two blocks. One heading that
  changed wording depending on which was present made the more serious of the
  two disappear into the other whenever both occurred

### Match context

Findings carry the rule, its tags and meta, the string identifier, the offset
and the length. They never carry the matched bytes, and there is no
configuration switch to add them: the person most likely to turn one on is the
person debugging a rule that matches secrets. This is the v0.4 secret engine's
rule, arriving a release early because YARA is the first thing that could
break it.

Every match files under the single finding key `yara_match`. Rules are
user-extensible and the key set is not; the rule name is data.

### Hardened

Ten defects from the first fuzzing pass and six more from the second, all
found after the code was written and each now with a regression test. The
theme is that a rule set is an input, and half of these are about the rules
rather than the sample.

- A rule could write the sample to the terminal. YARA's `console` module goes
  to the process's own stdout when nothing captures it, so a rule could dump
  the file as hex under `--quiet` without a byte of it reaching the report -
  the one channel that defeated "the extractor never reads `matched_data`".
  A `console_callback` now takes it to the debug log
- A four-byte string against a crafted sample produced libyara's cap of a
  million match objects: 220 MB from a 4 MB file. Fast matching records the
  first occurrence of each string instead. libyara ignores fast mode for any
  string whose condition reads that string's count, offset or length - `#a`
  is one of the commonest idioms in public rule sets - so `yara_max_scan_bytes`
  bounds the one thing the extractor genuinely controls
- Under fast matching a string reported `count: 1` and `truncated: false` for
  seven hundred thousand hits. `truncated` is the field whose whole job is to
  say nothing was left out. Strings now carry `complete`
- `include` reached the whole filesystem. `include "/etc/passwd"` was opened
  and parsed, and YARA quotes offending tokens back in its syntax errors.
  Now off unless `yara_allow_includes` says otherwise
- The compile cache was keyed on nothing, so a reused extractor answered with
  whichever rule set it saw first while reporting the files it had been asked
  for - a stale result presented as a current one. It now keys on the rule
  files and on `yara_allow_includes`, because both are inputs to the compile
- An unusable `yara_rule_paths` entry vanished silently: a nonexistent path, a
  `Path` where a string was expected, a device file, an unreadable directory.
  The report claimed a full run while the configured rules never executed
- A dangling symlink or a directory named `sub.yar` inside a rules directory
  disappeared the same way
- Naming the bundled directory in `yara_rule_paths` - a natural thing to
  write, since configured paths add to the bundled set - emitted every match
  twice, including the medium the CI gate reads
- The timeout bounded each rule file, and the number of rule files is a
  directory listing rather than a bound. It is now a budget spent across the
  whole set
- `yara_default_severity` set to a list raised `TypeError` from a membership
  test against a dict, and the pipeline then discarded every match the
  extractor had already found
- Two broken rule files with the same basename rendered as one line
- `yara_fast_matching: "false"` and `: 0` were silently ignored while the
  report stated the setting the caller thought they had turned off
- `embedded_elf_header` matched four magic bytes, which occur once every 4 GB
  of random data. That is a spurious finding on packed samples and a test that
  fails about once in 3600 runs. EI_CLASS, EI_DATA and EI_VERSION are now
  constrained

Three of the tests written for the first round did not pin what they claimed.
The PDB-length test passed against the unfixed code because the value chosen
broke pefile's unpack for an unrelated reason; the scan-budget test could not
fail at four rule files; and the ELF test had a 0.1% chance of catching its
own regression. All three are rewritten, two of them driven by fakes or by
specific impossible values rather than by random data.

### Still open

A rule that reads its own match count, or that uses the `console` module, can
allocate until the scan deadline fires. Both are bounded by
`yara_max_scan_bytes` and `yara_timeout_seconds` rather than by a memory
limit, and neither is reachable from the bundled set. The mitigation is rule
discipline, which is documentation, and it lives in `AUTHORING.md`.


## Version 0.2 - executable structure

PE parsing. The first release whose extractors gate on the header phase,
which is what that phase was built for, and the first that produces fields a
classifier will eventually consume.

Thirteen new finding keys, none of them `high`. `GATE_SEVERITY` is medium, so
each of the six mediums below is a new reason for this tool to exit non-zero
in somebody's CI, and each earns that only because a file deserves a human on
that finding alone. Packing is not deception: it is the normal state of most
commercial installers, and `high` stays reserved for content that lies about
what it is.

### Added

- `PEExtractor`, a random-access extractor gated on `family == "pe"`. It
  reports PE type, machine, subsystem, DLL and driver flags, compile
  timestamp, entry point and its section, the section table with per-section
  entropy and decoded characteristics, imports with imphash, exports, TLS
  callbacks, the debug directory with its PDB path, the overlay, and whether
  a certificate table is present
- Findings at medium: `section_entropy_high`, `writable_executable_section`,
  `virtual_size_mismatch`, `known_packer_section`, `no_imports` and
  `entry_point_in_writable_section`. At low: `nonstandard_section_name`,
  `few_imports`, `implausible_timestamp`, `large_overlay` and
  `tls_callbacks_present`. At info: `overlay_present` and `signature_present`
- `FuzzyHashExtractor`, which is where ssdeep now lives
- `certificate_common_names`, a bounded scan of the PKCS#7 blob for X.509
  commonName strings. It answers "whose name is written in here" and refuses
  "is this trustworthy": the report carries `"validated": false`, and the
  names include issuing CAs as well as the signer
- `region_entropy`, which scores a region of a mapped file in bounded pieces.
  The histogram of a region is the sum of the histograms of its parts, which
  is the same property the streaming entropy extractor is built on
- `tls_callbacks`, `pdb_path` and `certificate` arguments to `build_pe`, plus
  `build_certificate`. Those three directories are the only pointer
  arithmetic in the PE extractor that pefile does not do on its behalf, so
  they needed fixtures rather than trust
- An optional fourth element on a `build_pe` section entry, its virtual size.
  Everywhere else virtual and raw size are derived from the body and agree by
  construction, so this is the only way to build the unpacker shape
- `dropper.exe` among the bundled samples: a structurally valid PE carrying a
  packed writable-executable section, a section reserving far more memory
  than the file fills, a thin import table and an appended payload. It
  contains no code
- Sixteen config keys under `pe_`, all validated

### Changed

- ssdeep moved from `HashExtractor` to the random-access phase. It reads the
  sample a second time, which it always did, but it now does so from a phase
  whose contract permits it rather than from one whose promise was that
  nothing did. Its output moves from `report.data["hashes"]["ssdeep"]` to
  `report.data["fuzzy"]`, and its absence is reported as `available: false`
- `SCHEMA_VERSION` to 1.3. The new keys are additive, but the rule is that
  the version moves when the shape changes, and additive is a change
- `entropy_from_counts` no longer returns `-0.0` for a region with all its
  mass in one byte value. It compared equal to zero and then serialised into
  the report as `-0.0`, so a flat section read as though something had gone
  wrong with it
- The human CLI output carries a PE summary line, imphash, PDB path, overlay
  and signer when they are present

### Fixed

- `ROADMAP.md` claimed "incremental fuzzy hashing" under v0.1.2. ssdeep is
  not incremental and never was, and this was the only false claim in the
  repository
- `ROADMAP.md` promised Authenticode "validity" for v0.2. Presence and the
  embedded signer name are free from the directory; validation needs a chain,
  a trust store and a clock, and none of those are dependencies this tool has
  taken. The entry now says what the code does
- Version drift in comments: the corpus harness is v0.7, not v0.6, and
  reputation enrichment is v0.4, not v0.5
- `README.md` carried a second roadmap that contradicted `ROADMAP.md`,
  putting the classifier at v0.6 and reputation at v0.5 and stopping there.
  It now points at the file instead of restating it, and "Current Features"
  no longer omits the v0.1.2 single-pass work

### Hardened

Every item below is a single forged field in an otherwise valid PE, found by
fuzzing the extractor after it was written rather than by reading it. Each one
parsed cleanly and reported something false or expensive, and each now has a
regression test built from the same fixture.

- A CodeView record's `SizeOfData` sized pefile's read, so one DWORD turned a
  PDB path into a copy of the sample: a 40 MB file produced a 40 MB string, a
  200 MB peak and an 84 MB JSON report, with no error raised. The debug
  directory is now walked here and every read is given a length
- `pe_region_entropy_bytes` bounded one region while the number of regions is
  a field in the file. Two thousand sections each claiming the whole file took
  75 seconds against 0.3 for a normal sample of the same size. The budget is
  now shared across the table
- The budget was then spent in table order, which let a file starve a section
  by putting it last. Section order does not affect loading, so that was a
  free evasion of `section_entropy_high`. It is now allocated by size
- A section granted less than the entropy floor was still scored. Sixty-four
  bytes of a 16 MB section produced a ratio above 1.0 and a `medium` finding,
  because the reference model is out of range below about 128 bytes
- `AddressOfCallBacks` below `ImageBase` produced a negative RVA, which
  `pefile.get_data` resolved by slicing backwards from the header buffer and
  returning DOS-stub bytes as callback addresses. An RVA inside the declared
  image but in no section resolved as a raw file offset and returned
  sixty-four callbacks read out of the overlay. The address must now land in
  a section that has bytes behind it, because `SizeOfHeaders` and
  `SizeOfImage` are fields in the file and a guard built from them is a guard
  the file controls
- A security directory claiming to start at the headers and run to the end of
  the file deleted the overlay from the report, hiding a dropper's payload
  for the price of two DWORDs
- A forged import RVA made pefile record a warning and parse nothing, which
  was indistinguishable from a file with no imports and earned `no_imports`
  at medium. The warnings are now on the report and the finding is gated on
  whether the table was actually read
- Reading the CodeView record by RVA alone made a zeroed `AddressOfRawData` a
  one-DWORD eraser for the build path. The file pointer in the same entry is
  now the fallback
- `region_entropy` returned `0.0` for a region it could not read. Zero is the
  entropy of a flat region; a region that was never read is not a flat region
- `scored_bytes` was computed before the ceiling was applied, so a capped
  region recorded a byte count nobody had read
- The budget's water-filling then left the division's remainder with whichever
  equal-sized section came last, so two identical sections received 3510 and
  3511 bytes according to their position. One byte, but enough to move an
  entropy figure in its fourth decimal place and so to make the table order
  observable again. Equal claims are now settled as a group

### Notes

Three things the design did not anticipate, all found by building it:

The certificate table lives past the last section, because that is where the
format puts it. Subtracting section end from file size therefore reports
every signed binary as carrying an appended payload, so the certificate is
excluded from the overlay and the report says when it was.

A truncated sample keeps a section table describing the file it used to be.
Entropy is scored over the bytes actually present and the report records how
many that was, rather than reading past the end of the mapping.

A region larger than `pe_region_entropy_bytes` is sampled rather than
refused, and marked `entropy_sampled`. Declining outright throws away a
usable answer; reporting it unmarked lets a partial figure pass as a whole
one.

One gap is unchanged and worth restating: isolation covers a parser that
raises, not one that hangs. `max_parse_bytes` bounds the file, pefile's
`max_symbol_exports` and `max_repeated_symbol` are set well below their
defaults, and the TLS walk is capped because its terminator is a value the
file supplies. None of that bounds time.

## Version 0.2 groundwork

No new findings and no change to any severity. This is the foundation the PE
and ELF work sits on: a third extractor kind, for structure that cannot be
reached in one forward pass, and a synthetic executable to test a parser
against.

### Added

- `RandomAccessExtractor`, a third extractor kind. It implements `parse`,
  runs in a third phase after the stream phase closes, and may open the
  sample for itself. It exists because a PE import table lives at an RVA that
  resolves through the section table to an offset no forward pass can reach
- `build_pe` in `sample_data.py`, which constructs a structurally valid PE32
  byte by byte: DOS header, PE signature, COFF and optional headers, section
  table, section bodies, an import directory whose thunks are real RVAs, and
  an optional overlay. Variants come from its arguments, so a fixture that
  drifts from the format drifts for every test at once
- `max_parse_bytes`, a ceiling on the random-access phase. A parser decides
  for itself how much structure to walk, so its cost is the one thing not
  bounded by the configured read sizes. A sample above the ceiling is
  declined and the refusal recorded, because a report that silently skipped
  an analysis looks identical to one that found nothing

### Changed

- "One open, one read" is restated rather than quietly broken. The pipeline
  still performs exactly one sequential read; a random-access extractor may
  additionally map the file and touch bounded regions of it. Bounded memory
  was always the invariant that mattered, and reading once was its proxy
- The phase-1 dispatch no longer calls `extract()` on anything that is not a
  header or stream extractor. No class has ever defined that method, so the
  branch produced an `AttributeError` that read as though the extractor had
  failed at its job rather than as though it had no contract. An object of no
  known kind now raises a `TypeError` naming the three that exist

### Notes

`pefile` maps the sample with `mmap` and never reads it into the process,
which is why the random-access phase opens the file rather than being handed
a capped buffer. Any cap chosen in advance is wrong in one of two directions:
too small and imports past the cutoff vanish silently, too large and peak
memory is back in proportion to sample size.

Neither existing memory test would have caught the second open, and both
looked like they guarded it. `test_the_file_is_opened_once_and_read_once`
patches `Path.open` while pefile calls the builtin, and `tracemalloc` does
not account for mapped pages. The new contract is pinned by tests written for
it rather than inherited from tests that would have stayed green either way.

ssdeep is still the exception it always was. Under the new kind it is simply
the first member of a documented category, and it should move into the
random-access phase when the PE extractor lands.

## Version 0.1.2

Internal release. No new findings, no change to any severity. The extraction
engine now reads a sample once instead of twice and no longer holds it in
memory, which is what makes the corpus work planned for v0.6 possible.

### Changed

- The file is opened once and read once. v0.1.1 opened every sample three
  times and read it in full twice, once streamed for hashing and once whole
  for entropy
- Peak memory is governed by the read chunk size rather than the sample size.
  On a 200 MB sample, peak RSS falls from 220 MB to 23 MB
- Entropy is accumulated from a running 256-entry histogram instead of a
  whole-file buffer. The histogram of a file is the sum of the histograms of
  its parts, so the whole-file figure needs nothing held in memory
- Extractors are now either header or stream extractors. Header extractors
  implement `read_header` and are handed the bytes the pipeline already read.
  Stream extractors implement `begin`, `feed` and `finish` and are fed every
  chunk in order
- The header bytes are fed into the stream phase rather than re-read, so no
  byte is read twice and nothing seeks backwards
- `findings` failures are isolated from extraction failures and recorded
  under `<name>.findings`. A broken heuristic no longer costs the data that
  produced it
- `hash_chunk_bytes` is replaced by `read_chunk_bytes`, which now governs the
  whole pass rather than one extractor. `header_bytes` is new
- `SCHEMA_VERSION` is 1.2

### Added

- `byte_counts`, which uses numpy when it is installed and falls back to the
  standard library otherwise. Both paths are asserted to agree, because
  entropy silently changing with the environment would be worse than being
  slow
- `entropy_from_counts`, entropy from a histogram rather than from bytes
- Tests pinning the guarantees the refactor rests on: results independent of
  chunk size and header size, streamed entropy equal to the whole-buffer
  calculation, one open and no `read_bytes`, peak memory flat across a 100x
  size increase, mid-stream failure dropping only its own extractor, failure
  in `begin` never reaching `feed`, stream extractors gating on the header
  phase, and instances remaining reusable across files

### Notes

Runtime on a 200 MB sample falls from 14.4s to 7.5s on the standard library
alone, and to 2.2s with numpy installed. numpy is optional and listed
commented out in `requirements.txt`. Hashes and entropy are identical across
all three configurations.

`begin` must reset everything `feed` accumulates. Reusing one extractor
instance across a directory scan is the normal case, not the exception, and
there is a test for it.

A stream extractor must keep its own memory bounded. Buffering the chunks it
is handed would reintroduce exactly the problem this release removes.

ssdeep remains the one component that reads the file a second time, because
its API takes a path rather than bytes. This is stated rather than hidden,
and it is one reason ssdeep stays optional.
