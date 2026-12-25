"""
The directories files are unpacked into, and that none is left behind.

`tempfile` deletes one when the scan of a container ends, by any way that
Python has a part in. A process that is ended from outside has none: until
v0.7.42 a scan that was stopped like that left what it had unpacked where it
was, and what is unpacked is what somebody thought worth scanning.

So a process that is asked to end deletes them first, and one that is not
asked has them deleted by the next scan, a day later.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

PREFIX = "maltriage-"
_OURS = re.compile(re.escape(PREFIX) + r"[a-z0-9_]{8}")
_SLOT = re.compile(r"\d{6}")
_OLD = 24 * 60 * 60

_open: set[str] = set()


class Directory(tempfile.TemporaryDirectory):
    def __init__(self, root: str | None):
        super().__init__(prefix=PREFIX, dir=root)
        _open.add(self.name)

    def cleanup(self) -> None:
        super().cleanup()
        _open.discard(self.name)


#: What to do first when asked to end: end whoever else unpacks into them.
before_the_end: list[Callable[[], None]] = []


def clear(*others: str) -> None:
    """Deletes every one this process has open, and `others`. Something may
    be writing in them still, so a few times over."""
    for name in filter(None, [*_open, *others]):
        for _ in range(10):
            shutil.rmtree(name, ignore_errors=True)
            if not os.path.exists(name):
                break
            time.sleep(0.1)


def _asked_to_end(number: int, frame: object) -> None:
    for call in before_the_end:
        call()
    clear()
    os._exit(128 + number)


def end_cleanly() -> None:
    """For a command that is stopped by whatever started it: a scheduler, a
    closed terminal, a shutdown."""
    for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):
        number = getattr(signal, name, None)
        if number is not None and signal.getsignal(number) == signal.SIG_DFL:
            try:
                signal.signal(number, _asked_to_end)
            except ValueError:      # not the main thread, whose business it is
                return


def sweep(root: str | None = None, now: float | None = None) -> int:
    """Deletes what a scan that was killed left at least a day ago, and
    nothing that does not look exactly like it: a directory of this user's,
    under a name `tempfile` makes, holding numbered directories only, or
    others like itself, which is what several files at once leave."""
    now, done = time.time() if now is None else now, 0
    try:
        with os.scandir(root or tempfile.gettempdir()) as entries:
            found = [entry for entry in entries if _OURS.fullmatch(entry.name)]
    except OSError:
        return 0
    for entry in found:
        try:
            about = entry.stat(follow_symlinks=False)
            if not stat.S_ISDIR(about.st_mode) or now - about.st_mtime < _OLD or (
                    sys.platform != "win32" and about.st_uid != os.getuid()):
                continue
            if all(_SLOT.fullmatch(inner) or _OURS.fullmatch(inner) for inner in os.listdir(entry.path)):
                shutil.rmtree(entry.path, ignore_errors=True)
                done += not Path(entry.path).exists()
        except OSError:
            continue
    return done
