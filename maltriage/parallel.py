"""
Several files at once, each in a process of its own.

What comes out is what one after another gives: the same reports, in the
order the files were given. A process is used rather than a thread because
almost all of the work is Python's own, and because a file that makes one
stop, by taking all the memory there is, then costs only itself: the rest go
on, and that file is reported as one that could not be analysed here.

Processes are started afresh on every system, as Windows always does, so that
one that works on one works on all.
"""

from __future__ import annotations

import logging
import multiprocessing
import os
import signal
import threading
import time
from collections import deque
from concurrent.futures import Future, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import staging
from .config import DEFAULT_CONFIG, config_str
from .extractors import default_extractors
from .models import Report, reason
from .pipeline import analyse

log = logging.getLogger(__name__)

#: Files given out and not yet given back, for each process: enough that one
#: slow file does not leave the others idle, and a bound on what is held.
_AHEAD = 16
#: As many as Windows lets one process wait for.
MOST_JOBS = 60

#: How long after a process is gone the others are given up on, in seconds.
_SILENCE = 3.0

_ENDED = ("the process analysing it was ended before it finished; running out of memory is "
          "the usual cause")

#: For a file that made this tool fail, which some are made to do.
UNFORESEEN = "an error in maltriage ended the analysis of this file; look at it by other means"

_state: dict[str, Any] = {}


def jobs_from(asked: int) -> int:
    """How many to run: what was asked for, or half of the processors for 0,
    which leaves a computer usable."""
    if asked < 0:
        raise ValueError(f"a number of jobs, not {asked}")
    return min(asked or max(1, (os.cpu_count() or 1) // 2), MOST_JOBS)


def _begin(config: dict[str, Any] | None, level: int, own: int) -> None:
    # Ctrl+C reaches every process there is. The first of them decides, and
    # these used to report the file they had and take the next (v0.7.42).
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    staging.end_cleanly()
    parent = multiprocessing.parent_process()
    if parent is not None:
        threading.Thread(target=_outlive_nobody, args=(parent,), daemon=True).start()
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger(__package__).setLevel(own)
    _state.update(config=config, extractors=default_extractors())


def _outlive_nobody(parent: Any) -> None:
    """Ends this process when the one that started it is gone, however that
    ended. What is unpacked is deleted first: nobody is left to do it."""
    parent.join()
    staging.clear(str((_state.get("config") or {}).get("archive_staging_dir") or ""))
    os._exit(1)


def attempt(path: Path, config: dict[str, Any] | None = None,
            extractors: list[Any] | None = None) -> Report | OSError:
    """One file's report, whatever happens. An error nobody foresaw is this
    tool's, and a file can be made to cause one: it used to end the scan, so
    the files after it were never looked at (v0.7.49)."""
    try:
        return analyse(path, config, extractors)
    except OSError as exc:
        return exc
    except Exception as exc:
        log.error("%s was not analysed: %s", path, reason(exc), exc_info=log.isEnabledFor(logging.DEBUG))
        return unread(path, f"{UNFORESEEN} ({reason(exc)})")


def _one(path: str) -> Report | OSError:
    return attempt(Path(path), _state["config"], _state["extractors"])


def _result(future: Future, inner: ProcessPoolExecutor | None = None) -> Report | OSError:
    """Windows does not interrupt a wait for Ctrl+C, however long it is, so
    this is many short ones: it was heard when the file was done (v0.7.43)."""
    since = None
    while not wait([future], timeout=0.2).done:
        if all(process.is_alive() for process in _processes(inner)):
            since = None
        elif since is None:
            since = time.monotonic()
        elif time.monotonic() - since > _SILENCE:
            # Python notices a process that is gone at once, unless it went in
            # the middle of what it had to say.
            if inner is not None:
                _end_all(inner)
            since = None
    return future.result()


def _processes(inner: ProcessPoolExecutor | None) -> list[Any]:
    return list((getattr(inner, "_processes", None) or {}).values())


def _end_all(inner: ProcessPoolExecutor) -> None:
    """Ends the processes, and the wait for what they were saying. Half a
    result was waited for without end: this process holds the other end of the
    line open as well, so it never heard that nobody was left (v0.7.50)."""
    running = _processes(inner)
    for process in running:
        process.kill()
    for process in running:
        process.join(2)
    line = getattr(getattr(inner, "_result_queue", None), "_writer", None)
    if line is not None and not line.closed:
        line.close()


class _Pool:
    def __init__(self, config: dict[str, Any] | None, jobs: int):
        # Everything the processes unpack goes in one directory, which is
        # this process's to delete: one that is ended deletes nothing.
        config = dict(DEFAULT_CONFIG if config is None else config)
        self._root = staging.Directory(config_str(config, "archive_staging_dir", "") or None)
        config["archive_staging_dir"] = self._root.name
        self._settings = (config, logging.getLogger().level,
                          logging.getLogger(__package__).level)
        self._jobs = jobs
        try:
            self._inner = self._new(jobs)
        except BaseException:
            self._root.cleanup()
            raise
        staging.before_the_end.append(self._end)

    def _new(self, jobs: int) -> ProcessPoolExecutor:
        return ProcessPoolExecutor(jobs, multiprocessing.get_context("spawn"),
                                   _begin, self._settings)

    def submit(self, path: Path) -> Future:
        try:
            return self._inner.submit(_one, str(path))
        except BrokenProcessPool as exc:
            broken: Future = Future()
            broken.set_exception(exc)
            return broken

    def result(self, future: Future) -> Report | OSError:
        return _result(future, self._inner)

    def again(self) -> None:
        self._inner.shutdown(wait=False, cancel_futures=True)
        self._inner = self._new(self._jobs)

    def alone(self, path: Path) -> Report | OSError:
        """One file in a process with no other work, so that when that is
        ended it is known which file did it."""
        with self._new(1) as pool:
            try:
                return _result(pool.submit(_one, str(path)), pool)
            except BrokenProcessPool:
                return unread(path, _ENDED)

    def _end(self) -> None:
        _end_all(self._inner)

    def close(self, now: bool) -> None:
        """`now` ends the files being worked on, rather than waiting."""
        staging.before_the_end.remove(self._end)
        if now:
            self._end()
        self._inner.shutdown(wait=True, cancel_futures=True)
        self._root.cleanup()


def unread(path: Path, why: str) -> Report:
    """What there is to say about a file that was not analysed at all."""
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    report = Report(path=str(path.resolve()), filename=path.name, size_bytes=size)
    report.errors["scan"] = why
    report.unfinished.append("scan")
    return report


def analysed(paths: Iterable[Path], config: dict[str, Any] | None = None,
             jobs: int = 1, extractors: list[Any] | None = None) -> Iterator[Report | OSError]:
    """The report of each file, or why it could not be read, in order.
    `extractors` are for the one process this runs in, so with them the files
    are taken one after another."""
    paths = [Path(path) for path in paths]
    jobs = min(jobs, len(paths))
    pool = None
    if jobs > 1 and extractors is None:
        try:
            pool = _Pool(config, jobs)
        except (OSError, ImportError, NotImplementedError) as exc:
            # A container with no shared memory, for one.
            log.warning("one file at a time, because processes cannot share work here: %s", exc)
    if pool is None:
        extractors = default_extractors() if extractors is None else extractors
        for path in paths:
            yield attempt(path, config, extractors)
        return
    upcoming = deque(paths)
    waiting: deque[tuple[Path, Future]] = deque()
    careful, done = 0, False
    try:
        while True:
            while upcoming and len(waiting) < jobs * (1 if careful else _AHEAD):
                path = upcoming.popleft()
                waiting.append((path, pool.submit(path)))
                careful = max(0, careful - 1)
            if not waiting:
                done = True
                return
            path, future = waiting.popleft()
            try:
                yield pool.result(future)
            except BrokenProcessPool:
                # Every file given out has gone with it, and which one did it
                # is not known. The first of them is done alone, and the rest
                # given out again, no more at a time than are worked on: the
                # one that did it is the first before long.
                yield pool.alone(path)
                pool.again()
                careful = len(waiting) + 1
                upcoming.extendleft(p for p, _ in reversed(waiting))
                waiting.clear()
    finally:
        pool.close(now=not done)
