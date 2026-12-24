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
from collections import deque
from concurrent.futures import Future, ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any, Iterable, Iterator

from .extractors import default_extractors
from .models import Report
from .pipeline import analyse

log = logging.getLogger(__name__)

#: Files given out and not yet given back, for each process: enough that one
#: slow file does not leave the others idle, and a bound on what is held.
_AHEAD = 16
#: As many as Windows lets one process wait for.
MOST_JOBS = 60

_ENDED = ("the process analysing it was ended before it finished; running out of memory is "
          "the usual cause")

_state: dict[str, Any] = {}


def jobs_from(asked: int) -> int:
    """How many to run: what was asked for, or half of the processors for 0,
    which leaves a computer usable."""
    if asked < 0:
        raise ValueError(f"a number of jobs, not {asked}")
    return min(asked or max(1, (os.cpu_count() or 1) // 2), MOST_JOBS)


def _begin(config: dict[str, Any] | None, level: int, own: int) -> None:
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger(__package__).setLevel(own)
    _state.update(config=config, extractors=default_extractors())


def _one(path: str) -> Report | OSError:
    try:
        return analyse(Path(path), _state["config"], _state["extractors"])
    except OSError as exc:
        return exc


class _Pool:
    def __init__(self, config: dict[str, Any] | None, jobs: int):
        self._settings = (config, logging.getLogger().level,
                          logging.getLogger(__package__).level)
        self._jobs, self._inner = jobs, self._new(jobs)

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

    def again(self) -> None:
        self._inner.shutdown(wait=False, cancel_futures=True)
        self._inner = self._new(self._jobs)

    def alone(self, path: Path) -> Report | OSError:
        """One file in a process with no other work, so that when that is
        ended it is known which file did it."""
        with self._new(1) as pool:
            try:
                return pool.submit(_one, str(path)).result()
            except BrokenProcessPool:
                return unread(path, _ENDED)

    def close(self) -> None:
        self._inner.shutdown(wait=True, cancel_futures=True)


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
            try:
                yield analyse(path, config, extractors)
            except OSError as exc:
                yield exc
        return
    upcoming = deque(paths)
    waiting: deque[tuple[Path, Future]] = deque()
    careful = 0
    try:
        while True:
            while upcoming and len(waiting) < jobs * (1 if careful else _AHEAD):
                path = upcoming.popleft()
                waiting.append((path, pool.submit(path)))
                careful = max(0, careful - 1)
            if not waiting:
                return
            path, future = waiting.popleft()
            try:
                yield future.result()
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
        pool.close()
