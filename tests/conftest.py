"""Two things every test here needs on Windows: a short name, and a clean temp.

Removing what a passed test wrote, even while something holds it open.

`tmp_path_retention_policy = "failed"` (pyproject.toml) has pytest delete a
passed test's directory, but it deletes with errors ignored. On Windows a
file another program has open cannot be deleted, and an antivirus engine
opens every executable written to disk to scan it. A test that has just
written a synthetic PE and passed is torn down within milliseconds, so the
scanner can still hold the file: the delete fails without a word and the
file stays in the temp folder, where the scanner later reports it. Of the
whole suite, 15 test directories were left that way after one run, and
three of their files were reported as malware.

So a passed test's directory is removed here first, retrying a file that is
held for up to two seconds. A failed test's directory is kept, as the policy
says, because that is the one somebody would want to open.

A test's name is kept short because pytest puts it in an environment
variable, which Windows caps at 32,767 characters, and by default a
parametrized test is named after its values. Two tests given 8 KB and 20 KB
of data could not start there at all, though both passed on Linux.
"""

import shutil
import time
from pathlib import Path

import pytest

#: How long a held file is retried before it is left to pytest.
_RETRY_SECONDS = 2.0
_RETRY_STEP = 0.1

#: The longest value a test is named after; a longer one gives its size.
_LONGEST_NAMED = 64


def pytest_make_parametrize_id(config, val, argname):
    if isinstance(val, (bytes, str)) and len(val) > _LONGEST_NAMED:
        return f"{argname} of {len(val)}"
    return None     # pytest's own name for it


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.when == "call":
        item._maltriage_passed = report.passed


def remove_tree(path: Path, retry_seconds: float = _RETRY_SECONDS, sleep=time.sleep) -> bool:
    """Remove `path`, retrying what is held. Whether it is gone."""
    deadline = retry_seconds
    while True:
        try:
            shutil.rmtree(path)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            if deadline <= 0:
                return not path.exists()
            sleep(_RETRY_STEP)
            deadline -= _RETRY_STEP


@pytest.fixture(autouse=True)
def _remove_what_a_passed_test_wrote(request):
    path = request.getfixturevalue("tmp_path") if "tmp_path" in request.fixturenames else None
    yield
    if path is not None and getattr(request.node, "_maltriage_passed", False):
        remove_tree(path)
