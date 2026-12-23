"""Entry point for `python -m maltriage`."""

import sys

if sys.version_info < (3, 10):
    # Before anything newer is imported: 3.8 failed on a `TypeError` in the
    # configuration, which says nothing about what to do (v0.7.36). Not 1,
    # which is what a scan that found something exits with.
    sys.stderr.write("maltriage needs Python 3.10 or newer, and this is %d.%d.\n"
                     % sys.version_info[:2])
    sys.exit(2)

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
