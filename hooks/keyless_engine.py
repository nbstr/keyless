#!/usr/bin/env python3
"""The Python engine. Reads a hook payload on stdin, decides, exits 0.

`keyless_hook.py` beside this file is what a registration names, and it
forwards here in the same process. The parity harness and the battery run THIS
file, so they keep comparing the Python engine itself whatever the registered
entry later becomes.

Deliberately tiny: everything it does is `keyless_hooks.engine`, and the only
work at module scope is reading the clock and one `sys.path` insert. Import cost
is paid on every tool call in every session, so nothing heavier belongs here.
"""

import time

# The deadline is measured from here when this file is run directly, and from
# the first line of `keyless_hook.py` when it forwards; see
# `keyless_hooks/deadline.py`.
STARTED = time.monotonic()

import os  # noqa: E402
import sys  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from keyless_hooks.engine import cli  # noqa: E402


def main(started=STARTED):
    """Run the engine on this process's stdin and argv, and exit."""
    cli(started=started)


if __name__ == "__main__":
    main()
