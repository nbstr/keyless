#!/usr/bin/env python3
"""The file a registration names. Registered on both PreToolUse and PostToolUse
with no matcher, because a matcher scopes the WHOLE handler and every branch for
a tool outside it becomes dead code that never errors and never runs.

It forwards to `keyless_engine.py`, in this process, with the clock read on its
first line, so a registration naming this file decides exactly as the engine
does. It fails open the way the engine does: a pack that does not import exits
1, which the harness reads as a hook error and lets the call through, never 2.
"""

import time

# The deadline is measured from here, the earliest line the pack controls; see
# `keyless_hooks/deadline.py`.
STARTED = time.monotonic()

import os  # noqa: E402
import sys  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from keyless_engine import main  # noqa: E402

if __name__ == "__main__":
    main(started=STARTED)
