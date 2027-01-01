#!/usr/bin/env python3
"""The file a registration names. Registered on both PreToolUse and PostToolUse
with no matcher, because a matcher scopes the WHOLE handler and every branch for
a tool outside it becomes dead code that never errors and never runs.

It forwards to `keyless_engine.py`, in this process, so a registration naming
this file decides exactly as the engine does. It fails open the way the engine
does: a pack that does not import exits 1, which the harness reads as a hook
error and lets the call through, never 2.

Two shapes run it, and both are kept:

- **A cold start**, `python3 keyless_hook.py`: the engine is imported, then run.
- **A warm launcher**, which compiles this file once and executes it into a
  module NOT named `__main__` to preload it, then forks and executes the same
  code as `__main__` for each call. So the engine is imported at module top
  level, where a preload reaches it and the launcher can track its files for
  staleness, and run only under `__main__`. The clock the deadline is measured
  from is read there too, at the call, never at import: read at import, a
  preloaded process would count every call's budget from the preload.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import keyless_engine  # noqa: E402

if __name__ == "__main__":
    # The deadline is measured from here; see `keyless_hooks/deadline.py`.
    keyless_engine.main(started=time.monotonic())
