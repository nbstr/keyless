#!/usr/bin/env python3
"""The Python engine with one test-only check ahead of every other.

A fixture for the deadline's tests, here and in `tests/hook_deadline.rs`: it
makes a call slow, or makes the engine crash, without a slow or broken input.
The variable names are the ones a debug `keyless` binary reads, so one test can
drive both engines with the same environment.

    KEYLESS_HOOK_TEST_SLOW_CHECK=<ms>   the check sleeps that long, then has no
                                        opinion
    KEYLESS_HOOK_TEST_CRASH=raise       the check raises SystemExit(3) past the
                                        engine's per-check isolation, and the
                                        interpreter then stays up until any
                                        timer still armed has fired, so one left
                                        armed answers and one disarmed does not
    KEYLESS_HOOK_TEST_CRASH=abort       the check kills the interpreter with
                                        SIGKILL, as an abort would with SIGABRT

Every argument is passed to the engine as `keyless_engine.py` passes it.
"""

import time

STARTED = time.monotonic()

import atexit  # noqa: E402
import os  # noqa: E402
import signal  # noqa: E402
import sys  # noqa: E402

HOOKS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HOOKS)

from keyless_hooks import engine, registry  # noqa: E402


def _slow(_payload, _cfg):
    delay = os.environ.get("KEYLESS_HOOK_TEST_SLOW_CHECK", "")
    if delay.isdigit():
        time.sleep(int(delay) / 1000.0)
    crash = os.environ.get("KEYLESS_HOOK_TEST_CRASH", "")
    if crash == "raise":
        atexit.register(_outlive_the_timer)
        raise SystemExit(3)
    if crash == "abort":
        # Killed by a signal, as `os.abort()` would be, but by SIGKILL: macOS
        # raises a crash report for SIGABRT on every run, and the fail-open
        # property is the same for any signal that takes the interpreter down.
        os.kill(os.getpid(), signal.SIGKILL)
    return None


def _outlive_the_timer():
    """Stay up for as long as the deadline's timer still has to run, and a
    little more. Asked of the timer itself rather than guessed: a fixed pause
    races the interpreter's start-up on a loaded host, while a timer disarmed
    on the way out of the crash reads zero and costs nothing here."""
    remaining, _interval = signal.getitimer(signal.ITIMER_REAL)
    if remaining > 0:
        time.sleep(remaining + 1.0)


registry._CACHE = ([("KL-TEST-SLOW", "PreToolUse", registry.BLOCK, _slow),
                    ("KL-TEST-SLOW", "PostToolUse", registry.BLOCK, _slow)]
                   + list(registry.all_checks()))

if __name__ == "__main__":
    engine.cli(started=STARTED)
