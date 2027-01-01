"""Refuse a call the engine cannot judge before the agent stops waiting for it.

Claude Code kills a hook that outlives the entry's `timeout` and lets the tool
call through, so a command slow enough to judge would otherwise be a command
nobody judged. The engine therefore watches its own wall clock and, short of
that limit, answers with a refusal that says the call took too long to judge.

── which limit applies ─────────────────────────────────────────────────────────
The registered command carries it: `keyless setup` writes the entry's `timeout`
and `--registered-timeout <seconds>` into the same entry, in the same write. An
entry without the flag is one written before the flag existed, and every one of
those registered 10 seconds, so 10 is the default. Nothing is read at run time:
the engine cannot tell which of several settings layers, or which forwarder,
started it, and the one number that matters arrived in its own argv.

── why the wall clock ─────────────────────────────────────────────────────────
The agent's timeout counts wall time, so CPU time is the wrong clock here: on a
starved host a call that needs one second of CPU passes thirty of wall. The
deadline is four fifths of the registered limit, measured from the first line
of the entry file the harness ran, so the interpreter's start and the answer's write fit in
the fifth that is left.

── how it fires ───────────────────────────────────────────────────────────────
`SIGALRM` from `setitimer(ITIMER_REAL)`. Its handler runs in the main thread
between bytecodes, and `re` checks for signals inside a long match, so neither
a Python loop nor a regular expression holds it off, where a watchdog thread
would wait on the GIL. The refusal's bytes are built before the checks run, so
the handler only writes them, appends one `KL-DEADLINE` row and leaves through
`os._exit(0)`, which no `except` clause in a check can catch.

A crash still fails open: the timer is the engine's own, so a missing pack or a
check that takes the interpreter down leaves no handler behind to answer.
"""

import json
import math
import os
import re
import signal
import time

from . import decisions

__all__ = ["CHECK", "MESSAGE", "DEFAULT_REGISTERED_MS", "registered_ms",
           "deadline_ms", "arm", "disarm"]

CHECK = "KL-DEADLINE"

FLAG = "--registered-timeout"

# Every entry written before the flag existed registered this limit.
DEFAULT_REGISTERED_MS = 10000

# The longest limit read from the flag: one day. A larger value is a mistake,
# not a registration, and `setitimer` would refuse it.
MAX_REGISTERED_MS = 86400000

MESSAGE = (
    "Too long to judge: keyless could not finish checking this call before "
    "Claude Code stops waiting for its guard, so it refuses the call rather "
    "than let it run unchecked. Split the work into smaller calls: a long "
    "command into several shorter ones, a large write into several edits."
)

_SECONDS = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")

_state = None


def registered_ms(argv):
    """The limit the entry registered, in milliseconds, from the engine's argv.

    `--registered-timeout <s>` or `--registered-timeout=<s>`, the last one
    winning. Anything that is not a decimal number of seconds from one
    millisecond to a day leaves the default standing, because a wrong value
    must never lift the deadline.
    """
    value = None
    words = list(argv or [])
    i = 0
    while i < len(words):
        word = words[i]
        if word == FLAG:
            value = words[i + 1] if i + 1 < len(words) else None
            i += 2
            continue
        if word.startswith(FLAG + "="):
            value = word[len(FLAG) + 1:]
        i += 1
    if value is None or not _SECONDS.match(value):
        return DEFAULT_REGISTERED_MS
    ms = float(value) * 1000.0
    # A long enough run of digits is infinity, which `floor` would raise on.
    if not math.isfinite(ms):
        return DEFAULT_REGISTERED_MS
    ms = math.floor(ms)
    if not 1 <= ms <= MAX_REGISTERED_MS:
        return DEFAULT_REGISTERED_MS
    return ms


def deadline_ms(registered):
    """Four fifths of the registered limit."""
    return registered * 4 // 5


def _refusal(event, observe, hso_events):
    """The bytes for stdout, and the row's verdict and mode, at the deadline."""
    if observe:
        body = {"hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": "[observe] %s would block this call.\n\n%s"
                                 % (CHECK, MESSAGE),
        }}
        return body, "deny", "observe"
    if event in hso_events:
        body = {"hookSpecificOutput": {
            "hookEventName": event,
            "permissionDecision": "deny",
            "permissionDecisionReason": MESSAGE,
        }}
    else:
        body = {"decision": "block", "reason": MESSAGE}
    return body, "deny", "enforce"


def arm(started, limit_ms, payload, observe, hso_events):
    """Start the clock for this call. `started` is `time.monotonic()` at entry."""
    global _state
    body, verdict, mode = _refusal(payload.event, observe, hso_events)
    _state = (json.dumps(body, ensure_ascii=False).encode("utf-8"),
              verdict, mode, payload, {"deadline_ms": limit_ms})
    remaining = limit_ms / 1000.0 - (time.monotonic() - started)
    if remaining <= 0:
        _fire(signal.SIGALRM, None)
    signal.signal(signal.SIGALRM, _fire)
    signal.setitimer(signal.ITIMER_REAL, remaining)


def disarm():
    """Stop the clock before the engine writes its own answer."""
    global _state
    _state = None
    signal.setitimer(signal.ITIMER_REAL, 0)


def _fire(_signum, _frame):
    global _state
    state = _state
    if state is None:
        return
    _state = None
    blob, verdict, mode, payload, detail = state
    try:
        while blob:
            blob = blob[os.write(1, blob):]
        decisions.log(CHECK, verdict, mode, payload, detail=detail)
    finally:
        os._exit(0)
