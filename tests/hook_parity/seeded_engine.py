#!/usr/bin/env python3
"""The Python engine with one deliberate difference seeded into one facet.

A control for `tests/hook_parity.rs`: the harness is pointed at this as its
second engine, and each seed must be caught on exactly the facet it touches and
nowhere else. `whitespace` is the opposite control: it changes only what the
harness promises to ignore, and must be caught nowhere.

    KEYLESS_PARITY_SEED=stdout      one character appended to the message
    KEYLESS_PARITY_SEED=rows        the last decision row this call wrote, dropped
    KEYLESS_PARITY_SEED=views       one byte appended to every view this call wrote
    KEYLESS_PARITY_SEED=exit        exit 1 where the engine exited 0
    KEYLESS_PARITY_SEED=whitespace  stdout re-serialised with other separators

Two seeds hang instead, and prove each arm that ends a hung engine as a timeout,
the wall-clock backstop and the CPU budget:

    KEYLESS_PARITY_SEED=stall  sleeps forever, spending no CPU
    KEYLESS_PARITY_SEED=spin   spins forever on the CPU budget the harness set;
                               it lowers its own soft limit to one second first,
                               so the control costs one CPU-second, not the
                               budget, and exits 3 if the harness set no budget
"""

import json
import os
import resource
import time
import subprocess
import sys

HOOK = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "hooks", "keyless_engine.py")
SEED = os.environ.get("KEYLESS_PARITY_SEED", "")
STATE = os.environ.get("KEYLESS_HOOKS_STATE", "")
LOG = os.path.join(STATE, "hook-decisions.jsonl")
VIEWS = os.path.join(STATE, "keyless-hook-views")


def _views():
    try:
        return dict((n, open(os.path.join(VIEWS, n), "rb").read())
                    for n in os.listdir(VIEWS))
    except OSError:
        return {}


def _log():
    try:
        return open(LOG, "rb").read()
    except OSError:
        return b""


def _touch_message(obj):
    hso = obj.get("hookSpecificOutput")
    for holder, key in ((hso, "permissionDecisionReason"), (hso, "additionalContext"),
                        (obj, "reason")):
        if isinstance(holder, dict) and isinstance(holder.get(key), str):
            holder[key] += "."
            return True
    return False


def _hang():
    if SEED == "stall":
        while True:
            time.sleep(3600)
    if SEED == "spin":
        soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
        if soft == resource.RLIM_INFINITY:
            return 3
        resource.setrlimit(resource.RLIMIT_CPU, (1, hard))
        while True:
            pass
    return None


def main():
    hung = _hang()
    if hung is not None:
        return hung
    env = dict(os.environ)
    env.pop("KEYLESS_PARITY_SEED", None)
    stdin = sys.stdin.buffer.read()
    log_before, views_before = _log(), _views()
    # The arguments the harness passed, `--registered-timeout` among them, go
    # through to the engine as a registered command's would.
    proc = subprocess.run([sys.executable, HOOK] + sys.argv[1:], input=stdin, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = proc.stdout
    code = proc.returncode
    if out.strip() and SEED in ("stdout", "whitespace"):
        obj = json.loads(out)
        if SEED == "stdout":
            _touch_message(obj)
            out = json.dumps(obj, ensure_ascii=False).encode()
        else:
            out = json.dumps(obj, ensure_ascii=False, indent=3,
                             separators=(" ,", " :  ")).encode()
    if SEED == "rows":
        added = _log()[len(log_before):]
        if added:
            lines = added.splitlines(True)[:-1]
            with open(LOG, "wb") as fh:
                fh.write(log_before + b"".join(lines))
    if SEED == "views":
        for name, data in _views().items():
            if views_before.get(name) != data:
                with open(os.path.join(VIEWS, name), "ab") as fh:
                    fh.write(b"#")
    if SEED == "exit" and code == 0:
        code = 1
    sys.stdout.buffer.write(out)
    sys.stderr.buffer.write(proc.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
