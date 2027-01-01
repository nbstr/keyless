"""The deadline: a call the engine cannot judge in time is refused, never waved through.

Claude Code lets a tool call through when its guard outlives the entry's
`timeout`, so the engine refuses on its own clock first. These cases drive the
real entry point through `slow_engine.py`, which puts a check that sleeps ahead
of the others, so a call is slow without a slow input and no case waits for
anything near the production limit.

Four properties, each with the arm that would show it broken:

- **It fires before the limit.** A check that would sleep far past the limit is
  answered with the refusal, after the deadline and before the limit.
- **The plain path is unchanged.** A call judged inside the deadline gets the
  verdict it always got, and no `KL-DEADLINE` row.
- **A crash still fails open.** An engine that dies leaves no timer behind to
  answer for it, even when it takes longer to die than the deadline.
- **Which limit applies.** An entry without `--registered-timeout` is the old
  10-second registration, and its deadline falls before 10 seconds.
"""

import json
import os
import subprocess
import sys
import tempfile
import time

import harness
from harness import Suite, bash, fixtures

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS_ROOT = os.path.dirname(HERE)
SLOW = os.path.join(HERE, "slow_engine.py")

# The limit, in seconds, the crash cases register: far above any start-up.
CRASH_LIMIT = "30"

sys.path.insert(0, HOOKS_ROOT)
from keyless_hooks import deadline  # noqa: E402

# The limit these cases register, in seconds: its deadline is 2.4 s, and the
# 0.6 s left is the interpreter's start and the answer's write.
LIMIT = "3"


def _spawn(payload, extra_env=None, args=(LIMIT,)):
    # A state directory per call, so each reads back only its own rows.
    state = tempfile.mkdtemp(prefix="call-", dir=harness._state_dir())
    env = dict(os.environ)
    env.update({
        "KEYLESS_HOOKS_STATE": state,
        "KEYLESS_HOOKS_CONFIG": os.path.join(state, "no-such-config.json"),
        "KEYLESS_CONFIG": os.path.join(state, "no-such-keyless-config.json"),
    })
    for name in ("KEYLESS_HOOKS_DISABLE", "KEYLESS_HOOKS_OBSERVE", "KEYLESS_SOCKET",
                 "KEYLESS_HOOK_TEST_SLOW_CHECK", "KEYLESS_HOOK_TEST_CRASH"):
        env.pop(name, None)
    env.update(extra_env or {})
    argv = [sys.executable, SLOW]
    if args:
        argv += ["--registered-timeout"] + list(args)
    began = time.monotonic()
    proc = subprocess.run(argv, input=json.dumps(payload).encode(), env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    elapsed = time.monotonic() - began
    rows = []
    try:
        with open(os.path.join(state, "hook-decisions.jsonl")) as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
    except OSError:
        pass
    out = proc.stdout.decode("utf-8", "replace")
    return proc.returncode, out, rows, elapsed


def _json(out):
    try:
        return json.loads(out)
    except ValueError:
        return None


def _post(command):
    payload = bash(command)
    payload["hook_event_name"] = "PostToolUse"
    payload["tool_response"] = {"stdout": ""}
    return payload


def run():
    s = Suite("deadline")

    # ── it fires before the limit ──────────────────────────────────────────
    code, out, rows, elapsed = _spawn(bash("ls"), {"KEYLESS_HOOK_TEST_SLOW_CHECK": "30000"})
    s.check("slow pre: exit 0", code, 0)
    s.check("slow pre: the refusal, byte for byte", _json(out), {"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": deadline.MESSAGE}})
    s.check("slow pre: not before the deadline", elapsed >= 2.4, True)
    s.check("slow pre: before the limit", elapsed < float(LIMIT), True)
    s.check("slow pre: one KL-DEADLINE row with its deadline",
            [(r["check"], r["verdict"], r["mode"], r.get("detail")) for r in rows],
            [("KL-DEADLINE", "deny", "enforce", {"deadline_ms": 2400})])

    code, out, rows, _ = _spawn(_post("ls"), {"KEYLESS_HOOK_TEST_SLOW_CHECK": "30000"})
    s.check("slow post: a block", (code, _json(out)),
            (0, {"decision": "block", "reason": deadline.MESSAGE}))

    code, out, rows, _ = _spawn(bash("ls"), {"KEYLESS_HOOK_TEST_SLOW_CHECK": "30000",
                                             "KEYLESS_HOOKS_OBSERVE": "1"})
    s.check("slow observe: recorded and added as context", _json(out), {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "additionalContext": "[observe] KL-DEADLINE would block this call.\n\n"
                             + deadline.MESSAGE}})
    s.check("slow observe: the row says observe", [r["mode"] for r in rows], ["observe"])

    # ── the plain path is unchanged ────────────────────────────────────────
    code, out, rows, _ = _spawn(bash("cat .env", cwd=fixtures()),
                                {"KEYLESS_HOOK_TEST_SLOW_CHECK": "200"})
    reply = _json(out) or {}
    reason = reply.get("hookSpecificOutput", {}).get("permissionDecisionReason", "")
    s.check("in time: the check's own deny", reason.startswith("[KL-FILE]"), True)
    s.check("in time: no KL-DEADLINE row",
            [r["check"] for r in rows if r["check"] == "KL-DEADLINE"], [])
    code, out, rows, _ = _spawn(bash("ls"))
    s.check("in time: a harmless call stays silent", (code, out, rows), (0, "", []))

    # ── a crash still fails open ───────────────────────────────────────────
    # A limit far above any start-up, so the crash comes before the deadline on
    # a loaded host, and a timer left armed is made to fire by the fixture.
    code, out, rows, _ = _spawn(bash("ls"), {"KEYLESS_HOOK_TEST_CRASH": "raise"},
                                args=(CRASH_LIMIT,))
    s.check("crash: no answer, and no deadline answering for it after", (code, out), (3, ""))
    s.check("crash: no KL-DEADLINE row",
            [r["check"] for r in rows if r["check"] == "KL-DEADLINE"], [])
    code, out, _rows, _ = _spawn(bash("ls"), {"KEYLESS_HOOK_TEST_CRASH": "abort"},
                                 args=(CRASH_LIMIT,))
    s.check("abort: killed by a signal, nothing on stdout", (code < 0, out), (True, ""))

    # ── which limit applies ────────────────────────────────────────────────
    s.check("no flag: the old 10-second entry", deadline.registered_ms([]), 10000)
    s.check("no flag: refused before 10 s", deadline.deadline_ms(deadline.registered_ms([])), 8000)
    s.check("the new entry: 60 s, refused at 48 s",
            deadline.deadline_ms(deadline.registered_ms(["--registered-timeout", "60"])), 48000)
    for args, want in [(["--registered-timeout=60"], 60000),
                       (["--registered-timeout", "5", "--registered-timeout", "60"], 60000),
                       (["--registered-timeout", "0.5"], 500),
                       (["--registered-timeout", "0.001"], 1),
                       (["--registered-timeout", "86400"], 86400000),
                       (["--registered-timeout"], 10000),
                       (["--registered-timeout", "soon"], 10000),
                       (["--registered-timeout", "0"], 10000),
                       (["--registered-timeout", "0.0001"], 10000),
                       (["--registered-timeout", "-5"], 10000),
                       (["--registered-timeout", "1e3"], 10000),
                       (["--registered-timeout", "inf"], 10000),
                       (["--registered-timeout", " 60"], 10000),
                       (["--registered-timeout", "60."], 10000),
                       (["--registered-timeout", ".5"], 10000),
                       (["--registered-timeout", "86400.001"], 10000),
                       (["--registered-timeout", "1" * 400], 10000)]:
        s.check("registered %r" % (args[-1][:12],), deadline.registered_ms(args), want)

    # An unreadable value keeps the old limit end to end, and the guard with it.
    code, out, _rows, _ = _spawn(bash("ls"), {"KEYLESS_HOOK_TEST_SLOW_CHECK": "30000"},
                                 args=("1" * 400,))
    s.check("an unreadable limit still refuses, at 8 s",
            _json(out), {"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": deadline.MESSAGE}})
    return s
