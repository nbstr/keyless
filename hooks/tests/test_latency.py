"""Latency: the number that decides whether this stays installed.

A hook sits on the critical path of every tool call. A pack that adds noticeable
delay gets uninstalled, and then it protects nothing — so the per-call cost is a
correctness property, not a nice-to-have.

Two figures are reported, and they answer different questions:

    floor     an interpreter start plus this pack's imports, with a payload that
              matches nothing. This is what a session pays on EVERY call.
    worked    a payload that fires a check, including the file read and the
              names-only rendering. This is what it pays on the rare call.

TWO baselines are measured, and the difference between them is the whole of what
this file learned the hard way:

    python3 -c pass              what a session pays. The honest user-facing
                                 number, and the one the table leads with.
    python3 -c "import json, re" what this PACK costs. `re` and `json` are the
                                 stdlib it cannot exist without, and whether the
                                 interpreter's own `site` already imported them
                                 moves the first number by 3x with no change to
                                 any code here.

Everything is measured interleaved in the SAME loop rather than A-then-B, because
machine load drifts.

The assertions read a DELTA in milliseconds, against the second baseline. They
deliberately read neither a ratio — an interpreter start sits inside both of its
terms, so a ratio reports the host and calls it a regression — nor a delta over a
bare interpreter, which charges this pack for the host's startup policy. `run`
carries the measurements behind both of those.
"""

import os
import re
import resource
import signal
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness  # noqa: E402
from harness import Suite, bash, fixtures, read  # noqa: E402

HOOK = harness.HOOK
ROUNDS = 25


def _time_once(argv, payload):
    t0 = time.perf_counter()
    subprocess.run(argv, input=payload, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, env=_env())
    return time.perf_counter() - t0


def _env():
    e = dict(os.environ)
    e["KEYLESS_HOOKS_STATE"] = harness._state_dir()
    e["KEYLESS_HOOKS_CONFIG"] = os.path.join(e["KEYLESS_HOOKS_STATE"], "absent.json")
    # Same reason as `harness.drive`: `served.py` reads keyless's own config,
    # a different file, and must not pick up this machine's real one — a live
    # daemon on the other end would turn every "worked" measurement below into
    # a socket round trip instead of the in-process cost this file exists to
    # isolate.
    e["KEYLESS_CONFIG"] = os.path.join(e["KEYLESS_HOOKS_STATE"], "absent-keyless-config.json")
    e.pop("KEYLESS_SOCKET", None)
    return e


def measure():
    import json
    root = fixtures()
    cases = {
        "baseline (python3 -c pass)": ([sys.executable, "-c", "pass"], b""),
        # The SECOND baseline, and the one the assertions read. See `run`.
        "baseline + json + re": ([sys.executable, "-c", "import json, re"], b""),
        "floor: unmatched Bash": ([sys.executable, HOOK] + harness.REGISTERED,
                                  json.dumps(bash("git status --short", cwd=root)).encode()),
        "floor: unmatched Write": ([sys.executable, HOOK] + harness.REGISTERED, json.dumps({
            "hook_event_name": "PreToolUse", "tool_name": "Write",
            "tool_input": {"file_path": "/tmp/a.ts", "content": "export const x = 1;\n" * 200},
            "cwd": root}).encode()),
        "worked: Bash deny": ([sys.executable, HOOK] + harness.REGISTERED,
                              json.dumps(bash("cat .env", cwd=root)).encode()),
        "worked: Read rewrite": ([sys.executable, HOOK] + harness.REGISTERED,
                                 json.dumps(read(os.path.join(root, ".env"))).encode()),
        "worked: 100KB Write scan": ([sys.executable, HOOK] + harness.REGISTERED, json.dumps({
            "hook_event_name": "PreToolUse", "tool_name": "Write",
            "tool_input": {"file_path": "/tmp/big.md",
                           "content": ("lorem ipsum dolor sit amet " * 3800)},
            "cwd": root}).encode()),
    }
    samples = {k: [] for k in cases}
    # Interleaved: one round of every case, ROUNDS times.
    for _ in range(ROUNDS):
        for label, (argv, payload) in cases.items():
            samples[label].append(_time_once(argv, payload))

    med = {label: statistics.median(xs) for label, xs in samples.items()}
    low = {label: min(xs) for label, xs in samples.items()}
    base = med["baseline (python3 -c pass)"]
    deps = med["baseline + json + re"]
    print("")
    print("  %-28s %9s %9s %10s %10s"
          % ("case", "median", "p90", "over base", "over deps"))
    print("  " + "-" * 72)
    for label in cases:
        xs = sorted(samples[label])
        p90 = xs[int(len(xs) * 0.9) - 1]
        m = med[label]
        if label.startswith("baseline (python3"):
            over = over_deps = ""
        elif label.startswith("baseline"):
            over = "+%.1f ms" % ((m - base) * 1000)
            over_deps = ""
        else:
            over = "+%.1f ms" % ((m - base) * 1000)
            over_deps = "+%.1f ms" % ((m - deps) * 1000)
        print("  %-28s %7.1f ms %7.1f ms %10s %10s"
              % (label, m * 1000, p90 * 1000, over, over_deps))
    print("")
    return med, low


# A macOS-shaped sample and a Linux-shaped one, in seconds, holding the PACK's
# cost fixed and moving only the interpreter start. These are the two hosts, not
# two runs: CPython starts several times faster on Linux, and that is the entire
# difference between them.
_HOSTS = {
    "macos":  {"base": 0.0159, "floor": 0.0216, "small": 0.0213, "big": 0.0487},
    # base a quarter of macOS; every pack cost above it identical to the row above.
    "linux":  {"base": 0.0040, "floor": 0.0097, "small": 0.0094, "big": 0.0368},
}


# (interpreter, bare, deps, hook) in milliseconds. Real medians from one machine,
# 31 interleaved rounds each, taken while the machine was deliberately loaded —
# the pack byte-identical in all three. The spread across these rows is the entire
# reason the assertions read a delta over `import json, re` rather than over a
# bare interpreter: 3.9's `site` imports neither, so the pack pays for both, while
# 3.13's already has them and the baseline pays instead.
_INTERPRETERS = [
    ("3.9",  30.5, 38.9, 51.7),
    ("3.13", 26.7, 27.7, 37.5),
    ("3.14", 26.0, 28.6, 35.6),
]


# What a pattern may cost on 64 KB of one repeated word, in CPU seconds. A linear
# one takes milliseconds; a cubic one is stopped at `_PATTERN_STOP_S`.
_PATTERN_LIMIT_S = 1.0
_PATTERN_STOP_S = 2.0

# Each starts a match and never ends it: a call name, a name before `=`, an
# opener, a run of spaces for adjacent `\s*` to share out.
_TRIGGERS = (
    "open |", "open ", "exec ", "exec join ", "exec {", "system(", "join,", "shift ",
    "ARGV ", "ARGV[", "@ARGV", "= ARGV", "a=", "a,", "a = ", "a.", "x", "$", "$a ", " ",
    "\t", "\n", "(", "[", "{", '"', "'", "`", "\\", "/*", "/* *", "(* *", "#", "--",
    "q{", "qx ", "%x", "%w(", "$`", "import a,", "from subprocess import a, ",
    "subprocess as ", "subprocess . ", "os . P_a , ", "args = ", "child_process')) ",
    "c = require( ", "await ", "import c from ", "Deno . ", "do shell ", "IO . ",
    "array_slice( $argv , ", "implode(',', ", "9 ", "*",
)


class _Stopped(Exception):
    pass


def _cpu(work):
    """The CPU seconds `work` takes, stopped at `_PATTERN_STOP_S`."""
    def stop(_signum, _frame):
        raise _Stopped()

    before = signal.signal(signal.SIGVTALRM, stop)
    start = time.process_time()
    signal.setitimer(signal.ITIMER_VIRTUAL, _PATTERN_STOP_S)
    try:
        work()
    except _Stopped:
        pass
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        signal.signal(signal.SIGVTALRM, before)
    return time.process_time() - start


def _patterns(module):
    for name, value in sorted(vars(module).items()):
        if isinstance(value, re.Pattern):
            yield name, value
        elif isinstance(value, dict):
            for key, rx in value.items():
                if isinstance(rx, re.Pattern):
                    yield "%s[%s]" % (name, key), rx


# Patterns only ever matched at one offset of a text already cut to one argument.
_ANCHORED = ("_NAME", "_OPTION", "_QUOTE_WORD", "_ENDS")


def _pattern_control(s):
    """Every pattern that reads another language's program is linear.

    The program is text the call chose, and a hook that times out lets the call
    through, so a pattern that backtracks is a way past every check. EVERY
    pattern of the modules is swept, read off the modules, so one added later is
    covered by being there.
    """
    from keyless_hooks import argv_exec, call_arguments, process_calls
    swept = 0
    for module in (argv_exec, call_arguments, process_calls):
        for name, rx in _patterns(module):
            swept += 1
            worst, on = 0.0, ""
            for before in ("", "exec "):
                for word in _TRIGGERS:
                    text = before + word * (65536 // len(word))
                    if module is argv_exec:
                        text = argv_exec._tidy(text)
                    if name.split("[")[0] in _ANCHORED:
                        cost = _cpu(lambda: rx.match(text))
                    else:
                        cost = _cpu(lambda: sum(1 for _ in rx.finditer(text)))
                    if cost > worst:
                        worst, on = cost, before + word
                    if cost > _PATTERN_LIMIT_S:
                        break
            s.check("control: %s.%s is linear%s" % (
                module.__name__.rsplit(".", 1)[-1], name,
                "" if worst < _PATTERN_LIMIT_S else " on %r" % on),
                worst < _PATTERN_LIMIT_S, True)
    s.check("control: the sweep found the patterns", swept > 30, True)

    names = "import subprocess;" + "".join(
        "a%d=1;subprocess.run(a%d);" % (i, i) for i in range(2000))
    s.check("control: a new name for each call costs one pass, not one each",
            _cpu(lambda: process_calls.shell_commands("python", names)) < _PATTERN_LIMIT_S, True)


def _walk_control(s):
    """The walks every command goes through are linear in it.

    Each case is a run of openers nothing closes, or a list as long as the
    command: asked again from every offset, either costs the square of its length.
    """
    from keyless_hooks.arithmetic import arithmetic_end
    from keyless_hooks.secretpaths import expansions_spanned
    from keyless_hooks.shellview import statements_before
    run, spans = "(" * 65536, [(2 * k, 2 * k + 1) for k in range(20000)]
    for name, work in (
            ("arithmetic in a run of `(`",
             lambda: [arithmetic_end(run, i) for i in range(len(run))]),
            ("a glob of a run of `[`", lambda: expansions_spanned("[" * 65536, "/")),
            ("the statement before each of many", lambda: statements_before(spans))):
        s.check("control: %s is linear" % name, _cpu(work) < _PATTERN_LIMIT_S, True)


def _host_control(s):
    """Prove the assertion shape, not just today's numbers on today's machine.

    This suite was red on Linux across every Python from 3.6 to 3.13 while the
    pack was behaving identically on both hosts, and that cannot be reproduced by
    running it here — a macOS box has no way to start CPython at Linux speed. So
    the discrimination is asserted as ARITHMETIC over two host-shaped samples in
    which the pack's own cost is held EQUAL by construction.

    Two directions, and both are needed. A control that only showed the ratio
    failing would still be green if the delta form were broken too.
    """
    for host, r in _HOSTS.items():
        s.check("control: %s pack floor cost is the same +5.7 ms" % host,
                round((r["floor"] - r["base"]) * 1000, 1), 5.7)
        s.check("control: the delta assertion passes on %s" % host,
                (r["floor"] - r["base"]) * 1000 < 25.0, True)
        s.check("control: the scan delta assertion passes on %s" % host,
                (r["big"] - r["small"]) * 1000 < 60.0, True)

    # And the shape that was replaced. Both old assertions read the SAME pack
    # cost differently on the two hosts; only one of them goes red outright, and
    # saying which is the difference between a checked fact and a story.
    mac, lin = _HOSTS["macos"], _HOSTS["linux"]

    # The scan ratio is the one that definitively fails. 2.3x becomes 3.9x on an
    # unchanged pack, against a 3.0 limit.
    s.check("control: the old scan ratio passed on macOS",
            mac["big"] < mac["small"] * 3.0, True)
    s.check("control: the old scan ratio FAILED on Linux",
            lin["big"] < lin["small"] * 3.0, False)

    # The floor ratio is MARGINAL rather than certainly red, and that is worse
    # rather than better: an identical +5.7 ms is reported as 1.4x on one host and
    # 2.4x on the other, a hair inside a 2.5 limit. Whether it goes red is decided
    # by the runner's disk and page cache, which is the definition of a flake.
    s.check("control: the old floor ratio reads 5.7 ms as under 1.5x on macOS",
            mac["floor"] / mac["base"] < 1.5, True)
    s.check("control: the same 5.7 ms reads as over 2.3x on Linux",
            lin["floor"] / lin["base"] > 2.3, True)
    s.check("control: the delta assertion reads both hosts identically",
            round((mac["floor"] - mac["base"]) * 1000, 1)
            == round((lin["floor"] - lin["base"]) * 1000, 1), True)

    # ── and why the delta is taken over the pack's DEPENDENCIES ──────────────
    #
    # Real medians, one machine, 31 interleaved rounds, three interpreters. The
    # pack is byte-identical in all three; only the interpreter changes.
    for name, bare, deps, hook in _INTERPRETERS:
        s.check("control: %s over a bare interpreter is inside a 2x spread" % name,
                6.0 < (hook - bare) < 25.0, True)
        s.check("control: %s over its deps clears the threshold" % name,
                (hook - deps) < 25.0, True)

    # The claim the second baseline rests on, asserted rather than asserted-about:
    # over a BARE interpreter the same pack reads more than twice as expensive on
    # one interpreter as on another, and over its DEPENDENCIES that spread shrinks.
    # If it ever stops shrinking, the second baseline has stopped earning its place.
    bare_spread = (max(h - b for _n, b, _d, h in _INTERPRETERS)
                   / min(h - b for _n, b, _d, h in _INTERPRETERS))
    deps_spread = (max(h - d for _n, _b, d, h in _INTERPRETERS)
                   / min(h - d for _n, _b, d, h in _INTERPRETERS))
    s.check("control: a bare baseline spreads the same pack over 2x",
            bare_spread > 2.0, True)
    s.check("control: the deps baseline narrows that spread",
            deps_spread < bare_spread, True)


class _Controls(object):
    """The half of this suite whose verdict no host can change.

    ⚠️ THIS EXISTS BECAUSE `mutate.py` DRIVES `run.py --fast`, WHICH OMITS THE
    TIMING LAYER ENTIRELY. Before it did, no mutation of this file could ever be
    caught — the whole module was skipped, so a mutation was applied, the suite
    ran without it, and the result was reported as a gate nothing tests. Measured:
    a mutation that broke the two-host control ESCAPED with the suite green.

    Two kinds of control. The first is arithmetic over recorded samples. The
    second asks whether a pattern is linear, in CPU time and with a limit hundreds
    of times what a linear one takes, so a loaded host cannot turn it red. Both run
    on every invocation including the fast one. Only the part that spends seconds
    measuring the hook is skipped.
    """

    __name__ = "test_latency_controls"

    @staticmethod
    def run():
        s = Suite("latency-controls")
        _host_control(s)
        _pattern_control(s)
        _walk_control(s)
        return s


CONTROLS = _Controls()


def run():
    s = Suite("latency")
    med, low = measure()

    # ⚠️ THREE RULES, EACH LEARNED FROM A FAILURE THIS SUITE ACTUALLY HAD.
    #
    # 1. ASSERT ON A DELTA, NEVER ON A RATIO.
    #
    # A ratio looks like the machine-independent choice and is the opposite of
    # one, because the interpreter start sits inside BOTH of its terms and is a
    # property of the operating system rather than of this pack. Linux starts
    # CPython roughly four times faster than macOS, so the SAME pack cost divided
    # by a much smaller start reads as a much larger multiple — and this suite was
    # red on Linux on every Python from 3.6 to 3.13 while the pack behaved
    # identically. `_host_control` carries that arithmetic.
    #
    # 2. TAKE THE DELTA OVER THE PACK'S DEPENDENCIES, NOT OVER A BARE INTERPRETER.
    #
    # Same machine, same pack, same payload, three interpreters: the floor is
    # +5.7 ms over `python3 -c pass` on 3.13 and +19.4 ms on 3.9. Nothing about
    # the pack changed — 3.13's `site` imports `re` and `json` at startup so the
    # BASELINE paid for them, and 3.9's does not so the pack paid instead. There
    # is no single number over `-c pass` that is both meaningful at +5.7 and quiet
    # at +19.4. `re` and `json` are stdlib this pack cannot exist without, so
    # charging them to it is charging it for the host's startup policy. The list
    # is FIXED and short: anything a regression drags in beyond those two is still
    # fully visible, which is what the `traceback → dataclasses → inspect`
    # regression was.
    #
    # 3. ASSERT ON THE MINIMUM. REPORT THE MEDIAN.
    #
    # Noise only ever ADDS time, so across 25 interleaved rounds the minimum is
    # the closest estimate of what the work really costs and the median is what a
    # user really waits. They are different questions and this file needs both.
    #
    # The old `a firing check costs under 2x the floor` read medians, and the two
    # "worked" cases are the only ones that touch the filesystem. Measured with
    # the machine deliberately saturated — 5 consecutive runs — that assertion
    # failed 4 times: the worked MEDIAN moved between 30 ms and 200 ms while the
    # floor sat at 24 ms, because I/O contention inflates a file read and a file
    # write and does not inflate an import. In the same runs the two CPU-bound
    # assertions never moved (5.6–6.4 ms against 25, 27.7–30.6 ms against 60).
    #
    # On minima, under that same saturation, the worked cases sit +1.3 ms and
    # +4.6 ms above the floor. That is the pack's own work, which is what this
    # assertion was always trying to say.
    #
    # The thresholds are set from the one regression this suite has had — a
    # module-scope `traceback` import worth +8.1 ms — with room for a slow runner.
    deps = low["baseline + json + re"]
    floor = low["floor: unmatched Bash"]

    floor_cost = (floor - deps) * 1000
    s.check("the pack's own per-call cost stays under 25 ms over its deps",
            floor_cost < 25.0, True)

    worked_cost = (low["worked: Bash deny"] - floor) * 1000
    s.check("a firing check costs under 25 ms more than a silent one",
            worked_cost < 25.0, True)

    read_cost = (low["worked: Read rewrite"] - floor) * 1000
    s.check("a Read rewrite costs under 25 ms more than a silent call",
            read_cost < 25.0, True)

    scan_cost = (low["worked: 100KB Write scan"]
                 - low["floor: unmatched Write"]) * 1000
    s.check("scanning 100KB costs under 60 ms more than 4KB",
            scan_cost < 60.0, True)

    # ⚠️ What no absolute number here can catch, said out loud rather than papered
    # over: an 8 ms creep. 8 ms of regression on 3.14 lands inside 3.9's healthy
    # band, so a threshold tight enough to see it on one interpreter is red on
    # another. Catching that needs a RECORDED baseline per interpreter and
    # operating system — committed, compared against, refreshed as a deliberate
    # act. That is a stored artefact and a policy about who may update it, not an
    # assertion, which is why it is named here instead of faked with a constant.

    print("  minima — pack %.1f ms (< 25), firing %.1f ms (< 25), "
          "read %.1f ms (< 25), scan %.1f ms (< 60)\n"
          % (floor_cost, worked_cost, read_cost, scan_cost))
    _repetition(s)
    _hostile(s)
    return s


# The harness gives a hook ten seconds, and lets the call through when it takes
# longer. This is the CPU a repeated shape may cost, well under that.
_REPEATED_LIMIT_S = 3.0


def _script_products(s):
    """Two lists the call chooses, a copy's sources and its destinations or a
    script's namings and the length of the statement naming it, cost their sum."""
    each = range(1600)
    move = "".join("cd n%d; " % i for i in range(4))
    pairs = " ".join("-t d%d a%d.sh" % (i, i) for i in each)
    for name, cmd in (
            ("a copy with a destination per source", "cp %s; bash d1/a1.sh" % pairs),
            ("the same after directories that may not exist", move + "cp %s; bash d1/a1.sh" % pairs),
            ("a string a shell runs, again and again",
             "".join("bash -c $'echo %d\\n'; " % i for i in each)
             + "echo x > reader.sh; bash reader.sh"),
            ("a chain of directories that may not exist",
             "".join("cd n%d; cp a d; bash d/a; " % i for i in each)),
            ("one statement naming a script again and again",
             "sed -n 1p " + "reader.sh " * 1600 + "; bash reader.sh"),
            ("a statement naming each script the call runs",
             "sed -n 1p " + " ".join("q%d.sh" % i for i in each) + "; "
             + "".join("bash q%d.sh; " % i for i in each))):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        kind = harness.drive(bash(cmd)).kind
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cost = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        s.check("a product of two lists refuses: " + name, kind, "deny")
        s.check("a product of two lists costs under %g s of CPU: %s" % (_REPEATED_LIMIT_S, name),
                cost < _REPEATED_LIMIT_S, True)


def _hostile(s):
    """64 KB of one unfinished word inside a one-liner, in front of a verb: the
    hook still answers in the time it is given."""
    from test_foreign_commands import V
    for head, flag, name in (("perl", "-e", "ARGV"), ("ruby", "-e", "ARGV"),
                             ("python3", "-c", "argv subprocess"),
                             ("node", "-e", "argv child_process"), ("php", "-r", "argv")):
        for word in ("open |", "exec ", "exec" + " " * 60, "a,", "(", "["):
            code = "%s exec%s %s" % (name, word * (65536 // len(word)), name)
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            harness.drive(bash("%s %s '%s' %s" % (head, flag, code, V)))
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            cost = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
            s.check("hostile: 64 KB of %r in %s costs under %g s of CPU"
                    % (word[:8], head, _HOSTILE_LIMIT_S), cost < _HOSTILE_LIMIT_S, True)


# Under the harness's ten seconds, and above what 64 KB costs the older checks.
_HOSTILE_LIMIT_S = 7.0


def _repetition(s):
    """A verb behind 320 harmless commands, or 320 levels deep, is still refused,
    and the same shape around `ls` still runs, inside the time a hook is given.

    CPU time of the child, not wall time: this asks what the work costs, and a
    loaded host changes only how long that takes.
    """
    from test_foreign_commands import EXEC, V, padded
    deep = [("scripts running their argv", EXEC * 320),
            ("the same, taking their own seconds", "perl -e 'alarm shift; exec @ARGV' 9 " * 320),
            ("keyless runs", "keyless run -s A -- " * 320), ("watch", "watch " * 320),
            ("negations", "! " * 320)]
    worst = 0.0
    _script_products(s)
    for verb, want in ((V, "deny"), ("ls -la", "silent")):
        cases = [("320 deep, " + name, stack + verb) for name, stack in deep]
        cases += [("behind 320, " + name, cmd) for name, cmd in padded(verb, 320)]
        for name, cmd in cases:
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            kind = harness.drive(bash(cmd)).kind
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            cost = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
            worst = max(worst, cost)
            s.check("repetition is %s: %s" % (want, name), kind, want)
            s.check("repetition costs under %g s of CPU: %s" % (_REPEATED_LIMIT_S, name),
                    cost < _REPEATED_LIMIT_S, True)
    print("  repetition at 320 — dearest %.2f s of CPU (< %g)\n" % (worst, _REPEATED_LIMIT_S))


if __name__ == "__main__":
    ok = CONTROLS.run().report()
    ok = run().report() and ok
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
