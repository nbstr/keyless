"""The registered entry, `keyless_hook.py`, cold and under a warm launcher.

It is a stub that runs the `keyless` binary. A warm launcher preloads it into a
module that is not `__main__` and forks a `__main__` run of the same code per
call, so the preload must run nothing, and each call must hand the payload to
`keyless hook <event> --agent claude-code` with the registration's own words
after it, repeat the answer, and fail open when the binary fails.

The binary here is a stand-in on `PATH` that records what it was given and
answers as each case chooses, so no case depends on which `keyless` this
machine has installed.
"""

import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402
from harness import Suite, bash, fixtures  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ENTRY = os.path.join(os.path.dirname(HERE), "keyless_hook.py")
ANSWER = '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}}'


def stand_in(work, status, answer):
    """A directory holding a `keyless` that appends its argv and stdin to
    `<work>/calls.jsonl`, prints `answer` and exits `status`."""
    bin_dir = os.path.join(work, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    path = os.path.join(bin_dir, "keyless")
    with open(path, "w") as fh:
        fh.write("#!%s\nimport json, sys\n"
                 "data = sys.stdin.read()\n"
                 "with open(%r, 'a') as log:\n"
                 "    log.write(json.dumps({'argv': sys.argv[1:], 'stdin': data}) + '\\n')\n"
                 "sys.stdout.write(%r)\n"
                 "sys.exit(%d)\n"
                 % (sys.executable, os.path.join(work, "calls.jsonl"), answer, status))
    os.chmod(path, 0o755)
    return bin_dir


def _payload(work, name, payload):
    path = os.path.join(work, name)
    with open(path, "w") as fh:
        fh.write(payload if isinstance(payload, str) else json.dumps(payload))
    return path


def _run(status, answer, payloads):
    work = tempfile.mkdtemp(prefix="keyless-stub-")
    files = [_payload(work, "p%d.json" % i, p) for i, p in enumerate(payloads)]
    env = dict(os.environ)
    env["PATH"] = stand_in(work, status, answer)
    env["HOME"] = work
    proc = subprocess.run([sys.executable, os.path.join(HERE, "preload_probe.py"), ENTRY]
                          + files, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=60)
    try:
        report = json.loads(proc.stdout.decode("utf-8", "replace"))
    except ValueError:
        report = {"probe_failed": proc.stderr.decode("utf-8", "replace")[-400:]}
    calls = []
    log = os.path.join(work, "calls.jsonl")
    if os.path.exists(log):
        with open(log) as fh:
            calls = [json.loads(line) for line in fh]
    return report, calls


def run():
    s = Suite("entry-stub")
    pre = bash("cat .env", cwd=fixtures())
    post = dict(pre, hook_event_name="PostToolUse")

    report, calls = _run(0, ANSWER, [pre, post, "not json"])
    s.check("the probe ran", report.get("probe_failed"), None)
    s.check("a preload writes nothing to stdout", report.get("preload_stdout"), "")
    s.check("the binary ran once per call and never for the preload", len(calls), 3)
    outs = report.get("calls", [])
    s.check("a call repeats the binary's answer", [o for o, _ in outs], [ANSWER] * 3)
    s.check("every call exits 0", [c for _, c in outs], [0, 0, 0])
    argvs = [c["argv"] for c in calls]
    tail = ["--agent", "claude-code", "--registered-timeout", "60"]
    s.check("PreToolUse goes to `hook pre-tool-use` with the registration's words",
            argvs[0] if argvs else None, ["hook", "pre-tool-use"] + tail)
    s.check("PostToolUse goes to `hook post-tool-use`",
            argvs[1] if len(argvs) > 1 else None, ["hook", "post-tool-use"] + tail)
    s.check("a payload that does not parse goes to `hook pre-tool-use`",
            argvs[2] if len(argvs) > 2 else None, ["hook", "pre-tool-use"] + tail)
    s.check("the payload reaches the binary byte for byte",
            calls[0]["stdin"] if calls else None, json.dumps(pre))

    report, calls = _run(3, "partial output", [pre])
    s.check("a binary that fails leaves nothing on stdout",
            report.get("calls"), [["", 0]])
    s.check("the failing binary was reached", len(calls), 1)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
