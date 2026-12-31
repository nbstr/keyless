"""The registered entry under a warm launcher.

A warm launcher preloads `keyless_hook.py` into a module that is not
`__main__`, tracks the files that preload imported to know when to go cold,
and forks a `__main__` run of the same code per call. So the entry has to
import the engine at module top level, run it only under `__main__`, and read
the deadline's clock at the call. `preload_probe.py` drives that sequence in a
process of its own; this layer judges what it reports.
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


def _probe():
    work = tempfile.mkdtemp(prefix="keyless-preload-")
    deny = os.path.join(work, "deny.json")
    silent = os.path.join(work, "silent.json")
    with open(deny, "w") as fh:
        json.dump(bash("cat .env", cwd=fixtures()), fh)
    with open(silent, "w") as fh:
        json.dump(bash("ls", cwd=fixtures()), fh)
    env = dict(os.environ)
    env["KEYLESS_HOOKS_STATE"] = work
    env["KEYLESS_HOOKS_CONFIG"] = os.path.join(work, "no-such-config.json")
    env["KEYLESS_CONFIG"] = os.path.join(work, "no-such-keyless-config.json")
    for name in ("KEYLESS_HOOKS_DISABLE", "KEYLESS_HOOKS_OBSERVE", "KEYLESS_SOCKET"):
        env.pop(name, None)
    proc = subprocess.run([sys.executable, os.path.join(HERE, "preload_probe.py"),
                           ENTRY, deny, silent],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=60)
    try:
        return json.loads(proc.stdout.decode("utf-8", "replace"))
    except ValueError:
        return {"probe_failed": proc.stderr.decode("utf-8", "replace")[-400:]}


def _decision(out):
    try:
        answer = json.loads(out)
    except ValueError:
        return "silent" if not out.strip() else "malformed"
    specific = answer.get("hookSpecificOutput", {})
    return specific.get("permissionDecision") or "other"


def run():
    s = Suite("entry-preload")
    report = _probe()
    s.check("the probe ran", report.get("probe_failed"), None)
    s.check("a preload imports keyless_engine", report.get("preload_loaded"), True)
    s.check("a preload writes nothing to stdout", report.get("preload_stdout"), "")
    deny_out, deny_status = report.get("deny", ["", None])
    s.check("a forked __main__ call refuses `cat .env`", _decision(deny_out), "deny")
    s.check("the refusing call exits 0", deny_status, 0)
    silent_out, silent_status = report.get("silent", ["x", None])
    s.check("a forked __main__ call on `ls` says nothing", _decision(silent_out), "silent")
    s.check("the silent call exits 0", silent_status, 0)
    s.check("the deadline's clock is read at the call, not at the preload",
            report.get("clock_after_fork"), True)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
