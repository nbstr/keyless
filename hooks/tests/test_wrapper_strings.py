"""Contract: a wrapper's command string is read by every gate that reads a
shell's (#234).

`script -qc '<cmd>' /dev/null`, `su root -c '<cmd>'`, `flock F -c '<cmd>'`,
`env -S '<cmd>'`, a quoted `watch '<cmd>'` and `parallel '<cmd>' ::: x` hand
`<cmd>` to a local shell, the
way `bash -c '<cmd>'` does. KL-VAULT and KL-SWITCH read those strings through
`interpreter_payloads`; KL-FILE and KL-ENV read a shell's code through
`local_shell_payloads`, which did not know them. The cases:

* **Fires, per gate, per wrapper.** KL-FILE, KL-ENV, KL-VAULT and KL-SWITCH on
  each wrapper's string, against the plain command as the control.
* **Silent where the string reads nothing they judge**: a listing, an `echo`,
  `id`.

Every vault verb, switch verb and credential name below is spelled by
concatenation: this file is opened from sessions the live pack guards.

Runnable alone:
    python3 tests/test_wrapper_strings.py
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402
from harness import Suite, bash, drive  # noqa: E402

ENV = "." + "env"

WRAPPERS = (
    ("watch, quoted", "watch '{c}'"),
    ("script -c", "script -qc '{c}' /dev/null"),
    ("script --command", "script --command '{c}' /dev/null"),
    ("su -c", "su root -c '{c}'"),
    ("flock -c", "flock /tmp/keyless-lock -c '{c}'"),
    ("env -S", "env -S '{c}'"),
    ("a string in a string", "bash -c \"script -qc '{c}' /dev/null\""),
    ("parallel, quoted", "parallel '{c}' ::: x"),
    ("parallel with options", "parallel -j2 --tag '{c}' ::: x y"),
)


def run():
    s = Suite("wrapper-strings")
    home = tempfile.mkdtemp(prefix="keyless-wrapper-strings-home-")
    try:
        _fires(s, home)
        _silent(s)
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return s


def _fires(s, home):
    fx = harness.fixtures()
    for gate, plain, env in (("KL-FILE", "cat " + ENV, None),
                             ("KL-ENV", "env", None),
                             ("KL-VAULT", "o" + "p read op://a/b", None),
                             ("KL-SWITCH", "key" + "less disable", {"HOME": home})):
        v = drive(bash(plain, cwd=fx), env=env)
        s.check_in("control %s: the plain command" % gate, "[%s]" % gate, v.message)
        for label, shape in WRAPPERS:
            if gate == "KL-ENV" and "parallel" in label:
                # `parallel 'env' ::: x` runs `env x`, which runs a file and
                # dumps nothing.
                continue
            v = drive(bash(shape.format(c=plain), cwd=fx), env=env)
            s.check("%s: %s" % (gate, label), v.kind, "deny")
            s.check_in("%s: %s, by the gate" % (gate, label), "[%s]" % gate, v.message)


def _silent(s):
    for cmd in ("watch 'ls -la'", "script -qc 'echo hi' /dev/null", "su root -c 'id'",
                "flock /tmp/keyless-lock -c 'make'", "env -S 'echo x'",
                "watch -n1 'date'", "parallel 'gzip' ::: x.log"):
        s.check("silent: %s" % cmd, drive(bash(cmd)).kind, "silent")


if __name__ == "__main__":
    suite = run()
    harness.cleanup()
    raise SystemExit(0 if suite.report() else 1)
