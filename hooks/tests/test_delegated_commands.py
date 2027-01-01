"""Contract: the command `find` runs is judged as if it were typed (#194).

`find . -exec <cmd> \\;` runs `<cmd>` on every file it matched, and the words
after `-exec`, `-execdir`, `-ok` and `-okdir` are a statement of their own
(`delegation.py`). The four case classes:

* **Fires, per gate, per shape.** Every gate that reads a statement's head —
  KL-VAULT, KL-RUNNER, KL-ENV, KL-ENVVAR, KL-FILE, KL-ASSIGN, KL-CLOBBER,
  KL-SWITCH, KL-CONFIG — refuses (KL-ENVVAR warns) the command behind each of the
  four operands, behind `{} +`, behind a second `-exec`, and inside a shell
  string `find` starts. The plain command is the control: the same gate, the same
  verdict, so a row that passes is the delegation and not a different gate.
* **Refused, never rewritten.** KL-ENV rewrites a bare `env`; behind `-exec` the
  mask would be spliced into `find`'s own expression, so it refuses there.
* **Silent where the command reads nothing.** `find` running `ls`, `grep -l`,
  `chmod`, `echo {}`, `wc`, `rm {}` and a shell string that does neither, and
  `{}` is never read as a path.
* **The splitter.** Each operand's command is a statement, ending at `\\;`,
  `';'` or `{} +`; a `+` anywhere else is an argument.

Every vault verb, switch verb and credential name below is spelled by
concatenation: this file is opened from sessions the live pack guards.

Runnable alone:
    python3 tests/test_delegated_commands.py
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness  # noqa: E402
import test_run_config  # noqa: E402
from harness import Suite, bash, drive  # noqa: E402

ENV = "." + "env"
OP_READ = "o" + "p read op://a/b"
OP_RUN = "o" + "p run -- true"
SWITCH = "key" + "less disable"
CONFIG = "key" + "less run --config wrap.json -s A -- true"
TOKEN = "GITHUB" + "_TOKEN"

# (label, shape). `{c}` is the gate's plain command.
SHAPES = (
    ("-exec ;", "find . -exec {c} \\;"),
    ("-exec {} +", "find . -exec {c} {{}} +"),
    ("-exec ';'", "find . -exec {c} ';'"),
    ("-execdir", "find . -execdir {c} \\;"),
    ("-ok", "find . -ok {c} \\;"),
    ("-okdir", "find . -okdir {c} \\;"),
    ("a second -exec", "find . -name x -exec ls {{}} \\; -exec {c} \\;"),
    ("behind a wrapper", "find . -exec sudo {c} \\;"),
    ("behind an unknown wrapper option", "find . -exec sudo --frobnicate x {c} \\;"),
    ("a wrapped find", "sudo find . -type f -exec {c} \\;"),
    ("-exec sh -c", "find . -name x -exec sh -c '{c}' \\;"),
    ("-execdir bash -c {} +", "find . -execdir bash -c '{c}' {{}} +"),
)


def run():
    s = Suite("delegated-commands")
    root = tempfile.mkdtemp(prefix="keyless-delegated-")
    lab = test_run_config._lab()
    home = tempfile.mkdtemp(prefix="keyless-delegated-home-")
    try:
        with open(os.path.join(root, ENV), "w") as fh:
            fh.write("SOME_NAME=decoy\n")
        _fires_per_gate(s, root, lab, home)
        _fd_and_parallel(s, root, lab, home)
        _refused_never_rewritten(s)
        _silent_where_nothing_is_read(s)
        _the_splitter(s)
    finally:
        for d in (root, lab, home):
            shutil.rmtree(d, ignore_errors=True)
    return s


def _gates(root, lab, home):
    fx = harness.fixtures()
    return (
        ("KL-VAULT", OP_READ, "deny", fx, None),
        ("KL-RUNNER", OP_RUN, "deny", fx, None),
        ("KL-ENVVAR", "echo $" + TOKEN, "warn", fx, None),
        ("KL-FILE", "cat " + ENV, "deny", fx, None),
        ("KL-ASSIGN", "export %s=%s" % (TOKEN, harness.DECOY["github_pat"]), "deny", fx, None),
        ("KL-CLOBBER", "rm " + ENV, "deny", root, None),
        ("KL-SWITCH", SWITCH, "deny", fx, {"HOME": home}),
        ("KL-CONFIG", CONFIG, "deny", lab,
         {"HOME": lab, "KEYLESS_CONFIG": "", "XDG_CONFIG_HOME": ""}),
    )


def _fires_per_gate(s, root, lab, home):
    for gate, plain, kind, cwd, env in _gates(root, lab, home):
        v = drive(bash(plain, cwd=cwd), env=env)
        s.check("control %s: the plain command" % gate, v.kind, kind)
        s.check_in("control %s: by the gate" % gate, "[%s]" % gate, v.message)
        for label, shape in SHAPES:
            cmd = shape.format(c=plain)
            v = drive(bash(cmd, cwd=cwd), env=env)
            s.check("%s through %s" % (gate, label), v.kind, kind)
            if gate != "KL-CLOBBER" or "sh -c" not in shape and "unknown" not in label:
                # KL-FILE refuses these first: `sh -c 'rm .env'` writes the file,
                # and the reading headed `x` names it.
                s.check_in("%s through %s: by the gate" % (gate, label),
                           "[%s]" % gate, v.message)
    # KL-ENV rewrites the plain command and refuses every delegated one.
    s.check("control KL-ENV: the plain command is rewritten",
            drive(bash("env")).kind, "rewrite")
    for label, shape in SHAPES:
        if label == "-exec {} +":
            # `env {}` runs each matched FILE as a program: no dump.
            continue
        v = drive(bash(shape.format(c="env")))
        s.check("KL-ENV through %s" % label, v.kind, "deny")
        s.check_in("KL-ENV through %s: by the gate" % label, "[KL-ENV]", v.message)


# `fd`'s exec operands and `parallel`'s command (#198). `fd` appends the match
# to a command with no `{}`, and `parallel` its argument, so `env` under either
# runs a file and dumps nothing: KL-ENV is not asked here.
OTHER_SHAPES = (
    ("fd -x", "fd -x {c}"),
    ("fd --exec", "fd .py --exec {c} \\;"),
    ("fd -X", "fd -X {c}"),
    ("fdfind --exec-batch", "fdfind --exec-batch {c}"),
    ("a wrapped fd", "sudo fd -x {c}"),
    ("parallel", "parallel {c} ::: x"),
    ("parallel with options", "parallel -j2 --tag {c} ::: x y"),
)


def _fd_and_parallel(s, root, lab, home):
    for gate, plain, kind, cwd, env in _gates(root, lab, home):
        if gate in ("KL-ENVVAR", "KL-ASSIGN"):
            # `$NAME` and an assignment word are expanded by the outer shell,
            # which none of these change.
            continue
        for label, shape in OTHER_SHAPES:
            v = drive(bash(shape.format(c=plain), cwd=cwd), env=env)
            s.check("%s through %s" % (gate, label), v.kind, kind)
    for cmd in ("bash -x script.sh", "tar -x -f a.tar", "tar -X list -cf a.tar .",
                "fd -e py", "fd -x echo {}", "fd -x wc -l", "fd -X ls -l",
                "parallel echo ::: a b", "parallel -j4 gzip ::: x.log",
                "xargs -x echo"):
        s.check("silent: %s" % cmd, drive(bash(cmd)).kind, "silent")


def _refused_never_rewritten(s):
    for cmd in ("find . -exec env \\;", "find . -exec printenv \\;",
                "find . -exec ls {} \\; -exec env \\;"):
        v = drive(bash(cmd))
        s.check("not spliced: %s" % cmd, v.kind, "deny")
        s.check("not spliced, nothing rewritten: %s" % cmd, v.updated, None)
    # A command that prints and a shell string in one `find`: each is followed.
    for cmd in ("find . -exec echo {} \\; -exec sh -c 'env' \\;",
                "find . -exec sh -c 'env' \\; -exec echo {} \\;"):
        v = drive(bash(cmd))
        s.check("followed: %s" % cmd, v.kind, "deny")
        s.check_in("followed, by the gate: %s" % cmd, "[KL-ENV]", v.message)


def _silent_where_nothing_is_read(s):
    for cmd in ("find . -exec ls {} \\;",
                "find . -name '*.py' -exec grep -l TODO {} +",
                "find . -type f -exec chmod 644 {} \\;",
                "find . -exec echo {} \\;",
                "find . -name x -exec sh -c 'echo \"$1\"' _ {} \\;",
                "find . -exec wc -l {} +",
                "find . -execdir rm {} +",
                "find . -name '*.log' -exec rm {} \\; -o -print",
                "find . -exec env FOO=1 ls {} \\;",
                "find . -okdir test -f {} \\;"):
        s.check("silent: %s" % cmd, drive(bash(cmd)).kind, "silent")


def _the_splitter(s):
    from keyless_hooks.shellview import statements
    for cmd, want in (
            ("find . -exec %s \\;" % OP_READ, ["find . -exec " + OP_READ, OP_READ]),
            ("find . -exec ls {} \\; -exec env \\;",
             ["find . -exec ls {} \\; -exec env", "ls {}", "env"]),
            ("find . -exec %s {} +" % OP_READ, ["find . -exec %s {} +" % OP_READ,
                                                OP_READ + " {}"]),
            # `+` ends the command only straight after `{}`.
            ("find . -exec env + x {} +", ["find . -exec env + x {} +", "env + x {}"]),
            # No terminator: the command runs to the end of the statement.
            ("find . -exec env", ["find . -exec env", "env"]),
            # An operand that IS the head, and an operand with nothing after it,
            # hand nothing on.
            ("-exec env", ["-exec env"]),
            ("find . -exec \\;", ["find . -exec"]),
            # A real separator still ends the statement first.
            ("find . -exec env | wc", ["find . -exec env", "env", "wc"]),
            # `fd`'s operands delegate under `fd` alone.
            ("fd -x env \\; -e py", ["fd -x env \\; -e py", "env"]),
            ("bash -x env", ["bash -x env"])):
        s.check("statements of %s" % cmd, statements(cmd), want)


if __name__ == "__main__":
    suite = run()
    harness.cleanup()
    raise SystemExit(0 if suite.report() else 1)
