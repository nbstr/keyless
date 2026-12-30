"""A `cd` inside a command moves the directory its later operands resolve in.

`cd ~/.aws && cat credentials` is `cat ~/.aws/credentials` (nbstr/keyless#60).
`cwdwalk` answers it once for every check that resolves a path operand, so the
arms here cross checks: KL-FILE, KL-HEREDOC and KL-SWITCH. KL-CLOBBER's own arms
are in `test_clobber.py`. KL-DEST judges a write TOOL's destination, where no
command moves anything.

Both directions: a directory that was left again, a subshell's, a pipeline
stage's and one that cannot be named refuse nothing new.

Runnable alone:
    python3 tests/test_cwd_walk.py
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness  # noqa: E402
from harness import (CPU_CEILING_S, DECOY, HookCpu, Suite, bash, drive, fixtures)  # noqa: E402

from keyless_hooks.cwdwalk import Walk  # noqa: E402

FIRES = [
    "cd ~/.aws && cat credentials",
    "cd ~/.config/gh && cat hosts.yml",
    "cd ~/.aws; cat credentials",
    "cd ~/.aws\ncat credentials",
    "cd \"$HOME/.aws\" && cat credentials",
    "cd ~/.aws/sso && cat ../credentials",
    "cd ~/.aws/sso && cd .. && cat credentials",
    "pushd ~/.aws && head -3 credentials",
    "pushd ~/.aws && pushd /tmp && popd && cat credentials",
    "cd ~/.aws && cd /tmp && cd - && cat credentials",
    "( cd ~/.aws && cat credentials )",
    "if cd ~/.aws; then cat credentials; fi",
    "cd ~/.aws && echo \"$(cat credentials)\"",
    "cd ~/.aws && bash -c 'cat credentials'",
    "bash -c 'cd ~/.aws && cat credentials'",
    "D=~/.aws; cd $D && cat credentials",
    # A `cd` that fails leaves the rest running where the call started.
    "cd /nowhere-at-all; cat ~/.aws/credentials",
]

SILENT = [
    "(cd ~/.aws); cat credentials",
    "X=$(cd ~/.aws && pwd); cat credentials",
    "pushd ~/.aws && popd && cat credentials",
    "cd ~/.aws && cd - && cat credentials",
    "cd ~/.aws && cd /tmp && cat credentials",
    "cd ~/.aws | cat credentials",
    "cd ~/.aws && ls",
    "cd ~/.aws && stat credentials",
    "cd \"$SOMEWHERE\" && cat credentials",
    "cd ~/.aws && cat config",
    "cd /tmp && cat credentials",
    "echo cd ~/.aws && cat credentials",
    # `docs/config.json` is protected nowhere; `~/.docker/config.json` is.
    "cd docs && cat config.json",
]


FAR = "/".join("d%d" % i for i in range(40))


def _lab():
    """A tree of this suite's own, whole before the first call. The shared one is
    only read: a parity case is named after the tree it runs in, so a file added
    there renames the cases of every suite after this one."""
    lab = os.path.realpath(tempfile.mkdtemp(prefix="kl-cwd-walk-"))
    harness._write(os.path.join(lab, "hooks.json"),
                   '{"allowed_add": ["*/examples/deploy.sh"]}')
    harness._write(os.path.join(lab, "home2", ".claude", "settings.json"),
                   '{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", '
                   '"command": "keyless hook pre-tool-use"}]}]}}')
    for name in ("examples", "nested", ".aws", os.path.join(FAR, ".aws")):
        os.makedirs(os.path.join(lab, name))
    return lab


def run():
    s = Suite("cwd-walk")
    root = fixtures()
    for cmd in FIRES:
        v = drive(bash(cmd))
        s.check("follows: %r" % cmd, v.kind, "deny")
        s.check_in("KL-FILE refuses: %r" % cmd, "[KL-FILE]", v.message)
    for cmd in SILENT:
        s.check("silent: %r" % cmd, drive(bash(cmd)).kind, "silent")
    _globs_expand_where_the_shell_is(s, root)
    _the_walk(s)
    lab = _lab()
    try:
        _heredoc(s, lab)
        _switch(s, lab)
        _any_number_of_moves(s, lab)
    finally:
        shutil.rmtree(lab, ignore_errors=True)
    return s


def _globs_expand_where_the_shell_is(s, root):
    s.check("a glob expands in the directory moved to",
            drive(bash("cd regex-cwd && cat .n*")).kind, "deny")
    s.check("and no longer in the one that was left",
            drive(bash("cd nested && cat *.env")).kind, "deny")
    s.check("a glob naming nothing protected there is silent",
            drive(bash("cd %s/nested && cat .n*" % root,
                       cwd=os.path.join(root, "regex-cwd"))).kind, "silent")


def _heredoc(s, root):
    """An `allowed` entry anchored on a directory exempts a write made from it."""
    env = {"KEYLESS_HOOKS_CONFIG": os.path.join(root, "hooks.json")}
    body = "cat > deploy.sh <<'EOF'\nexport GITHUB_TOKEN=%s\nEOF" % DECOY["github_pat"]
    for label, cmd, want in (
            ("from where the call started", body, "deny"),
            ("after cd examples &&", "cd examples && " + body, "warn"),
            ("in a subshell elsewhere", "(cd examples); " + body, "deny"),
            # The `cd` can fail, and the write then lands where nothing exempts it.
            ("after cd examples;", "cd examples; " + body, "deny")):
        s.check("KL-HEREDOC %s" % label, drive(bash(cmd, cwd=root), env=env).kind, want)


def _switch(s, root):
    env = {"HOME": root}
    guard = "echo '{}' > hooks.json"
    for label, cmd, want in (
            ("after cd", "cd ~/.config/keyless && " + guard, "deny"),
            ("after pushd and a step up", "pushd ~/.config/keyless/x && cd .. && " + guard,
             "deny"),
            ("inside bash -c", "bash -c 'cd ~/.config/keyless && echo x > hooks.json'",
             "deny"),
            ("left again", "pushd ~/.config/keyless && popd && " + guard, "silent"),
            ("a subshell's directory", "(cd ~/.config/keyless); " + guard, "silent")):
        s.check("KL-SWITCH guard file %s" % label, drive(bash(cmd), env=env).kind, want)
    env = {"HOME": os.path.join(root, "home2")}
    for label, cmd, want in (
            ("after cd", "cd ~/.claude && echo '{}' > settings.json", "deny"),
            ("in a subshell elsewhere",
             "(cd ~/.claude); echo '{}' > settings.json", "silent")):
        s.check("KL-SWITCH settings file %s" % label, drive(bash(cmd), env=env).kind, want)


def _the_walk(s):
    """The directories themselves, which no verdict above can tell apart."""
    for cmd, want in (
            ("cd /a && x", [["/r"], ["/a"]]),
            ("cd /a; x", [["/r"], ["/a", "/r"]]),
            ("cd /a && x; y", [["/r"], ["/a"], ["/a", "/r"]]),
            ("cd /a && x | y; z", [["/r"], ["/a"], ["/a"], ["/a", "/r"]]),
            ("cd a && cd b && x", [["/r"], ["/r/a"], ["/r/a/b"]]),
            ("( cd /a && x ); y", [["/r"], ["/a"], ["/r"]]),
            ("cd /a & x", [["/r"], ["/r"]]),
            ("cd $A && x", [["/r"], ["/r"]]),
            ("popd && x", [["/r"], ["/r"]]),
            ("cd - && x", [["/r"], ["/r"]]),
            ("pushd +1 && x", [["/r"], ["/r"]]),
            # Two readings of one statement: the unknown option may take `x`.
            ("sudo --frobnicate x cd /a; y", [["/r"], ["/r"], ["/r"]]),
            ("cd -P /a && x", [["/r"], ["/a"]])):
        s.check("walk %r" % cmd, Walk(cmd, ["/r"]).cwds, want)


def _any_number_of_moves(s, root):
    """A long chain of moves is judged in bounded work, and the bound opens
    nothing: each `cd` that may fail doubles the directories a relative one after
    it can lead to, and a guard past its timeout lets the call through."""
    down = "".join("cd d%d; " % i for i in range(40))
    home = {"HOME": os.path.join(root, FAR)}
    start = {"HOME": root}
    for label, cmd, cwd, env, want in (
            ("every cd worked", down + "cat .aws/credentials", root, home, "deny"),
            ("and an ordinary read", down + "cat notes.txt", root, home, "silent"),
            ("every cd failed", "cd gone; " * 40 + "cat .aws/credentials", root, start, "deny"),
            ("the first cd failed, the disk knows",
             "cd gone; " + down + "cat .aws/credentials", root, home, "deny"),
            ("the last cd failed, the disk knows",
             down + "cd gone; cat .aws/credentials", root, home, "deny"),
            ("joined by &&", down.replace("; ", " && ") + "cat .aws/credentials", root,
             home, "deny"),
            ("a loop of pushd and popd",
             "pushd nested; popd; " * 40 + "cat .aws/credentials", root, start, "deny"),
            ("forty pushd", down.replace("cd ", "pushd ") + "cat .aws/credentials", root,
             home, "deny"),
            ("a loop of cd -", "cd nested; cd -; " * 40 + "cat .aws/credentials", root,
             start, "deny"),
            ("a loop of cd - and an ordinary read",
             "cd nested; cd -; " * 40 + "cat notes.txt", root, start, "silent")):
        with HookCpu() as cpu:
            v = drive(bash(cmd, cwd=cwd), env=env)
        s.check("forty moves: %s" % label, v.kind, want)
        s.check("forty moves in time: %s" % label, cpu.spent < CPU_CEILING_S, True)
    s.check("a relative cd after a missing directory",
            drive(bash("cd /nowhere-at-all; cd nested; cat app/.env")).kind, "deny")
    from keyless_hooks.checks.file_read import _protected_from
    from keyless_hooks.config import Config
    shared = fixtures()
    nested = os.path.join(shared, "nested")
    s.check("the refusal reports the directory that holds the file",
            _protected_from("prod.env", [nested, shared], Config(), True)[1], shared)
    s.check("and the first one when none does",
            _protected_from("gone.env", [nested, shared], Config(), True)[1], nested)
    s.check("a relative cd from no known directory",
            Walk("cd /nowhere-at-all; cd b; x", [""]).cwds[-1][0], "/nowhere-at-all/b")
    for label, cmd in (("cd;", "cd a; "), ("cd ..;", "cd ..; "), ("pushd;", "pushd a; "),
                       ("cd - ;", "cd a; cd -; "), ("pushd; popd;", "pushd a; popd; "),
                       ("cd && x;", "cd a && x; ")):
        walk = Walk(cmd * 400 + "x", ["/r"])
        s.check("bounded: %s" % label, max(len(c) for c in walk.cwds) <= 8, True)
    chain = Walk("".join("cd %d; " % i for i in range(40)) + "x", ["/r"]).cwds[-1]
    s.check("the bound keeps where every cd worked", chain[0],
            "/r/" + "/".join(str(i) for i in range(40)))
    # Every directory exists, so the disk says the end of the chain, and only the
    # bound's own rule keeps the start.
    s.check("the bound keeps where the call started",
            Walk(down + "x", [root]).cwds[-1][-1], root)


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
