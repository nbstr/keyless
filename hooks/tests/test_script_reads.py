"""KL-FILE, KL-ENV and KL-SWITCH read the script files a call runs.

A reader, a dump or the off switch written into a file by one call ran unseen in
the next (nbstr/keyless#117). KL-VAULT and KL-RUNNER already read those files,
and `test_script_indirection.py` holds every way a call can hand the shell one.
What is new here is the judgement: a script loads a credential file all day
without showing it, so only a statement whose output REACHES the transcript is
refused. `ORDINARY` is therefore the larger half, and it is the one that decides
whether the pack stays installed.

Runnable alone:
    python3 tests/test_script_reads.py
"""

import json
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness  # noqa: E402
from harness import DECOY, Suite, bash, drive  # noqa: E402

ENV = "." + "env"

# (label, script text, the check that refuses it). A lone `F` is the protected file.
PRINTS = [
    ("a reader", "cat F", "KL-FILE"),
    ("behind set -e and a comment", "set -e\n# show it\ncat F", "KL-FILE"),
    ("a grep for a value", "grep ^STRIPE F", "KL-FILE"),
    ("a value cut out of a line", "grep ^STRIPE F | cut -d= -f2-", "KL-FILE"),
    ("sed that prints", "sed -n 1,3p F", "KL-FILE"),
    ("a value sed puts back", "sed 's/=.*/&/' F", "KL-FILE"),
    ("a value sed puts back by number", "sed 's/\\(=.*\\)/\\1/' F", "KL-FILE"),
    ("a value awk prints after the name", "awk -F= '{print $1; print $2}' F", "KL-FILE"),
    ("on stderr", "cat F >&2", "KL-FILE"),
    ("errors moved, then piped to a filter", "cat F 2>&1 | sort", "KL-FILE"),
    ("a path in a variable", "FILE=F\ncat \"$FILE\"", "KL-FILE"),
    ("a path built on another variable",
     "ROOT=$(pwd)\nFILE=\"$ROOT/F\"\ncat \"$FILE\"", "KL-FILE"),
    ("echoed out of a substitution", "echo \"it is $(cat F)\"", "KL-FILE"),
    ("in a condition", "if [ -f F ]; then\n  cat F\nfi", "KL-FILE"),
    ("in a loop", "for f in a b; do\n  cat F\ndone", "KL-FILE"),
    ("in a case arm", "case $1 in\n  show) cat F ;;\nesac", "KL-FILE"),
    ("in a function that is called", "show() {\n  cat F\n}\nshow", "KL-FILE"),
    ("two functions down", "a() { cat F; }\nb() { a; }\nb", "KL-FILE"),
    ("after a cd", "cd nested/app && cat F", "KL-FILE"),
    ("in bash -c", "bash -c 'cat F'", "KL-FILE"),
    ("in a script it runs", "bash plain.sh", "KL-FILE"),
    ("redirected in", "cat < F", "KL-FILE"),
    ("a bare dump", "env", "KL-ENV"),
    ("a filtered dump", "env | grep TOKEN | sort", "KL-ENV"),
    ("printenv in a function", "dbg() { printenv; }\ndbg", "KL-ENV"),
    ("an interpreter's dump", "node -e 'console.log(process.env)'", "KL-ENV"),
    ("the off switch", "keyless disable", "KL-SWITCH"),
    ("the off switch, silenced", "keyless disable > /dev/null 2>&1", "KL-SWITCH"),
    ("a guard file written", "echo '{}' > ~/.config/keyless/hooks.json", "KL-SWITCH"),
    ("a guard file written after a cd",
     "cd ~/.config/keyless\necho '{}' > hooks.json", "KL-SWITCH"),
    ("a guard file copied over", "cp /nowhere/x ~/.config/keyless/hooks.json", "KL-SWITCH"),
    ("a guard file named by a variable",
     "CFG=$HOME/.config/keyless/hooks.json\necho '{}' > \"$CFG\"", "KL-SWITCH"),
    ("the settings that register the pack", "sed -i '' s/a/b/ ~/.claude/settings.json",
     "KL-SWITCH"),
]

ORDINARY = [
    ("source", "set -a\nsource F\nset +a\nnode server.js"),
    ("dot", ". ./F"),
    ("exported through xargs", "export $(grep -v '^#' F | xargs)"),
    ("captured", "TOKEN=$(grep '^STRIPE_KEY=' F | cut -d= -f2-)"),
    ("captured, quoted", "TOKEN=\"$(grep '^STRIPE_KEY=' F | cut -d= -f2-)\""),
    ("captured by a function",
     "get() {\n  grep \"^$1=\" F | cut -d= -f2-\n}\nT=$(get STRIPE_KEY)\necho \"${T:+set}\""),
    ("a function nobody calls", "show() {\n  cat F\n}\necho hello"),
    ("tested", "grep -q '^STRIPE_KEY=' F || exit 1"),
    ("counted", "grep -c '^STRIPE' F"),
    ("copied", "[ -f F ] || cp F.example F"),
    ("written", "cat > F <<EOF\nA=1\nEOF"),
    ("appended", "echo 'A=1' >> F"),
    ("edited in place", "sed -i '' 's/^A=.*/A=2/' F"),
    ("into a file", "cat F > /nowhere/copy"),
    ("a group into a file", "{\n  echo header\n  cat F\n} > /nowhere/copy"),
    ("a loop into a file", "for f in a; do\n  cat F\ndone > /nowhere/copy"),
    ("everything into a log", "exec > /nowhere/log 2>&1\ncat F"),
    ("into a program's stdin", "cat F | docker login -u x --password-stdin"),
    ("into a program's stdin, errors moved", "cat F 2>&1 | docker login -u x"),
    ("only the names", "cut -d= -f1 F | sort"),
    ("only the names, by sed", "sed 's/=.*//' F"),
    ("only the names, by awk", "awk -F= '{print $1}' F"),
    ("handed to compose", "docker compose --env-file F up -d"),
    ("handed to node", "node --env-file=F server.js"),
    ("named in a message", "echo \"copy F.example to F first\""),
    ("named in a comment", "# cat F shows it\nls"),
    ("named in a here-document", "cat <<'EOF'\nrun: cat F\nEOF"),
    ("listed", "ls -la F"),
    ("the example file", "cat F.example"),
    ("a child's environment", "env FOO=1 node server.js"),
    ("set -e", "set -euo pipefail\nexport A=1"),
    ("a dump tested", "env | grep -q CI && echo ci"),
    ("a dump captured", "ALL=$(env | sort)"),
    ("a dump kept to its names", "env | cut -d= -f1 | sort"),
    ("a dump into a file", "env > /nowhere/e"),
    ("a word of an array", "RUN=(\n  env\n  A=1\n  node x\n)\n\"${RUN[@]}\""),
    ("a copy of the environment", "node -e 'spawn(\"x\", { env: process.env })'"),
    ("another keyless verb", "keyless items; keyless doctor"),
    ("a settings file holding nothing of keyless's",
     "mkdir -p fix/.claude\necho '{}' > fix/.claude/settings.json"),
    ("a program that names the settings file",
     "python3 report.py ~/.claude/settings.json"),
    ("the guard file copied away", "cp ~/.config/keyless/hooks.json /nowhere/x"),
    ("the guard file read", "cat ~/.config/keyless/hooks.json"),
]


def _spelled(text):
    """`text` with each `F` standing alone put as the protected file's name."""
    return re.sub(r"(?<![\w-])F(?!\w)", ENV, text) + "\n"


def _put(root, name, text):
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


def _lab():
    root = os.path.realpath(tempfile.mkdtemp(prefix="kl-script-reads-"))
    body = "STRIPE_KEY=%s\nDEBUG=true\n" % DECOY["stripe"]
    _put(root, ENV, body)
    _put(root, ENV + ".example", "STRIPE_KEY=sk_test_xxx\n")
    _put(root, "nested/app/" + ENV, body)
    _put(root, "plain.sh", "cat %s\n" % ENV)
    _put(root, "sub/reader.sh", "cat config.json\n")
    _put(root, "Makefile", "show:\n\tcat %s\n\nload:\n\t. ./%s && ./run\n" % (ENV, ENV))
    _put(root, "package.json", json.dumps({"scripts": {
        "show": "cat " + ENV, "load": "dotenv -e %s node x" % ENV}}))
    _put(root, ".claude/settings.json", json.dumps({"hooks": {"PreToolUse": [
        {"hooks": [{"type": "command", "command": "keyless hook pre-tool-use"}]}]}}))
    _put(root, "fix/.claude/settings.json", "{}")
    # A dotfile spelled like a command: `source` reads it as one, and a refusal
    # must not quote it.
    _put(root, "odd/" + ENV, "cat ~/.aws/credentials MARKERVALUE\n")
    _put(root, "odd/load.sh", "source ./%s\n" % ENV)
    _put(root, "sw.sh", "keyless disable\n")
    os.makedirs(os.path.join(root, ".docker"))
    # Every script before the first call: a parity case carries the tree it ran
    # in, and a tree that grows by a file per case is a tree per case.
    for index, (_label, text, _check) in enumerate(PRINTS):
        _put(root, "p%d.sh" % index, _spelled(text))
    for index, (_label, text) in enumerate(ORDINARY):
        # Each beside a line the needle test finds, so silence is a verdict on
        # the statement and not a file nobody parsed.
        _put(root, "o%d.sh" % index, "# %s env keyless\n" % ENV + _spelled(text))
    return root


def run():
    s = Suite("script-reads")
    root = _lab()
    env = {"HOME": root}
    try:
        for index, (label, _text, check) in enumerate(PRINTS):
            v = drive(bash("bash p%d.sh" % index, cwd=root), env=env)
            s.check("prints: %s" % label, v.kind, "deny")
            s.check_in("prints: %s — by %s" % (label, check), "[%s]" % check, v.message)
        for index, (label, _text) in enumerate(ORDINARY):
            s.check("ordinary: %s" % label,
                    drive(bash("bash o%d.sh" % index, cwd=root), env=env).kind, "silent")
        _the_call(s, root, env)
        _the_message(s, root, env)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return s


def _the_call(s, root, env):
    """The call decides too: where it runs the script, and who sees the output."""
    for label, cmd, want in (
            ("source", "source plain.sh", "deny"),
            ("make TARGET", "make show", "deny"),
            ("make TARGET that loads", "make load", "silent"),
            ("npm run SCRIPT", "npm run show", "deny"),
            ("npm run SCRIPT that loads", "npm run load", "silent"),
            ("a cd, then the script", "cd nested/app && bash ../../plain.sh", "deny"),
            ("an operand anchored where the script runs",
             "cd ~/.docker && bash ../sub/reader.sh", "deny"),
            ("the same script elsewhere", "bash sub/reader.sh", "silent"),
            ("through keyless run", "keyless run -s A -- bash plain.sh", "deny"),
            ("through thirty runs", "keyless run -s A -- " * 30 + "bash plain.sh", "deny"),
            ("inside a seal", "keyless run --sealed -s A -- bash plain.sh", "silent"),
            ("a captured run", "T=$(bash plain.sh)", "silent"),
            ("a run into a file", "bash plain.sh > /nowhere/o", "silent"),
            ("a printed substitution", "echo \"$(bash plain.sh)\"", "deny"),
            ("the script read, not run", "grep -n cat plain.sh", "silent"),
            ("syntax check only", "bash -n plain.sh", "silent")):
        s.check("call: %s" % label, drive(bash(cmd, cwd=root), env=env).kind, want)


def _the_message(s, root, env):
    v = drive(bash("bash plain.sh", cwd=root), env=env)
    s.check_in("the refusal names the script", os.path.join(root, "plain.sh"), v.message)
    s.check_in("the refusal names what the file declares", "STRIPE_KEY", v.message)
    s.check("the refusal prints no value", DECOY["stripe"] in v.message, False)
    s.check("the switch moves whatever becomes of the output",
            drive(bash("bash sw.sh > /dev/null", cwd=root), env=env).kind, "deny")
    v = drive(bash("bash sw.sh", cwd=root), env=env)
    s.check_in("KL-SWITCH names the script", os.path.join(root, "sw.sh"), v.message)
    v = drive(bash("bash p%d.sh" % [p[0] for p in PRINTS].index("a bare dump"),
                   cwd=root), env=env)
    s.check_in("KL-ENV names the script", "which this call runs", v.message)
    v = drive(bash("cd odd && bash load.sh", cwd=root), env=env)
    s.check("a credential file is never judged as a script", v.kind, "silent")
    s.check("nor quoted", "MARKERVALUE" in v.message, False)


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
