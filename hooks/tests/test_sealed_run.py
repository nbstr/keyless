"""Contract: a sealed run lifts KL-VAULT and KL-RUNNER inside it, and nowhere else.

`keyless run --sealed … -- <cmd>` withholds every byte `<cmd>` writes to stdout
and stderr (`src/cmd/run/sealed.rs`), so a print verb inside one cannot print into this
transcript — the only reason the two vault gates refuse it. These arms hold the
four case classes for that lift:

* **Lifts.** The verb inline, through `sh -c`, through a script the seal runs,
  through a runner, through `cq run`, from a pipe into the seal, and under a
  nested unsealed `keyless run` whose output still lands in the seal.
* **Still refuses, everywhere a seal does not reach.** A second statement after
  `;`, `&` or `&&`, the same text run sealed and unsealed in one call (both
  orders), and a sealed run of a script the call also runs bare.
* **Is not forged by the word.** `--sealed` as the operand of `-s`, after the
  child command, before the `run` verb, in an `echo`, and with `keyless`
  shadowed by a function or an alias in the same call.
* **Does not lift while the seal has a way out.** A redirect onto a file, `tee`
  onto one, `<>`, `>&file`, a process substitution that redirects, and a script
  the seal runs that redirects — each named in the refusal, which says what to
  do instead. A redirect onto the seal's own streams, or one that belongs to
  `keyless` itself, is no way out and stays silent.

Every vault verb below is spelled by concatenation: this file is opened from
sessions the live pack guards.

Runnable alone:
    python3 tests/test_sealed_run.py
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import (CPU_CEILING_S, HookCpu, Suite, bash, drive)  # noqa: E402

OP = "o" + "p read op://vault/item/field"
RAILWAY = "rail" + "way variables"
RUNNER = "infis" + "ical run -- ./deploy.sh"
PASS = "pa" + "ss show work/github"


def run():
    s = Suite("sealed-run")
    root = tempfile.mkdtemp(prefix="keyless-sealed-")
    try:
        _lifts(s, root)
        _refuses_where_the_seal_does_not_reach(s, root)
        _is_not_forged_by_the_word(s)
        _does_not_lift_while_the_seal_has_a_way_out(s, root)
        _the_refusal_says_what_broke_the_seal(s, root)
        _the_recipe_is_in_every_refusal(s)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    _stacked(s)
    return s


def _script(root, name, body):
    path = os.path.join(root, name)
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, 0o755)
    return path


def _lifts(s, root):
    reads = _script(root, "reads.sh", OP)
    for label, cmd in (
            ("inline print verb", "keyless run --sealed -- " + OP),
            ("set a Railway variable from a keyless name",
             "keyless run --sealed -s V=DEPLOY_KEY -- sh -c '%s --service api "
             "--set \"DEPLOY_KEY=$V\"'" % RAILWAY),
            ("set a Railway variable from a pipe",
             "openssl genpkey -algorithm ed25519 | keyless run --sealed -- sh -c "
             "'%s --service api --set \"DEPLOY_KEY=$(cat)\"'" % RAILWAY),
            ("verify by exit code",
             "keyless run --sealed -- sh -c '%s --service api --kv | grep -q "
             "\"^DEPLOY_KEY=\"'" % RAILWAY),
            ("a store's runner", "keyless run --sealed -- " + RUNNER),
            ("sealed inside sh -c", "sh -c \"keyless run --sealed -- %s\"" % OP),
            ("through cq run", "cq run -- keyless run --sealed -- " + PASS),
            ("an unsealed keyless run inside the seal",
             "keyless run --sealed -- keyless run -s A -- " + OP),
            # The nested run sits in a shell string the seal runs, so its own
            # statement carries no seal: the seal is inherited from the text.
            ("an unsealed keyless run in a shell string inside the seal",
             "keyless run --sealed -- sh -c 'keyless run -s A -- %s'" % OP),
            ("a script the seal runs by path", "keyless run --sealed -- " + reads),
            ("a script the seal hands to a shell",
             "keyless run --sealed -- sh -c 'bash %s'" % reads),
            ("descriptor duplication only",
             "keyless run --sealed -- sh -c '%s 2>&1 >/dev/null >&2'" % OP),
            ("onto the seal's own streams",
             "keyless run --sealed -- sh -c '%s > /dev/stderr | tee /dev/null'" % OP),
            ("a redirect that belongs to keyless, not the child",
             "keyless run --sealed -- %s > keyless-line.txt" % OP),
            ("a redirect among keyless's own options",
             "keyless run > keyless-line.txt --sealed -- " + OP),
            ("a quoted greater-than is not a redirect",
             "keyless run --sealed -- sh -c '%s; echo \"a > b\"'" % OP),
            ("arithmetic is not a redirect",
             "keyless run --sealed -- sh -c '%s; (( 2 > 1 ))'" % OP),
            # A duplication names a descriptor, and the separator after it is
            # the shell's, never part of a file name (#162).
            (">/dev/null 2>&1 then ;",
             "keyless run --sealed -- sh -c '%s >/dev/null 2>&1; echo done'" % OP),
            ("2>&1 then &&",
             "keyless run --sealed -- sh -c '%s 2>&1&& echo done'" % OP),
            (">&2 then |", "keyless run --sealed -- sh -c '%s >&2| cat'" % OP),
            ("1>&- then ;", "keyless run --sealed -- sh -c '%s 1>&-; echo done'" % OP),
            ("&>/dev/null then ;",
             "keyless run --sealed -- sh -c '%s &>/dev/null; echo done'" % OP),
            (">/dev/null then &",
             "keyless run --sealed -- sh -c '%s >/dev/null& wait'" % OP)):
        s.check("sealed lifts: " + label, drive(bash(cmd, cwd=root)).kind, "silent")


def _refuses_where_the_seal_does_not_reach(s, root):
    reads = _script(root, "reads-too.sh", OP)
    for label, cmd in (
            ("bare, as before", OP),
            ("a runner, bare, as before", RUNNER),
            ("unsealed keyless run, as before", "keyless run -s A -- " + OP),
            ("after ;", "keyless run --sealed -- sh -c '%s'; %s" % (OP, OP)),
            ("after &", "keyless run --sealed -- %s & %s" % (OP, OP)),
            ("after &&", "keyless run --sealed -- true && " + OP),
            ("piped out of the seal into nothing, then bare",
             "keyless run --sealed -- true | " + OP),
            ("the same text sealed, then unsealed",
             "keyless run --sealed -- sh -c '%s'; sh -c '%s'" % (OP, OP)),
            ("the same text unsealed, then sealed",
             "sh -c '%s'; keyless run --sealed -- sh -c '%s'" % (OP, OP)),
            ("the same tail sealed, then under an unsealed keyless run",
             "keyless run --sealed -- %s; keyless run -s A -- %s" % (OP, OP)),
            ("a script sealed, then run bare",
             "keyless run --sealed -- sh -c 'bash %s'; sh -c 'bash %s'" % (reads, reads)),
            ("a script run bare, then sealed",
             "sh -c 'bash %s'; keyless run --sealed -- sh -c 'bash %s'" % (reads, reads))):
        s.check("sealed still refuses: " + label, drive(bash(cmd, cwd=root)).kind, "deny")


def _is_not_forged_by_the_word(s):
    for label, cmd in (
            ("the operand of -s", "keyless run -s --sealed -- " + OP),
            ("after the child command", "keyless run -s A -- %s --sealed" % OP),
            ("an argument of an unsealed child, then bare",
             "keyless run -- echo --sealed; " + OP),
            ("before the run verb", "keyless --sealed run -- " + OP),
            ("a function named keyless",
             "keyless() { sh -c \"$@\"; }; keyless run --sealed -- " + OP),
            ("a function keyless, ksh spelling",
             "function keyless { sh -c \"$@\"; }; keyless run --sealed -- " + OP),
            ("an alias named keyless",
             "alias keyless=sh; keyless run --sealed -- " + OP),
            ("another keyless verb", "keyless doctor --sealed; " + OP)):
        s.check("sealed is not forged: " + label, drive(bash(cmd)).kind, "deny")
    # The word, named rather than performed: no act, so nothing to refuse.
    for label, cmd in (
            ("a commit message", "git commit -m 'use keyless run --sealed -- %s'" % OP),
            ("an echo", "echo keyless run --sealed -- railway")):
        s.check("sealed look-alike silent: " + label, drive(bash(cmd)).kind, "silent")


def _does_not_lift_while_the_seal_has_a_way_out(s, root):
    leaks = _script(root, "leaks.sh", RAILWAY + " --kv > vars.txt")
    for label, cmd in (
            ("> file", "keyless run --sealed -- sh -c '%s > /tmp/out.txt'" % OP),
            (">> file", "keyless run --sealed -- sh -c '%s >> out.txt'" % OP),
            ("&> file", "keyless run --sealed -- sh -c '%s &>out.txt'" % OP),
            (">&file", "keyless run --sealed -- sh -c '%s >&out.txt'" % OP),
            (">| file", "keyless run --sealed -- sh -c '%s >|out.txt'" % OP),
            ("2> file", "keyless run --sealed -- sh -c '%s 2>err.txt'" % OP),
            ("2> file then ;", "keyless run --sealed -- sh -c '%s 2>out; echo done'" % OP),
            (">&file then ;", "keyless run --sealed -- sh -c '%s >&out.txt;echo done'" % OP),
            ("> file then |", "keyless run --sealed -- sh -c '%s >out.txt| cat'" % OP),
            ("a quoted target", "keyless run --sealed -- sh -c '%s > \"out file\"'" % OP),
            ("a variable target", "keyless run --sealed -- sh -c '%s > $OUT'" % OP),
            ("tee", "keyless run --sealed -- sh -c '%s | tee out.txt'" % OP),
            ("tee -a by path",
             "keyless run --sealed -- sh -c '%s | /usr/bin/tee -a out.txt'" % OP),
            ("a process substitution that redirects",
             "keyless run --sealed -- sh -c '%s > >(cat > out.txt)'" % OP),
            ("<> then >&3", "keyless run --sealed -- sh -c 'exec 3<>f; %s >&3'" % OP),
            ("a heredoc writer beside the verb",
             "keyless run --sealed -- sh -c 'cat > notes.txt <<EOF\nx\nEOF\n%s'" % OP),
            ("a script the seal runs redirects", "keyless run --sealed -- " + leaks),
            ("a clean seal beside a leaking one",
             "keyless run --sealed -- %s; keyless run --sealed -- sh -c 'echo > log.txt'"
             % OP)):
        s.check("sealed with a way out refuses: " + label,
                drive(bash(cmd, cwd=root)).kind, "deny")


def _the_refusal_says_what_broke_the_seal(s, root):
    v = drive(bash("keyless run --sealed -- sh -c '%s > out.txt'" % OP, cwd=root))
    s.check_in("broken seal: names the gate", "[KL-VAULT]", v.message)
    s.check_in("broken seal: names the target", "`out.txt`", v.message)
    s.check_in("broken seal: says why a file is a way out",
               "a file this session could read in its next call", v.message)
    s.check_in("broken seal: says what to do instead", "grep -q", v.message)
    v = drive(bash("keyless run --sealed -- sh -c '%s 2>out; echo done'" % OP, cwd=root))
    s.check_in("broken seal: the target stops at the separator", "`out`", v.message)

    leaks = os.path.join(root, "leaks.sh")
    v = drive(bash("keyless run --sealed -- " + leaks, cwd=root))
    s.check_in("broken seal in a script: names the script",
               "%s, a script the sealed command runs," % leaks, v.message)

    v = drive(bash("keyless run --sealed -- sh -c '%s > out.txt'" % RUNNER, cwd=root))
    s.check_in("broken seal: KL-RUNNER says it too", "[KL-RUNNER]", v.message)
    s.check_in("broken seal: KL-RUNNER names the target", "`out.txt`", v.message)

    v = drive(bash("alias keyless=sh; keyless run --sealed -- " + OP))
    s.check_in("shadowed keyless: says the seal is not keyless's",
               "defines a function or alias named `keyless`", v.message)

    v = drive(bash(OP))
    s.check("an unsealed refusal carries no seal note",
            "The command is inside `keyless run --sealed`" in v.message, False)


def _the_recipe_is_in_every_refusal(s):
    for label, cmd in (("KL-VAULT", OP), ("KL-RUNNER", RUNNER)):
        v = drive(bash(cmd))
        s.check_in("%s names the sealed route" % label,
                   "keyless run --sealed -s V=<NAME> -- sh -c '<the command, "
                   "reading \"$V\">'", v.message)
        s.check_in("%s names verification by exit code" % label,
                   "| grep -q <pattern>'", v.message)
        s.check_in("%s says the output is withheld, not redacted" % label,
                   "withheld from you, not redacted", v.message)



def _stacked(s):
    """`keyless run` in front of `keyless run`: one seal seals what is under it."""
    from keyless_hooks.seal import innermost_child
    for label, tail, want in (
            ("a plain stack", "keyless run -s A -- keyless run -s B -- x y", ("x y", False)),
            ("sealed at the top", "keyless run --sealed -- keyless run -- x", ("x", True)),
            ("sealed below", "keyless run -- keyless run --sealed -- x", ("x", True)),
            ("no separator", "keyless run -s A keyless run -s B x", ("x", False)),
            ("another verb", "keyless run -- keyless items", ("keyless items", False)),
            ("nothing under it", "keyless items", ("keyless items", False)),
            ("a command of another name", "keyless-x run -- y", ("keyless-x run -- y", False))):
        s.check("stack: %s" % label, innermost_child(tail, False), want)
    s.check("stack: a seal above is kept", innermost_child("keyless run -- x", True),
            ("x", True))
    with HookCpu() as cpu:
        v = drive(bash("keyless run -s A -- " * 2000 + "op read op://a/b"))
    s.check("stack: a verb under two thousand runs", v.kind, "deny")
    s.check("stack: and in time", cpu.spent < CPU_CEILING_S, True)


if __name__ == "__main__":
    suite = run()
    raise SystemExit(0 if suite.report() else 1)
