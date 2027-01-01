"""Contract: a shell string is read as the shell runs it (#190).

Two spellings no gate read:

* **A word joined from quoted pieces.** `bash -c 'op '"read x"` runs `op read x`,
  which neither piece spells, and `'o''p read x'` is one string to a reader of
  its first and last characters, with the inner quotes still in it. The shell
  joins the pieces before it runs them (`shellview.code_words`).
* **A string run after a `cd`.** `cd sub && bash -c 'bash ../k.sh'` runs
  `../k.sh` from `sub`, and a script it names is found from there, not from
  where the call starts (`executed.command_texts_in`).

The case classes:

* **Fires, per gate, per spelling.** KL-VAULT, KL-RUNNER, KL-ENV, KL-FILE,
  KL-ASSIGN, KL-SWITCH and KL-CONFIG on the joined pieces after `-c` and after
  `eval`; the five gates that read script files on a script reached after a `cd`
  through a shell string (by `&&`, by `;`, by `source`, two strings deep, one
  string from two directories), a substitution, a `keyless run` child and a
  script that does the same, a program piped into a shell and an `eval` of a
  printed one, and for the two vault gates an alias body. The plain spelling is
  the control.
* **A program piped into a shell**: the five script-reading gates follow
  `echo 'bash k.sh' | sh`, `printf … | bash` and `eval "$(echo …)"` into the
  script; KL-FILE and KL-ENV stay silent where the shell's output is
  redirected away or sealed, and every gate where the program names no script.
* **A variable in a shell string**: KL-ENVVAR warns on `sh -c 'echo
  $NAME'` and its siblings as it does on the bare statement, and not on a name
  that is not credential-shaped.
* **Silent where the string runs nothing they judge**: joined pieces that spell a
  harmless command, and a script name the string's own directory does not hold
  (`cd sub && bash -c 'bash k.sh'`, where `k.sh` is beside `sub`, not in it).

Every vault verb, switch verb and credential name below is spelled by
concatenation: this file is opened from sessions the live pack guards.

Runnable alone:
    python3 tests/test_shell_string_spellings.py
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402
import test_run_config  # noqa: E402
from harness import Suite, bash, drive  # noqa: E402

ENV = "." + "env"
TOKEN = "GITHUB" + "_TOKEN"


def run():
    s = Suite("shell-string-spellings")
    lab = test_run_config._lab()
    home = tempfile.mkdtemp(prefix="keyless-spellings-home-")
    try:
        _joined_pieces(s, lab, home)
        _joined_pieces_silent(s)
        _after_a_cd(s, home)
        _piped_programs(s, home)
        _a_variable_in_a_shell_string(s)
    finally:
        for d in (lab, home):
            shutil.rmtree(d, ignore_errors=True)
    return s


def _pieces(head, rest):
    """The three spellings of `<head> <rest>` as quoted pieces: split at the
    space, split inside the head, and the same split handed to `eval`."""
    split = "'%s '\"%s\"" % (head, rest)
    inner = "'%s''%s %s'" % (head[:1], head[1:], rest)
    return (("-c, split at the space", "bash -c " + split),
            ("-c, split in the head", "bash -c " + inner),
            ("sh -c, a double-quoted head", "sh -c \"%s\"'%s %s'" % (head[:1], head[1:], rest)),
            ("eval, split in the head", "eval " + inner))


def _joined_pieces(s, lab, home):
    fx = harness.fixtures()
    for gate, head, rest, cwd, env in (
            ("KL-VAULT", "o" + "p", "read op://a/b", fx, None),
            ("KL-RUNNER", "o" + "p", "run -- true", fx, None),
            ("KL-FILE", "cat", ENV, fx, None),
            ("KL-ASSIGN", "export", "%s=%s" % (TOKEN, harness.DECOY["github_pat"]), fx, None),
            ("KL-SWITCH", "key" + "less", "disable", fx, {"HOME": home}),
            ("KL-CONFIG", "key" + "less", "run --config wrap.json -s A -- true", lab,
             {"HOME": lab, "KEYLESS_CONFIG": "", "XDG_CONFIG_HOME": ""})):
        v = drive(bash("bash -c '%s %s'" % (head, rest), cwd=cwd), env=env)
        s.check("control %s: one quoted string" % gate, v.kind, "deny")
        s.check_in("control %s: by the gate" % gate, "[%s]" % gate, v.message)
        for label, cmd in _pieces(head, rest):
            v = drive(bash(cmd, cwd=cwd), env=env)
            s.check("%s: %s" % (gate, label), v.kind, "deny")
            s.check_in("%s: %s, by the gate" % (gate, label), "[%s]" % gate, v.message)
    # KL-ENV: a word with no arguments, split inside itself.
    s.check("control KL-ENV: one quoted string", drive(bash("bash -c 'env'")).kind, "deny")
    for label, cmd in (("-c, split in the word", "bash -c 'e''nv'"),
                       ("-c, an empty piece after it", "bash -c 'env'\"\""),
                       ("-c, a double-quoted piece", "sh -c \"e\"'nv'"),
                       ("eval, split in the word", "eval 'e''nv'")):
        v = drive(bash(cmd))
        s.check("KL-ENV: %s" % label, v.kind, "deny")
        s.check_in("KL-ENV: %s, by the gate" % label, "[KL-ENV]", v.message)


def _joined_pieces_silent(s):
    for cmd in ("bash -c 'echo '\"hello world\"", "bash -c 'l''s -la'",
                "sh -c \"git \"'status'", "eval 'ec''ho' done",
                "bash -c 'printf %s\\n '\"$HOME\"",
                "python3 -c 'print('\"1\"')'"):
        s.check("silent: %s" % cmd, drive(bash(cmd)).kind, "silent")


def _after_a_cd(s, home):
    for gate, body, env in (("KL-VAULT", "o" + "p read op://a/b", None),
                            ("KL-RUNNER", "o" + "p run -- true", None),
                            ("KL-ENV", "env", None),
                            ("KL-FILE", "cat " + ENV, None),
                            ("KL-SWITCH", "key" + "less disable", {"HOME": home})):
        lab = tempfile.mkdtemp(prefix="keyless-spellings-cd-")
        try:
            os.makedirs(os.path.join(lab, "sub"))
            with open(os.path.join(lab, ENV), "w") as fh:
                fh.write("SOME_NAME=decoy\n")
            with open(os.path.join(lab, "k.sh"), "w") as fh:
                fh.write(body + "\n")
            with open(os.path.join(lab, "outer.sh"), "w") as fh:
                fh.write("cd sub && bash -c 'bash ../k.sh'\n")
            v = drive(bash("cd sub && bash ../k.sh", cwd=lab), env=env)
            s.check("control %s: the script after a cd, typed" % gate, v.kind, "deny")
            s.check_in("control %s: by the gate" % gate, "[%s]" % gate, v.message)
            for label, cmd in (("bash -c after &&", "cd sub && bash -c 'bash ../k.sh'"),
                               ("sh -c after ;", "cd sub; sh -c 'sh ../k.sh'"),
                               ("source in sh -c", "cd sub && sh -c 'source ../k.sh'"),
                               ("a substitution", "cd sub && echo \"$(bash ../k.sh)\""),
                               ("two strings deep",
                                "cd sub && bash -c \"sh -c 'bash ../k.sh'\""),
                               # One string, two directories: from `sub` it is
                               # the script, from where the call starts nothing.
                               ("one string run from two directories",
                                "bash -c 'bash ../k.sh'; cd sub && bash -c 'bash ../k.sh'"),
                               ("one keyless run child from two directories",
                                "keyless run -s A -- bash -c 'bash ../k.sh'; "
                                "cd sub && keyless run -s A -- bash -c 'bash ../k.sh'"),
                               ("a keyless run child", "cd sub && keyless run -s A -- bash ../k.sh"),
                               ("a program piped into sh", "cd sub && echo 'bash ../k.sh' | sh"),
                               ("eval of a printed program",
                                "cd sub && eval \"$(echo 'bash ../k.sh')\""),
                               ("an alias body, a program to run later",
                                "cd sub && alias k='bash ../k.sh'"),
                               ("a script that runs a string after a cd", "bash outer.sh")):
                # Alias bodies are read by the vault gates only.
                if "alias" in label and gate not in ("KL-VAULT", "KL-RUNNER"):
                    continue
                v = drive(bash(cmd, cwd=lab), env=env)
                s.check("%s: %s" % (gate, label), v.kind, "deny")
                s.check_in("%s: %s, by the gate" % (gate, label), "[%s]" % gate, v.message)
            # `k.sh` is beside `sub`, and `&&` runs the string only in `sub`.
            s.check("%s silent: a name the string's directory does not hold" % gate,
                    drive(bash("cd sub && bash -c 'bash k.sh'", cwd=lab), env=env).kind,
                    "silent")
        finally:
            shutil.rmtree(lab, ignore_errors=True)


def _piped_programs(s, home):
    for gate, body, env in (("KL-VAULT", "o" + "p read op://a/b", None),
                            ("KL-RUNNER", "o" + "p run -- true", None),
                            ("KL-ENV", "env", None),
                            ("KL-FILE", "cat " + ENV, None),
                            ("KL-SWITCH", "key" + "less disable", {"HOME": home})):
        lab = tempfile.mkdtemp(prefix="keyless-spellings-piped-")
        try:
            with open(os.path.join(lab, ENV), "w") as fh:
                fh.write("SOME_NAME=decoy\n")
            with open(os.path.join(lab, "k.sh"), "w") as fh:
                fh.write(body + "\n")
            for label, cmd in (("echo into sh", "echo 'bash k.sh' | sh"),
                               ("printf into bash", "printf 'bash k.sh\\n' | bash"),
                               ("eval of a printed program", "eval \"$(echo 'bash k.sh')\"")):
                v = drive(bash(cmd, cwd=lab), env=env)
                s.check("%s: %s" % (gate, label), v.kind, "deny")
                s.check_in("%s: %s, by the gate" % (gate, label), "[%s]" % gate, v.message)
            s.check("%s silent: a piped program that names no script" % gate,
                    drive(bash("echo 'ls' | sh", cwd=lab), env=env).kind, "silent")
            if gate in ("KL-ENV", "KL-FILE"):
                # These two judge what reaches the transcript.
                for label, cmd in (("the shell's output redirected away",
                                    "echo 'bash k.sh' | sh > /dev/null"),
                                   ("into a sealed run",
                                    "echo 'bash k.sh' | keyless run --sealed -- sh")):
                    s.check("%s silent: %s" % (gate, label),
                            drive(bash(cmd, cwd=lab), env=env).kind, "silent")
        finally:
            shutil.rmtree(lab, ignore_errors=True)


def _a_variable_in_a_shell_string(s):
    s.check("control KL-ENVVAR: the bare statement warns",
            drive(bash("echo $" + TOKEN)).kind, "warn")
    for label, cmd in (("sh -c, single-quoted", "sh -c 'echo $%s'" % TOKEN),
                       ("bash -c, double-quoted", "bash -c \"printf %%s \\\"$%s\\\"\"" % TOKEN),
                       ("behind xargs", "echo x | xargs sh -c 'echo $%s'" % TOKEN),
                       ("two strings deep", "bash -c \"sh -c 'echo ${%s}'\"" % TOKEN),
                       ("eval", "eval 'echo $%s'" % TOKEN)):
        v = drive(bash(cmd))
        s.check("KL-ENVVAR: %s" % label, v.kind, "warn")
        s.check_in("KL-ENVVAR: %s, by the gate" % label, "[KL-ENVVAR]", v.message)
    for cmd in ("sh -c 'echo $HOME'", "bash -c 'ls'", "sh -c 'echo \"$1\"' _ x"):
        s.check("KL-ENVVAR silent: %s" % cmd, drive(bash(cmd)).kind, "silent")


if __name__ == "__main__":
    suite = run()
    harness.cleanup()
    raise SystemExit(0 if suite.report() else 1)
