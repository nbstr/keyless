"""A command run by a program in another language is read; the program is not.

Two holes, each open to every command-shaped gate at once:

    a process API       nbstr/keyless#89: `os.system("<verb>")`, `execSync`,
                        `subprocess.run([…])`, Perl's and Ruby's `system`. The
                        verb sits inside a string, which the shell reading blanks.
    its own argv        nbstr/keyless#85: `perl -e 'exec @ARGV' <verb>`, the
                        spelling of `timeout` on a machine without one. The verb
                        reads as arguments of the interpreter.

Neither is hidden by repetition: `nested` stacks the second on itself and on the
shell's wrappers, and `padded` puts harmless commands in front of a verb, by
every route a gate reads a command through (nbstr/keyless#172). The latency layer
times both at 320, which this layer does not carry: every call it makes is
exported into `tests/hook_grammar/`.

`SILENT` is the other half and the larger risk: Python and Node one-liners are
most of what a session runs, so a string that is not a command, a call that
starts no process, and an argv that is data must each stay silent. A process
call that runs something ordinary must too.

Every vault verb below is spelled by concatenation: this file is opened from
sessions the live pack guards.

Runnable alone:
    python3 tests/test_foreign_commands.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness  # noqa: E402
from harness import Suite, bash, drive  # noqa: E402

V = "o" + "p read op://a/b"
Q = '"o' + 'p", "read", "op://a/b"'
PASS = "pa" + "ss"
RUNNER = "infis" + "ical run -- env"


def _py(body):
    return "python3 - <<'PY'\n" + body + "\nPY"


# (id, command) — a process API; each must be refused.
PROCESS = [
    ("py_system", "python3 -c \"import os; os.system('" + V + "')\""),
    ("py_system_dq_escaped", 'python3 -c "import os; os.system(\\"' + V + '\\")"'),
    ("py_heredoc_system", _py('import os\nos.system("' + V + '")')),
    ("py_heredoc_run_shell", _py('import subprocess\nsubprocess.run("' + V + '", shell=True)')),
    ("py_run_list", _py("import subprocess\nsubprocess.run([" + Q + "], check=True)")),
    ("py_list_across_lines",
     _py('import subprocess\nout = subprocess.check_output([\n    "o' + 'p", "read",\n    ref,\n])')),
    ("py_module_alias", _py("import subprocess as sp\nsp.run([" + Q + "])")),
    ("py_from_import", _py("from subprocess import run as r\nr([" + Q + "])")),
    ("py_bound_name", _py('import os\ncmd = "' + V + '"\nos.system(cmd)')),
    ("py_fstring", _py('import os\nos.popen(f"o' + 'p read {ref}").read()')),
    ("py_concatenated", _py('import os\nos.system("o' + 'p read " + ref)')),
    ("py_joined_words", _py('import os\nos.system(" ".join([' + Q + "]))")),
    ("py_shlex", _py('import shlex, subprocess\nsubprocess.run(shlex.split("' + V + '"))')),
    ("py_execvp", _py('import os\nos.execvp("o' + 'p", [' + Q + "])")),
    ("py_spawn_mode", _py('import os\nos.spawnlp(os.P_WAIT, "o' + 'p", ' + Q + ")")),
    ("py_args_option", _py("import subprocess\nsubprocess.run(args=[" + Q + "])")),
    ("py_list_then_options",
     _py('import subprocess\nsubprocess.run(["rail' + 'way", "variables"], text=True)')),
    ("py_nested_shell", _py('import subprocess\nsubprocess.run(["sh", "-c", "' + V + '"])')),
    ("py_herestring", "python3 <<< 'import os; os.system(\"" + V + "\")'"),
    ("py_piped", "echo 'import os; os.system(\"" + V + "\")' | python3"),
    ("py_piped_heredoc", "cat <<'PY' | python3\nimport os\nos.system(\"" + V + "\")\nPY"),
    ("py_inside_bash_c", "bash -c 'python3 -c \"import os; os.system(\\\"" + V + "\\\")\"'"),
    ("py_runner", _py('import os\nos.system("' + RUNNER + '")')),
    ("node_exec_sync", "node -e \"require('child_process').execSync('" + V + "')\""),
    ("node_exec_inline", "node -e \"require('node:child_process').exec('" + V + "', cb)\""),
    ("node_destructured",
     "node -e 'const {exec} = require(\"child_process\"); exec(\"" + V + "\")'"),
    ("node_module_name",
     "node -e 'const cp = require(\"child_process\"); cp.exec(\"" + V + "\")'"),
    ("node_exec_file",
     "node -e 'require(\"child_process\").execFileSync(\"o" + "p\", [\"read\", ref])'"),
    ("node_list_then_options", "node -e 'require(\"child_process\").spawnSync(\"rail" + "way\", "
     "[\"variables\"], {stdio: [\"pipe\", \"inherit\"]})'"),
    ("node_list_then_callback", "node -e 'require(\"child_process\").execFile(\"rail" + "way\", "
     "[\"variables\"], (e, out) => console.log(out))'"),
    ("node_heredoc", "node <<'JS'\nconst cp = require('child_process')\n"
     "console.log(cp.execSync(`o" + "p read ${ref}`).toString())\nJS"),
    ("deno_command",
     "deno eval 'await new Deno.Command(\"o" + "p\", {args: [\"read\", \"x\"]}).output()'"),
    ("bun_spawn", "bun -e 'Bun.spawn({cmd: [" + Q + "]})'"),
    ("bun_shell", "bun -e 'console.log(await $`" + V + "`.text())'"),
    ("perl_system", "perl -e 'system(\"" + V + "\")'"),
    ("perl_system_bare", "perl -e 'system \"" + V + "\" or die'"),
    ("perl_system_list", "perl -e 'system(" + Q + ")'"),
    ("perl_qx", "perl -e 'print qx{" + V + "}'"),
    ("perl_open_pipe", "perl <<'PL'\nopen(my $f, '-|', " + Q + ");\nprint <$f>;\nPL"),
    ("ruby_system", "ruby -e 'system(\"" + V + "\")'"),
    ("ruby_percent_x", "ruby -e 'puts %x(" + V + ")'"),
    ("ruby_open3", "ruby -e 'require \"open3\"; puts Open3.capture2e(" + Q + ")'"),
    ("php_shell_exec", "php -r 'echo shell_exec(\"" + V + "\");'"),
    ("osascript", "osascript -e 'do shell script \"" + V + "\"'"),
]

# (id, command) — a script that runs its own argv; each must be refused.
ARGV = [
    ("perl_exec", "perl -e 'exec @ARGV' " + V),
    ("perl_exec_parens", "perl -e 'exec(@ARGV)' " + V),
    ("perl_exec_block", "perl -e 'exec {$ARGV[0]} @ARGV' " + V),
    ("perl_system", "perl -e 'exit system(@ARGV) >> 8' " + V),
    ("perl_double_quoted", 'perl -e "alarm 5; exec \\@ARGV" ' + V),
    ("perl_dashdash", "perl -e 'exec @ARGV' -- " + V),
    ("perl_more_switches", "perl -we 'exec @ARGV' " + V),
    ("perl_two_scripts", "perl -e 'alarm 5;' -e 'exec @ARGV' " + V),
    ("perl_alarm_kubectl",
     "perl -e 'alarm 90; exec @ARGV' porter kubectl -- get secret db -o yaml"),
    ("perl_shift", "perl -e 'alarm shift; exec @ARGV' 90 " + V),
    ("perl_slice", "perl -e 'alarm $ARGV[0]; exec @ARGV[1..$#ARGV]' 90 " + V),
    ("perl_bound", "perl -e 'my ($t, @cmd) = @ARGV; alarm $t; exec @cmd' 90 " + V),
    ("perl_wrapped", "sudo -u x perl -e 'exec @ARGV' timeout 5 " + V),
    ("perl_env_dump", "perl -e 'alarm 5; exec @ARGV' env"),
    ("py_execvp", "python3 -c 'import os,sys; os.execvp(sys.argv[1], sys.argv[1:])' " + V),
    ("py_run", "python3 -c 'import subprocess,sys; subprocess.run(sys.argv[1:], timeout=9)' " + V),
    ("py_offset", "python3 -c 'import subprocess as s,sys; "
     "s.run(sys.argv[2:], timeout=int(sys.argv[1]))' 90 " + V),
    ("py_bound", "python3 -c 'import os,sys; a=sys.argv[1:]; os.execvp(a[0], a)' " + V),
    ("py_starred",
     "python3 -c 'import os,sys; _, t, *c = sys.argv; os.execvp(c[0], c)' 90 " + V),
    ("ruby_exec", "ruby -e 'exec(*ARGV)' " + V),
    ("ruby_timeout", "ruby -rtimeout -e 'Timeout.timeout(9) { system(*ARGV) }' " + V),
    ("node_spawn", "node -e 'require(\"child_process\").spawnSync(process.argv[1], "
     "process.argv.slice(2), {stdio: \"inherit\"})' " + V),
    ("node_destructured", "node -e 'const [, c, ...a] = process.argv; "
     "require(\"child_process\").spawnSync(c, a)' " + V),
    ("php_passthru", "php -r 'passthru(implode(\" \", array_slice($argv, 1)));' " + V),
]

# (id, command) — ordinary programs; each must stay silent.
SILENT = [
    # A string is not a command, and neither is a call spelled inside one.
    ("print_prose", "python3 -c 'print(\"" + PASS + " rate\")'"),
    ("print_verb", _py('print("run ' + V + ' yourself")')),
    ("call_in_a_string", _py("doc = \"os.system('" + V + "')\"\nprint(doc)")),
    ("call_in_a_docstring", _py('"""\nos.system(\'' + V + '\')\n"""\nimport os')),
    ("call_in_a_comment", _py("import os\n# os.system('" + V + "')\nos.getcwd()")),
    ("call_opened_in_a_comment", _py("import os\n# see os.system(\nprint('" + V + "')")),
    ("verb_beside_a_process_call",
     _py('import subprocess\nsubprocess.run(["git", "status"])\nprint("' + V + '")')),
    ("verb_as_an_argument",
     _py('import subprocess\nsubprocess.run(["git", "commit", "-m", "use ' + V + '"])')),
    ("verb_as_input", _py('import subprocess\nsubprocess.run(["wc", "-c"], input="' + V + '")')),
    ("verb_in_the_environment",
     _py('import subprocess\nsubprocess.run("make", env=dict(A="' + V + '"), cwd="/tmp")')),
    ("verb_in_a_callback", "node -e 'require(\"child_process\").exec(\"ls\", "
     "() => console.log(\"" + V + "\"))'"),
    # A name other code uses for something else.
    ("other_run", _py('import subprocess\napp.run("' + PASS + ' show x")')),
    ("other_call", _py('import subprocess\nmock.call("' + PASS + ' show x")')),
    ("regex_exec", "node -e '/a/.exec(\"" + PASS + " show x\")'"),
    ("regex_exec_beside_child_process", "node -e 'const cp = require(\"child_process\"); "
     "cp.execSync(\"ls\"); /a/.exec(\"" + PASS + " show x\")'"),
    ("spawn_without_the_module", "node -e 'spawn(\"" + PASS + " show x\")'"),
    ("php_method_exec", "php -r '$db->exec(\"" + PASS + " show x\");'"),
    ("perl_open_file", "perl -e 'open(F, \"<\", \"" + PASS + " show x\")'"),
    ("platform_system", "python3 -c 'import platform; print(platform.system())'"),
    # A process call that runs something ordinary.
    ("py_git", _py('import subprocess\nprint(subprocess.check_output(["git", "log", "-1"]))')),
    ("py_pipe", _py('import os\nos.system("ls -la | head -3 > /dev/null")')),
    ("py_listing", _py('import subprocess\nsubprocess.run(["o' + 'p", "item", "list"])')),
    ("node_build", "node -e 'require(\"child_process\").execSync(\"npm run build\", "
     "{stdio: \"inherit\"})'"),
    ("perl_system_plain", "perl -e 'system(\"ls\", \"-la\")'"),
    ("ruby_backtick", "ruby -e 'puts `git status`'"),
    # A script running its argv, on an ordinary command, and one that does not.
    ("argv_plain", "perl -e 'alarm 90; exec @ARGV' cargo test --locked"),
    ("argv_script", "perl -e 'alarm 90; exec @ARGV' bash README.md"),
    ("argv_quoted_text", "perl -e 'alarm 9; exec @ARGV' git commit -m 'use " + V + "'"),
    ("argv_is_data", "python3 -c 'import sys; print(sys.argv[1:])' " + PASS + " show x"),
    ("argv_is_an_argument", "python3 -c 'import subprocess,sys; "
     "subprocess.run([\"echo\", sys.argv[1]])' " + PASS + " show x"),
    ("argv_perl_data", "perl -e 'print join(\",\", @ARGV)' " + PASS + " fail skip"),
    ("argv_perl_system_beside", "perl -e 'system(\"date\"); print \"@ARGV\"' " + PASS + " fail"),
    ("argv_node_data", "node -e 'console.log(process.argv.slice(1))' " + PASS + " fail"),
    ("argv_of_a_script_file", "python3 report.py " + PASS + " fail"),
    # Code no scan can pair: silent, as it was.
    ("unbalanced", "python3 -c 'print(\"it'"),
    ("unterminated_call", _py("import os\nos.system(")),
]


EXEC = "perl -e 'exec @ARGV' "
PY_EXEC = "python3 -c 'import os,sys; os.execvp(sys.argv[1], sys.argv[1:])' "


def nested(verb):
    """Scripts that run their argv, stacked on each other and on other wrappers.
    Each is one command, `verb`, however deep it sits."""
    return [
        ("twice", EXEC * 2 + verb),
        ("ten deep", EXEC * 10 + verb),
        ("inside timeout and env", "env A=1 " + EXEC + "timeout 5 " + EXEC + verb),
        ("timeout inside it", EXEC + "timeout 5 timeout 5 " + verb),
        ("python inside perl", EXEC + PY_EXEC + EXEC + verb),
        ("each taking its own seconds", "perl -e 'alarm shift; exec @ARGV' 9 " * 3 + verb),
        ("around a shell string", EXEC * 3 + "sh -c '" + verb + "'"),
        ("around a process call",
         EXEC * 2 + "python3 -c \"import os; os.system('" + verb + "')\""),
        ("held in a process call's string", _py('import os\nos.system("' + EXEC * 2 + verb + '")')),
        ("fed by a pipe", "echo '" + verb + "' | " + EXEC * 2 + "sh"),
        ("keyless runs", "keyless run -s A -- " * 10 + verb),
    ]


def padded(verb, n):
    """`verb` behind `n` harmless commands reached the same way."""
    each = range(n)
    return [
        ("identical process calls",
         "python3 -c \"import os;" + "os.system('ls');" * n + "os.system('" + verb + "')\""),
        ("distinct process calls", "python3 -c \"import os;"
         + "".join("os.system('ls %d');" % i for i in each) + "os.system('" + verb + "')\""),
        ("quoted commands", "perl -e '" + "qx{ls};" * n + "qx{" + verb + "}'"),
        ("shell strings", "".join("sh -c 'ls %d';" % i for i in each) + "sh -c '" + verb + "'"),
        ("substitutions in strings",
         "".join('echo "$(ls %d)";' % i for i in each) + 'echo "$(' + verb + ')"'),
        ("alias bodies",
         "".join("alias a%d='ls %d';" % (i, i) for i in each) + "alias z='" + verb + "'"),
        ("keyless runs", "".join("keyless run -s A -- sh -c 'ls %d';" % i for i in each)
         + "keyless run -s A -- sh -c '" + verb + "'"),
        ("fed bodies",
         "".join("bash <<E\nls %d\nE\n" % i for i in each) + "bash <<E\n" + verb + "\nE"),
        ("variables", "".join("A%d=ls;" % i for i in each) + verb.replace(verb.split()[0], "X=" + verb.split()[0] + ";$X", 1)),
    ]


def _nesting_and_padding(s, home, root):
    """A harmless command in front of a verb, or around it, never hides it — and
    the same shape around `ls` is refused by nobody."""
    for n, cases in ((None, nested), (70, padded)):
        args = () if n is None else (n,)
        label = "nested" if n is None else "behind %d" % n
        for (name, cmd), (_n, plain) in zip(cases(V, *args), cases("ls -la", *args)):
            s.check("refuses: %s, %s" % (label, name),
                    drive(bash(cmd, cwd=root), env=home).kind, "deny")
            s.check("silent: %s, %s" % (label, name),
                    drive(bash(plain, cwd=root), env=home).kind, "silent")
    v = drive(bash("F='$F$F$F$F'; echo $F", cwd=root), env=home)
    s.check_in("a call that unfolds without end is refused by name",
               "unfolds into more command text", v.message)


def _nested_calls_stay_bounded():
    from keyless_hooks.call_arguments import Program
    program = Program("python", "f(" * 5000)
    for at in range(5000):
        program.call(2 * at + 1)
    return program.budget > -(1 << 21)


def _units():
    from keyless_hooks.argv_exec import command_starts
    from keyless_hooks.process_calls import shell_commands
    from keyless_hooks.shellview import (expand_local_assignments, statements,
                                         statements_before)
    from keyless_hooks.arithmetic import arithmetic_end
    from keyless_hooks.config import load
    from keyless_hooks.cwdwalk import Walk
    from keyless_hooks.dollar_quotes import quoted_text
    from keyless_hooks.programs.shellword import shell_value
    from keyless_hooks.secretpaths import _closed_brackets
    from keyless_hooks.vaultscan import _texts

    return [
        ("a string is the command line",
         lambda: shell_commands("python", "os.system('a b')"), ["a b"]),
        ("a list is its words, quoted",
         lambda: shell_commands("python", "subprocess.run(['a', 'b c', d])"),
         ["a", "a 'b c' _"]),
        ("a string beside the call is not read",
         lambda: shell_commands("python", "x = 'c d'\nos.system('a b')"), ["a b"]),
        ("argv[0] is not a word of the command",
         lambda: shell_commands("python", "os.execvp('a', ['a', 'b'])"), ["a", "a b"]),
        ("options after a list are not words",
         lambda: shell_commands("js", "child_process; spawnSync('a', ['b'], {c: ['d']})"),
         ["a", "a b"]),
        ("a program with no process call costs no scan",
         lambda: shell_commands("python", "print('a b')"), []),
        ("a language with no scan is not read",
         lambda: shell_commands("lua", "os.system('a b')"), []),
        ("calls nested in calls stay bounded", _nested_calls_stay_bounded, True),
        ("spaces and newlines between the words change nothing",
         lambda: command_starts("perl", ["-e", "'exec  \t \n ( @ARGV )'", "a", "b"]), [2]),
        ("a newline still ends the statement a name is bound in", lambda: command_starts(
            "python3", ["-c", "'x, y\n\n  a = sys.argv[1:]\nos.execvp(a[0], a)'", "a", "b"]), [2]),
        ("an unclosed bracket is spelled as the literal it is",
         lambda: [_closed_brackets(p) for p in (
             "/a[b", "/[ab]", "/[ab][c", "/[]a", "/[!]a", "/[]]a[", "/[a/b]", "/[[a]")],
         ["/a[[]b", "/[ab]", "/[ab][[]c", "/[[]]a", "/[[]!]a", "/[]]a[[]", "/[[]a/b]", "/[[a]"]),
        ("arithmetic ends at its own pair", lambda: [arithmetic_end(t, 0) for t in (
            "$((1))", "((a)(b)) x", "$((a) b)", "$((a", "((a))", "$(a)")],
         [6, 0, 0, 0, 5, 0]),
        ("the statement before a reading is the one before the whole",
         lambda: statements_before([(0, 4), (7, 30), (12, 20), (22, 30), (33, 40)]),
         [-1, 0, 0, 0, 3]),
        ("`$'…'` is decoded as the shell decodes it", lambda: [quoted_text(w) for w in (
            r"$'a\nb'", r"$'\x6f\160'", r"$'it\'s'", r"$'\q\\'", '$"a b"', "'a\\nb'", "$x", "a")],
         ["a\nb", "op", "it's", "\\q\\", "a b", "a\\nb", None, None]),
        ("a program in `$'…'` is the text it holds, and a mixed word is not", lambda: [
            shell_value(w) for w in (r"$'a\'b'", '$"a\\"b"', "$'a'b")], ["a'b", 'a"b', None]),
        ("a chain of `cd`s stops growing at the longest path the system opens",
         lambda: max(len(d) for ds in Walk("cd nowhere; " * 2000 + "ls", ["/"]).cwds
                     for d in ds) <= 4096, True),
        ("one shift, one word later",
         lambda: command_starts("perl", ["-e", "'alarm shift; exec @ARGV'", "9", "a", "b"]),
         [2, 3]),
        ("no shift, the first word",
         lambda: command_starts("perl", ["-e", "'exec @ARGV'", "a", "b"]), [2]),
        ("expanding variables writes the command once",
         lambda: expand_local_assignments("F=x; perl -e 'exec @ARGV[0..$#ARGV]' a $F"),
         "F=x\nperl -e 'exec @ARGV[0..$#ARGV]' a x"),
        ("and an unknown wrapper option's other reading once",
         lambda: expand_local_assignments("sudo --frobnicate a b $HOME"),
         "sudo --frobnicate a b $HOME"),
        ("a substitution stays whole when variables are expanded", lambda: [
            t for t, _o, _s in _texts('F=x; echo "$(ls 1)"; echo "$(ls 2)"', load("/"))],
         ['F=x; echo "$(ls 1)"; echo "$(ls 2)"', "ls 1", "ls 2"]),
        ("the command is a statement of its own",
         lambda: statements("perl -e 'exec @ARGV' a b"), ["perl -e 'exec @ARGV' a b", "a b"]),
    ]


def run():
    s = Suite("foreign-commands")
    root = harness.fixtures()
    home = {"HOME": root}
    for name, cmd in PROCESS + ARGV:
        s.check("refuses: %s" % name,
                drive(bash(cmd, cwd=root), env=home).kind in ("deny", "rewrite"), True)
    for name, cmd in SILENT:
        s.check("silent: %s" % name, drive(bash(cmd, cwd=root), env=home).kind, "silent")
    _nesting_and_padding(s, home, root)
    units = _units()
    for what, actual, expected in units:
        s.check("unit: %s" % what, actual(), expected)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
