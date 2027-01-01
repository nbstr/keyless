"""Shapes that hid a command from every gate: heredoc openers and wrapper options.

nbstr/keyless#145. Two readings of the shell were wrong, and each made a vault
read invisible to every check at once rather than to one:

    a here-STRING read as a here-DOCUMENT
        `cat <<<"EOF"` was taken to open a body, so every line after it was
        blanked as body text. The same class covers every `<<` the shell does
        not read as an opener: quoted, commented, escaped, an arithmetic shift,
        a substitution that closed on its own line, a delimiter cut short.

    a wrapper's option VALUE read as the command
        `sudo -u x <verb>` was headed `x`. Every wrapper now carries its real
        option grammar (`keyless_hooks/wrappers.py`), and an option the grammar
        cannot decide is read BOTH ways, so every candidate head is judged.

plus one sibling found by the census: ANSI-C quoting, `$'\\''`, which the quote
walkers closed one character early.

`CENSUS` maps every wrapper in the grammar to a row that drives it, and the run
fails if one is missing — the grammar cannot grow a wrapper no row exercises.
`SILENT` holds the ordinary shapes the same code must leave alone, including the
precision rows that make the grammar's DATA observable: a wrong table entry only
adds a candidate head, which the deny rows cannot see.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness  # noqa: E402
from harness import DECOY, Suite, bash, drive  # noqa: E402

V = "op read op://a/b"

# (id, command, the shape) — each must be refused.
DENY = [
    # ── a `<<` that opens nothing ───────────────────────────────────────────
    ("herestring_dq", 'cat <<<"EOF"\n' + V, "a here-string, quoted word"),
    ("herestring_bare", "cat <<<EOF\n" + V, "a here-string, bare word"),
    ("herestring_space", "cat <<< EOF\n" + V, "a here-string, spaced"),
    ("herestring_sq", "cat <<<'EOF'\n" + V, "a here-string, single-quoted word"),
    ("herestring_in_subst", 'echo "$(cat <<<EOF\n' + V + ')"', "inside a substitution"),
    ("herestring_in_bash_c", "bash -c 'cat <<<EOF\n" + V + "'", "inside `bash -c`"),
    ("opener_single_quoted", "echo '<<EOF'\n" + V, "an opener in single quotes"),
    ("opener_double_quoted", 'echo "a <<EOF"\n' + V, "an opener in double quotes"),
    ("opener_single_quoted_word", "echo '<<EOF '\n" + V,
     "a quoted opener whose delimiter ends before the quote"),
    ("opener_double_quoted_word", 'echo "<<EOF "\n' + V,
     "the same in double quotes"),
    ("opener_in_comment", "true # <<EOF\n" + V, "an opener in a comment"),
    ("opener_arith_shift", "echo $((1<<x))\n" + V, "an arithmetic shift"),
    ("opener_arith_multiline", "echo $((1<<x\n))\n" + V,
     "an arithmetic shift whose `))` is on the next line"),
    ("opener_arith_legacy", "echo $[1<<x]\n" + V, "a `$[ ]` arithmetic shift"),
    ("opener_in_param", "echo ${x:-<<EOF}\n" + V, "a `${ }` default word"),
    ("opener_escaped", "cat \\<<EOF\n" + V, "an escaped `<`, a plain redirect"),
    ("opener_closed_subst", "echo $(cat <<EOF)\n" + V + "\nEOF",
     "a substitution closed before its line ended"),
    ("opener_backtick", "x=`cat <<EOF`\n" + V + "\nEOF",
     "the same in backticks, nbstr/keyless#156"),
    ("opener_backtick_quoted_tag", "x=`cat <<'EOF'`\n" + V + "\nEOF",
     "backticks, a quoted delimiter"),
    ("opener_backtick_in_dq", 'echo "`cat <<EOF`"\n' + V + "\nEOF",
     "backticks inside double quotes"),
    ("opener_backtick_nested", "x=`echo \\`cat <<EOF\\`\n" + V + "`",
     "a nested substitution closed by an escaped backtick"),
    ("opener_backtick_nested_later", "x=`echo \\`cat <<EOF \\`\n" + V + "`",
     "the same, the delimiter ended before it"),
    ("quoted_script_fed_to_a_shell", "bash -c 'bash <<EOF\n" + V + "\nEOF'",
     "a body a shell inside `bash -c` runs"),
    ("quoted_script_piped_to_a_shell", "ssh h 'cat <<EOF | sh\n" + V + "\nEOF'",
     "a body piped to a shell inside `ssh host`"),
    ("quoted_script_ansi_c", "bash -c $'bash <<EOF\n" + V + "\nEOF'",
     "the same script in quoting no payload is read from"),
    # nbstr/keyless#169: a shell runs a `$'…'` or `$"…"` script as it runs any other.
    ("dollar_quoted_script", "bash -c $'" + V + "'", "an ANSI-C quoted script"),
    ("dollar_quoted_newline", "bash -c $'echo hi\\n" + V + "'",
     "an escaped newline between two commands"),
    ("dollar_quoted_hex", "sh -c $'\\x6f\\x70 read op://a/b'", "a verb spelled in escapes"),
    ("dollar_quoted_locale", 'bash -c $"' + V + '"', "a locale quoted script"),
    ("dollar_quoted_eval", "eval $'" + V + "'", "eval of an ANSI-C quoted string"),
    ("dollar_quoted_dump_escaped", "bash -c $'\\x65nv'", "a dump spelled in escapes"),
    ("dollar_quoted_eval_escaped", "eval $'cat \\x2eenv'", "eval of a path spelled in escapes"),
    ("clobbering_redirect", "echo x >| /tmp/f; " + V, "a command after `>|`"),
    ("dollar_quoted_alias", "alias z=$'" + V + "'", "an alias body"),
    ("dollar_quoted_eval_file", "eval $'cat .env'", "eval, through the file check"),
    ("dollar_quoted_su", "su root -c $'" + V + "'", "a wrapper's command string"),
    ("dollar_quoted_python", "python3 -c $'import os\\nos.system(\"" + V + "\")'",
     "a program in another language"),
    ("dollar_quoted_file", "bash -c $'cat .env'", "a file read, through the same quoting"),
    ("quoted_script_ansi_c_escaped", "bash -c $'bash <<EOF\n" + V + " \\'x\\'\nEOF'",
     "a here-document in a script whose escapes change its text"),
    ("quoted_script_expands", "bash -c 'cat <<EOF\n$(" + V + ")\nEOF'",
     "a substitution a data body runs"),
    ("quoted_script_deep",
     "echo \"$(sh -c \"sh -c 'bash <<EOF\n" + V + "\nEOF'\")\"",
     "a body at the last level command texts are opened to"),
    ("quoted_script_then_verb", "bash -c 'cat <<EOF\ndata\nEOF\n" + V + "'",
     "a command below a data body"),
    # nbstr/keyless#191: `!` turns an exit code round and runs the command as before.
    ("negated", "! " + V, "a negated command"),
    ("negated_twice", "! ! " + V, "negated twice"),
    ("negated_tab", "!\t" + V, "a tab after it"),
    ("negated_continued", "! \\\n " + V, "a line continuation after it"),
    ("negated_time", "! time " + V, "a wrapper behind it"),
    ("timed_negation", "time ! " + V, "`!` after `time`"),
    ("timed_negation_option", "time -p ! " + V, "the same after an option of it"),
    ("timed_negation_twice", "! time ! ! " + V, "more than one"),
    ("negated_literal_command", "! $(echo '" + V + "')", "a literal program that is the command"),
    ("negated_eval_after_then", "if a; then ! eval \"$(echo '" + V + "')\"; fi",
     "a literal program behind `then !`"),
    ("negated_assignment", "! A=1 " + V, "an assignment prefix behind it"),
    ("negated_redirect", "! 2>/dev/null " + V, "a redirect behind it"),
    ("negated_if", "if ! " + V + "; then :; fi", "after `if`"),
    ("negated_while", "while ! " + V + "; do :; done", "after `while`"),
    ("negated_until", "until ! " + V + "; do :; done", "after `until`"),
    ("negated_then", "if true; then ! " + V + "; fi", "after `then`"),
    ("negated_else", "if false; then :; else ! " + V + "; fi", "after `else`"),
    ("negated_do", "for i in 1; do ! " + V + "; done", "after `do`"),
    ("negated_and", "true && ! " + V, "after `&&`"),
    ("negated_or", "false || ! " + V, "after `||`"),
    ("negated_list", "true; ! " + V, "after `;`"),
    ("negated_brace", "{ ! " + V + "; }", "in a group"),
    ("negated_subshell", "(! " + V + ")", "in a subshell"),
    ("negated_group", "! { " + V + "; }", "a negated group"),
    ("negated_substitution", "X=$(! " + V + ")", "in a substitution"),
    ("negated_bash_c", "bash -c '! " + V + "'", "in a string a shell runs"),
    ("negated_eval", "! eval \"$(echo '" + V + "')\"", "a literal program behind it"),
    ("negated_process_substitution", "! sh <(echo '" + V + "')", "the same, substituted"),
    ("negated_dump", "! env", "a dump"),
    ("negated_token", "! GITHUB_TOKEN=%s gh api user" % DECOY["github_pat"], "a typed token"),
    ("negated_switch", "! keyless disable", "the off switch"),
    ("negated_blind_pipe", "! 2>/dev/null cat - | sh", "a program from a pipe"),
    ("wrapped_blind_pipe", "time cat - | sh", "the same behind a wrapper"),
    ("opener_continuation", "cat <<EOF \\\n&& " + V + "\nbody\nEOF",
     "the command continued below the opener"),
    ("delimiter_whole_word", "cat <<EOF-X\nbody\nEOF-X\n" + V,
     "a delimiter longer than an identifier"),
    ("ansi_c_quote", "echo $'\\''; " + V + "; echo ''", "ANSI-C quoting, one statement line"),
    ("ansi_c_quote_lines", "echo $'\\''\n" + V + "\necho ''", "ANSI-C quoting, across lines"),
    # ── a wrapper option's value ────────────────────────────────────────────
    ("sudo_u", "sudo -u x " + V, "sudo -u USER"),
    ("sudo_attached", "sudo -ux " + V, "a value attached to its letter"),
    ("sudo_long", "sudo --user x " + V, "a long option, separate value"),
    ("sudo_long_eq", "sudo --user=x " + V, "a long option, `=` value"),
    ("sudo_h_host", "sudo -h host " + V, "`-h`: help alone, a host before a word"),
    ("sudo_unknown", "sudo --frobnicate x " + V, "an option no grammar knows"),
    ("doas_u", "doas -u x " + V, "doas -u USER"),
    ("env_u", "env -u NAME " + V, "env -u NAME"),
    ("env_C", "env -C /tmp " + V, "env -C DIR"),
    ("env_S", "env -S '" + V + "'", "env -S, a command string"),
    ("env_dump_u", "env -u NAME", "a dump with one variable unset"),
    ("env_dump_unknown", "env --frobnicate NAME", "a dump behind an unknown option"),
    ("timeout_s", "timeout -s KILL 5 " + V, "timeout -s SIGNAL"),
    ("timeout_k", "timeout -k 1 5 " + V, "timeout -k DURATION"),
    ("timeout_abbrev", "timeout --sig KILL 5 " + V, "a GNU long-option abbreviation"),
    ("timeout_malformed", "timeout " + V, "a positional that is not a duration"),
    ("timeout_file", "timeout -s KILL 5 cat .env", "the same shape before a file read"),
    ("nice_n", "nice -n 5 " + V, "nice -n N"),
    ("nice_historical", "nice -5 " + V, "nice -N"),
    ("ionice_c", "ionice -c 3 -n 7 " + V, "ionice -c CLASS -n LEVEL"),
    ("stdbuf_o", "stdbuf -o L " + V, "stdbuf -o MODE"),
    ("xargs_I", "xargs -I {} " + V, "xargs -I REPLACE"),
    ("xargs_n", "xargs -n 1 " + V, "xargs -n N"),
    ("xargs_i_optional", "xargs -i " + V, "GNU `-i`, a value only when attached"),
    ("nohup_dashdash", "nohup -- " + V, "nohup --"),
    ("time_o", "time -o /tmp/t " + V, "time -o FILE"),
    ("time_f", "time -f %e " + V, "time -f FORMAT"),
    ("command_p", "command -p " + V, "command -p"),
    ("builtin_word", "builtin " + V, "builtin"),
    ("exec_a", "exec -a x " + V, "exec -a NAME"),
    ("chroot_u", "chroot -u a / " + V, "chroot -u USER NEWROOT"),
    ("chroot_userspec", "chroot --userspec=a:b / " + V, "chroot --userspec="),
    ("su_c", "su root -c '" + V + "'", "su LOGIN -c STRING"),
    ("su_c_attached", "su -c'" + V + "' root", "su -cSTRING"),
    ("runuser_u", "runuser -u bob " + V, "runuser -u USER, no login word"),
    ("setsid_w", "setsid -w " + V, "setsid -w"),
    ("flock_w", "flock -w 5 /tmp/l " + V, "flock -w SECS FILE"),
    ("flock_c", "flock /tmp/l -c '" + V + "'", "flock FILE -c STRING"),
    ("caffeinate_t", "caffeinate -t 5 " + V, "caffeinate -t SECS"),
    ("script_c", "sudo -u x script -qc '" + V + "' /dev/null",
     "script -c STRING, behind a wrapper value"),
    ("watch_string", "watch -n 5 '" + V + "'", "watch joins its words for `sh -c`"),
    ("parallel_j", "parallel -j 2 " + V + " ::: x", "parallel -j N, its command's words"),
    ("unbuffer_p", "unbuffer -p " + V, "unbuffer -p"),
    ("find_second_exec", "find . -name .env -exec ls {} \\; -exec cat {} \\;",
     "a reader behind a SECOND `-exec`"),
    ("find_exec_wrapper_value", "find . -name .env -exec sudo -u x cat {} \\;",
     "a wrapper value inside `-exec`"),
    ("assign_wrapper_value", "sudo -u x env GITHUB_TOKEN=%s ./x.sh" % DECOY["github_pat"],
     "an assignment behind a wrapper value"),
    ("assign_quoted_after_wrapper", 'env "NPM_TOKEN=%s" npm publish' % DECOY["npm"],
     "a quoted assignment word behind a wrapper"),
]

# Every wrapper in the grammar, and the row that drives it.
CENSUS = {
    "sudo": "sudo_u", "doas": "doas_u", "env": "env_u", "timeout": "timeout_s",
    "nice": "nice_n", "ionice": "ionice_c", "stdbuf": "stdbuf_o", "xargs": "xargs_I",
    "nohup": "nohup_dashdash", "time": "time_o", "command": "command_p",
    "builtin": "builtin_word", "exec": "exec_a", "chroot": "chroot_u", "su": "su_c",
    "runuser": "runuser_u", "setsid": "setsid_w", "flock": "flock_w",
    "caffeinate": "caffeinate_t", "script": "script_c", "watch": "watch_string",
    "unbuffer": "unbuffer_p", "parallel": "parallel_j",
}

# (id, command) — ordinary shapes, each must stay silent.
SILENT = [
    ("sudo_u_plain", "sudo -u x ls"),
    ("timeout_plain", "timeout -s KILL 5 make"),
    ("env_i_plain", "env -i PATH=/bin ls"),
    ("env_i_bare", "env -i"),
    ("nice_plain", "nice -n 10 make"),
    ("watch_plain", "watch -n 2 ls"),
    ("xargs_plain", "find . -name '*.py' | xargs -n 1 wc -l"),
    ("flock_plain", "flock /tmp/l make"),
    ("su_plain", "su root -c 'make'"),
    ("commit_heredoc", "git commit -m \"$(cat <<'EOF'\nfix: " + V + " is not run here\nEOF\n)\""),
    ("heredoc_to_file", "cat > notes.md <<'EOF'\nrun " + V + " to see\nEOF"),
    ("heredoc_to_cat", "cat <<EOF\n" + V + "\nEOF"),
    ("heredoc_dash", "cat <<-EOF\n\t" + V + "\n\tEOF"),
    # nbstr/keyless#148: a body is data inside `bash -c` exactly as outside it.
    ("bash_c_data_body", "bash -c 'cat <<EOF\n" + V + "\nEOF'"),
    ("bash_c_data_body_nested", "bash -c \"bash -c 'cat <<EOF\n" + V + "\nEOF'\""),
    ("ssh_writes_a_file", "ssh h 'cat > f <<EOF\n" + V + "\nEOF'"),
    ("ssh_dq_quoted_tag", "ssh h \"cat > f <<'EOF'\n" + V + "\nEOF\""),
    # nbstr/keyless#156: a body that is still open when its line ends is a body.
    ("backtick_body", "x=`cat <<EOF\n" + V + "\nEOF\n`"),
    ("backtick_body_closed_on_the_tag", "x=`cat <<EOF\n" + V + "\nEOF`"),
    ("backtick_nested_body", "x=`echo \\`cat <<EOF\n" + V + "\nEOF\n\\``"),
    ("backtick_before_a_body", "cat <<EOF > `date +%s`.md\n" + V + "\nEOF"),
    ("dollar_quoted_plain", "bash -c $'echo hi\\nls -la'"),
    ("dollar_quoted_argument", "git commit -m $'fix: x\\n\\n" + V + " is not run'"),
    ("dollar_quoted_printf", "printf %s $'" + V + "'"),
    ("dollar_quoted_ifs", "IFS=$'\\n\\t' ls"),
    ("dollar_quoted_data_body", "bash -c $'cat <<EOF\n" + V + "\nEOF'"),
    # A `!` that negates no command: a test's, `find`'s, a glob's, a history word.
    ("bang_in_test", "[ ! -f .env ]"),
    ("bang_in_double_bracket", "[[ ! -f .env ]]"),
    ("bang_in_find", "find . ! -name .env"),
    ("bang_in_find_group", "find . -type f \\( -name a -o ! -name .env \\) -print"),
    ("bang_glob", "ls !(notes.txt)"),
    ("bang_after_env", "env ! " + V),
    ("bang_after_sudo", "sudo ! " + V),
    ("timed_plain", "time -p ls"),
    ("literal_in_assignment", "X=$(echo '" + V + "')"),
    ("literal_as_argument", "echo $(echo '" + V + "')"),
    ("bang_history", "!op read x"),
    ("bang_argument", "echo hi ! " + V),
    ("bang_quoted", "echo '! " + V + "'"),
    ("bang_arithmetic", "(( ! x )); echo $(( ! 1 ))"),
    ("bang_case", "case $x in !) ls;; esac"),
    ("negated_grep", "if ! grep -q x README.md; then ls; fi"),
    ("negated_test", "! test -f .env"),
    ("negated_metadata", "! op item list"),
    ("negated_alone", "! true; !"),
    ("herestring_plain", "grep x <<< 'hello'"),
    ("bash_c_heredoc", "bash -c 'cat <<EOF\nhello\nEOF'"),
    # Precision: each of these is refused if the grammar row behind it is wrong,
    # which the deny rows above cannot show — a wrong row only ADDS a candidate.
    ("sudo_u_value_named_like_a_verb", "sudo -u pass show x"),
    ("nice_historical_value", "nice -10 echo pass show x"),
    ("ansi_c_then_quoted_heredoc", "echo $'\\'' && cat <<'EOF'\n" + V + "\nEOF"),
]


def _units():
    from keyless_hooks.heredoc_lex import heredocs
    from keyless_hooks.shellview import head_readings, statements

    def names(cmd):
        return [r.name for r in head_readings(cmd)]

    return [
        ("a here-string opens no heredoc", lambda: heredocs('cat <<<"EOF"\nx'), []),
        ("a closed substitution's opener has no body",
         lambda: heredocs("echo $(cat <<EOF)\nx\nEOF"), []),
        ("a closed backtick's opener has no body",
         lambda: heredocs("x=`cat <<EOF`\nx\nEOF"), []),
        ("the delimiter is the whole word",
         lambda: [d.tag for d in heredocs("cat <<'E F'\nx\nE F")], ["E F"]),
        ("a negation is no part of the statement", lambda: statements(
            "! a b; ! ! c && !d; [[ x && ! -f y ]]; ! (e)"),
         ["a b", "c", "!d", "[[ x", "! -f y ]]", "e"]),
        ("the commit idiom is still a heredoc",
         lambda: [d.body for d in heredocs('git commit -m "$(cat <<\'EOF\'\nmsg\nEOF\n)"')],
         ["msg"]),
        ("a substitution's opener ends at `EOF)`",
         lambda: [d.body for d in heredocs("x=$(cat <<EOF\nhi\nEOF)\nnext")], ["hi"]),
        ("a known value is consumed", lambda: names("sudo -u x op read y"), ["op"]),
        ("an unknown option is read both ways",
         lambda: names("sudo --frobnicate x op read y"), ["x", "op"]),
        ("the other reading is a statement of its own",
         lambda: statements("sudo --frobnicate x op read y"),
         ["sudo --frobnicate x op read y", "op read y"]),
    ]


def run():
    from keyless_hooks.wrappers import GRAMMAR

    s = Suite("guard-grammar")
    root = harness.fixtures()
    home = {"HOME": root}
    rows = {}
    for name, cmd, _what in DENY:
        kind = drive(bash(cmd, cwd=root), env=home).kind
        rows[name] = cmd
        s.check("refuses: %s" % name, kind in ("deny", "rewrite"), True)
    for name, cmd in SILENT:
        s.check("silent: %s" % name, drive(bash(cmd, cwd=root), env=home).kind, "silent")

    s.check("census: every wrapper in the grammar has a row",
            sorted(GRAMMAR), sorted(CENSUS))
    for wrapper, row in sorted(CENSUS.items()):
        s.check("census: %s is driven by %s" % (wrapper, row),
                wrapper in rows.get(row, "").split(), True)

    units = _units()
    for what, actual, expected in units:
        s.check("unit: %s" % what, actual(), expected)

    expected = len(DENY) + len(SILENT) + 1 + len(CENSUS) + len(units) + 1
    ran = s.passed + len(s.failures)
    s.check("exactly %d checks ran" % expected, ran + 1, expected)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
