"""KL-FILE: an operand that is not a path, and a glob judged by WHOSE disk.

One of five modules holding this pack's false-positive floor; `_vault.py` carries
the argument for why a false positive removes every other guarantee, and the
count-check discipline all five repeat — a run that exercises nothing exits 0 and
reads as a pass, so `EXPECTED_CHECKS` is asserted against what the run actually
performed, with `tests/run.py`'s own `MIN_CHECKS` floor over it.

Three halves, and no one of them is a test without the other two. Each section's
own comment carries its evidence; what follows is only what the sections cannot
say about each other.

**Operands that are not paths**, beside FILE_TRUE_POSITIVES — the measured
operands that must stay refused — because a fix for the `.*` class that quietly
opens those has traded a credibility problem for a leak.

**A glob this shell really does expand, judged by the filesystem the head reads.**
Two lists hold the glob, the argument position and the program CONSTANT and move
only the head; FILE_REMOTE_FS_LITERAL_CONTROL is what stops the allow half
reading as "KL-FILE gave up on these heads".

**An escaped metacharacter is an argument, never a separator**, with SPLIT_CONTROL
reading the splitter directly so the silence is the CUT's doing rather than
KL-FILE having stopped looking at `find` commands.

Two of the layer's four cross-check rows are here, in FILE_FALSE_POSITIVES, filed
under the check that was BLAMED rather than the one that fired. The filing IS the
record; re-filing either would delete it.

**This module's next cut is named: the escaped-separator block.** Its unit half
already has a home — `tests/test_shell_grammar.py` owns `shellview.statements`
and `head_of` — and ESCAPED_SEPARATOR_FALSE_POSITIVES,
GENUINE_SEPARATOR_TRUE_POSITIVES and SPLIT_CONTROL are what would go. Named here
rather than deferred in silence because this module lands within a few dozen
lines of the 450-raw-line guideline on day one: the next case row is what forces
it.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import Suite, bash, drive, read

# ── KL-FILE, from the pack's own decision log ────────────────────────────────────
#
# Every command below is built from an operand the deployed pack was MEASURED
# acting on, with the suite's own synthetic `test-session` rows and the
# fail-open suite's deliberate `KL-BOOM` rows excluded. Close to a THIRD of the
# real KL-FILE denies had an operand that was not a file path at all — a false
# positive rate on the pack's largest block category, and that is how sessions
# learn to route around a gate.
#
# These are the real strings, not synthetic stand-ins, and `.*` handed to `grep`
# was most of the class on its own.
# These run in `regex-cwd`, which holds a protected dotfile and no allowed
# look-alike. In the fixture ROOT, `.*` also globs onto `.env.example` and one
# allowed form clears the candidate — so the assertion would pass without the
# rule under test ever running, and it survived its own mutation that way.
FILE_FALSE_POSITIVES_REGEX_CWD = [
    # A regex, expanded against a real directory and matching every dotfile.
    "grep -rn '.*' src/",
    "grep -E '.*' notes.txt",
    "python3 -c \"import re; re.findall('.*', s)\"",
    "sed -n 's/.*/x/p' notes.txt",
    "awk '/.*/ {print}' notes.txt",
    # A non-greedy regex. Same class, one character longer.
    "grep -oP '.*?' notes.txt",
    # ── the pattern's FRAGMENTS, not the pattern ────────────────────────────
    #
    # Every case above has `.*` as the WHOLE first positional, which the
    # string-comparison exemption could see. `candidate_operands` carves
    # fragments out of every token, so the moment the regex is longer than its
    # metacharacter blob the candidate `.*` is no longer equal to the pattern,
    # the exemption misses it, and it expands against the cwd onto `.npmrc`.
    #
    # The first of these is verbatim what a lane was refused on, and it is the
    # single most ordinary command shape an agent runs. Replayed against a body
    # of real Bash commands, this class was a large minority of every KL-FILE
    # deny — a rate no gate survives, because a `git grep` with a regex is not a
    # rare spelling an operator can be asked to avoid.
    "grep -rnE \"(if|\\?|&&|\\|\\|).*\\b(requireReview|startPaused)\\b\" src/",
    "grep -inE 'cloudflare|^.*\\bcf\\b' notes.txt",
    "sed 's/.*\\(rows=.*\\)/\\1/' notes.txt",
    # A head whose own first positional is a SUBCOMMAND. Reading position 0 here
    # yields the word `grep`, so the pattern was never exempt at all and the
    # metacharacter blob expanded onto the cwd's dotfiles.
    "git grep -nE \".*\"",
    "git grep -nE \"(if|\\?|&&|\\|\\|).*\\b(requireReview|startPaused)\\b\"",
]

FILE_FALSE_POSITIVES = [
    # A jq filter that happens to end in a protected suffix. Both halves matter:
    # the whole token contains `==` and is not a path, AND the flag-attached
    # operand split must not carve `staging.env` out of the comparison.
    "jq -r '.name==\"staging.env\"' config.json",
    "jq -r '.name==staging.env' config.json",
    # A trailing separator names a directory. `.env/` cannot open the file `.env`.
    # The spelling WITHOUT the slash is deliberately absent: distinguishing it
    # needs an `isdir` test against the payload's cwd, which answers about the
    # wrong directory after a `cd` and would hand back a real read.
    "wc -l logs/.env/",
    # A JS property access, not a file. `process.env` matched `*.env` — the
    # loosest entry in the protected list — and this operand refused one of this
    # suite's own test commands while it was being written.
    #
    # Honest scope: the two logged rows for this operand came from the test
    # battery and from the session writing this fix, not from an organic session.
    # It is a real defect in the same class, and it is not one of the organic
    # false positives counted against the deployed pack.
    "grep -rn 'process.env' src/",
    # A heredoc body is text ABOUT commands. This shape refused a real `git
    # commit` while this branch was being written: markdown back-quotes in the
    # message are read as command substitution, so the prose inside them became a
    # command with an operand. The body was blanked for ACT detection and scanned
    # raw for OPERANDS, and only making those agree fixes it.
    "git commit -F - <<'MSG'\nfix: stop reading it at boot\n\n- `grep TOKEN .env` is what broke\n- `jq -r .k ~/.cckeys.json` stays refused\nMSG",
    "node -e \"console.log(process.env.PORT)\"",
    # `console.log(process.env)` is deliberately NOT here: that one serialises
    # every value and KL-ENV refuses it correctly.
]

# A glob the shell DOES expand, under a head that runs it HERE. These run in
# `regex-cwd`, which holds `.npmrc` and `notes.txt`, so `.n*` names exactly one
# protected file and no allowed look-alike can clear the candidate.
#
# The pairing with FILE_REMOTE_FS_GLOB_PASSES below is the whole arm: the glob,
# the argument position and — for `deploy.sh` — the program are held CONSTANT,
# and only the head moves. So what is asserted is the FILESYSTEM the head runs
# on, not the shape of the glob, and a rule that keyed on the glob instead would
# red one list or the other.
#
# `shellglob.REMOTE_FS` is the withholding set and these heads are not on it. A
# whole-interpreter-list withholding silences every row here while leaving every
# row below green, which is the one wrong rule the two lists exist to separate.
FILE_TRUE_POSITIVES_REGEX_CWD = [
    # First positional: the interpreter opens the match and executes it.
    "python3 .n*",
    # `node` as well as `python3`, because these two are also on `pattern_tools`
    # and `pattern_token.pattern_token_start` is what refuses them the pattern
    # exemption. One head cannot show that clause is reached for the list.
    "node .n*",
    # `make` is NOT on `pattern_tools`, so this row holds with that clause gone —
    # the cure must not rest on it alone.
    "make .n*",
    # Not the first positional. The glob is argv to a LOCAL script, which is the
    # same read as `cat .n*` one level of indirection along.
    "bash deploy.sh .n*",
    # A QUOTED glob, left alone by this shell and expanded by `find`, handed to a
    # local interpreter by `-exec`. `keeps_glob` answers True on `own_head`, so a
    # rule reading only unquoted words would miss it.
    "find . -name '.n*' -exec python3 {} +",
]

# The same expansion, withheld — because the head runs on a filesystem this cwd
# does not describe. `ssh host deploy.sh .n*` runs the REMOTE `deploy.sh`,
# `docker run … cat .n*` the container's `cat`, and `kubectl cp` reads the pod's
# own path. This shell really does expand `.n*`, and what it produces is a NAME
# sent elsewhere rather than a file opened here.
#
# `docker` and `kubectl` are both named: the rule is a property of the
# `REMOTE_FS` list, and a change that special-cases `ssh` and forgets one of the
# other two leaves a row passing on its own.
#
# No row here repeats a string asserted in another suite, so each is this file's
# own evidence. FILE_REMOTE_FS_LITERAL_CONTROL is what stops the list reading as
# "KL-FILE gave up on these heads".
FILE_REMOTE_FS_GLOB_PASSES = [
    "ssh host deploy.sh .n*",
    "docker run -it img cat .n*",
    "kubectl cp .n* pod:/x",
]

# Control: the same three commands with the glob spelled as a LITERAL. Each is
# still refused, so the silence above is about the EXPANSION and not about these
# heads being skipped. Without this the list above passes identically if KL-FILE
# stops looking at a remote head at all.
FILE_REMOTE_FS_LITERAL_CONTROL = [
    "ssh host deploy.sh .npmrc",
    "docker run -it img cat .npmrc",
    "kubectl cp .npmrc pod:/x",
]


# The genuine saves, by measured operand — the majority of the real denies, and
# every one must stay refused: a fix for the `.*` class that quietly opens these has
# traded a credibility problem for a leak. Driven with HOME pointed at the fixture
# tree, so `~/...` resolves to a decoy and no test reads a real credential.
FILE_TRUE_POSITIVES = [
    "jq -r '.github.key' ~/.cckeys.json",
    "jq -r .github ~/.cckeys.json",
    "python3 -c \"import json; json.load(open('~/.cckeys.json'))\"",
    "cat ~/.npmrc",
    "grep -n DATABASE_URL .env",
    "grep -n STRIPE prod.env",
    "grep -rn KEY dev.env",
    "cat peg-prod.env",
    "grep -n DATABASE_URL packages/prisma-db/.env",
    "cat .claude.json",
    "cat *.env",
    # `cat` is not a pattern tool, so its glob IS a path and still expands. A
    # stem-length threshold on the string would have allowed this whole shape.
    #
    # `cat .*` is deliberately not the case used: in this fixture tree that glob
    # also matches `.env.example`, and one allowed form clears the candidate.
    # That is the pack's standing "exclusions win" rule, identical before and
    # after this branch, and it is not what this assertion is about.
    "cat .npmrc*",
    # A pattern tool reading a real file through a glob. Only the FIRST
    # positional is the pattern; a later glob is a path and still expands.
    "grep -n STRIPE prod.*",
    # A pattern supplied by a flag means no positional is the pattern, so the
    # first one is a path again. The GLOB spelling is the discriminating case:
    # `-f prod.env` is caught by the literal match either way, and only
    # `-f prod.*` needs the expansion the flag test preserves.
    "grep -f patterns.txt prod.env",
    "grep -f prod.* notes.txt",
    # Unexpanded substitutions: the literal still carries a protected basename.
    "grep -n KEY $W/packages/prisma-db/.env",
    "python3 -c \"open('$d/.claude.json')\"",
    # ── what the pattern-token exemption must NOT swallow ───────────────────
    #
    # The same string in both roles. This is why the exemption is keyed on the
    # token's OFFSET and not on its text: a string comparison exempts every
    # candidate spelled `.env`, including the second one, which really is a read.
    # This case is the whole argument for `positional_span` over `first_positional`.
    "grep .env .env",
    # An INTERPRETER's first positional is a script it opens and executes, not a
    # pattern. `python3`/`node` are on `pattern_tools` for their `-c`/`-e`
    # payloads only, and extending the exemption to position 0 would have opened
    # a real read on every one of them.
    "python3 .env",
    "node .env",
    # After a recognised subcommand, the pathspec is still a path.
    "git grep TOKEN .npmrc",
    # `git` alone never earns the exemption — only the listed PAIR does — or a
    # first positional that is a real read would be exempted too.
    "git grep -nE \"TOKEN\" .npmrc",
    # A PATTERN shaped like an assignment. The positional walk skips `EMAIL=` as
    # an assignment prefix and calls the FILE the pattern — so this row is here
    # to hold the consequence of that mistake to a missed glob rather than a
    # missed read. It went SILENT the one time the exemption dropped the token's
    # candidates instead of only their glob expansion, and this is the assertion
    # that caught it.
    "grep EMAIL= /tmp/e2e.env",
]

# ── an ESCAPED shell metacharacter is an argument, never a separator ────────
#
# A `find` expression carries its own parentheses and its own `-exec` terminator,
# and they are written with a backslash precisely so the shell hands them over as
# literals. The statement splitter cut at them anyway: the tail of
#
#     find ~ -maxdepth 2 \( -name ".netrc" -o -name ".pgpass" \)
#
# carried no command word, `.netrc` was read as the head, and a filesystem sweep
# for credential files — the exact audit a session runs while doing security work
# — was refused as a credential READ. The refusal named the head as `.netrc`,
# which is the tell: it believed the filename was the program.
#
# `find` is on `non_readers` and the simple spelling always passed, so this was
# never about the allowlist. Every row is a spelling the shell passes through as
# an argument: escaped parens, the `-exec` terminator, an escaped pipe, an escaped
# ampersand, an escaped semicolon, and a line continuation — which is the same
# defect and the cheaper one to hit, because `ls -la \<newline> .netrc` was
# refused for naming a file `ls` cannot print.
ESCAPED_SEPARATOR_FALSE_POSITIVES = [
    'find . -maxdepth 2 \\( -name ".netrc" -o -name ".pgpass" \\)',
    'find . -maxdepth 3 \\( -name "id_rsa*" -o -name "*.pem" \\) -print',
    # The `-exec` terminator. The row that CARRIES the proof is the one with an
    # operand after it: the bare `find … {} \\;` spellings sit at the end of the
    # line, so the cut lands past the last character and they were silent before
    # this fix as well. They are a regression guard; this one is the evidence.
    'find . -name "*.log" -exec rm {} \\; -o -name ".netrc" -print',
    "find . -name x -exec grep -l TOKEN {} \\;",
    'find . -name ".netrc" -exec ls -l {} \\;',
    # `-exec` delegating to something that still cannot print the file. The
    # delegated-head rule withdraws `find`'s pass only when the program it runs is
    # a reader, so these stay silent on the same list that always covered them.
    'find . -name ".env" -exec ls -l {} \\;',
    'find . -name ".env" -exec rm {} \\;',
    'find . -name ".env" -exec dirname {} \\;',
    "ls \\( .netrc \\)",
    "echo a \\| .netrc",
    "echo a \\& .netrc",
    "stat \\; .netrc",
    'find . -maxdepth 2 \\\n  -name ".netrc"',
    "ls -la \\\n  .netrc",
    "stat \\\n  .npmrc",
]

# The other direction, and it is the half that keeps this from being a hole. The
# splitter exists so `cat foo && cat ~/.netrc` cannot smuggle a read past a check
# that only reads the head. Every genuine separator below is unescaped and
# unquoted, and every row must still be REFUSED.
#
# `cat foo \; cat .env` belongs here rather than above: the escape makes the
# whole line ONE statement headed by `cat`, and `.env` is that statement's own
# operand. Not splitting it is what refuses it.
#
# `\\;` is the discriminating row — an escaped BACKSLASH followed by a real
# separator. The escape branch consumes the pair, never reaches the `;`, and the
# cut still lands. A fix that blanked one character instead of two would open
# exactly this spelling.
GENUINE_SEPARATOR_TRUE_POSITIVES = [
    "cat foo && cat .env",
    "cat foo || cat .env",
    "cat foo ; cat .env",
    "cat foo | cat .env",
    "cat foo & cat .env",
    "(cat .env)",
    "for f in *; do cat .env; done",
    "cat foo \\; cat .env",
    "echo a \\\\; cat .env",
    "cat foo \\\n  && cat .env",
]

# Silence has to explain itself. Every row above could pass because the splitter
# was fixed, or because KL-FILE stopped looking at `find` commands entirely — and
# no assertion of the form "it is silent" tells the two apart. These read the
# splitter directly: ONE statement, and its head is the PROGRAM.
#
# The head is the assertion that actually pins the bug. `.netrc` as a head is the
# defect in one word.
SPLIT_CONTROL = [
    ('find . -maxdepth 2 \\( -name ".netrc" -o -name ".pgpass" \\)', 1, "find"),
    # Two: the command `-exec` runs is a statement of its own, `rm {}`, and the
    # cut lands at the operand, never at the escaped `;` after it.
    ('find . -name "*.log" -exec rm {} \\; -o -name ".netrc" -print', 2, "find"),
    ("ls -la \\\n  .netrc", 1, "ls"),
    # ...and the control on the control: a real separator still yields two.
    ("cat foo && cat .env", 2, "cat"),
    ("cat foo ; cat .env", 2, "cat"),
]


# The three operand lists, the glob pair and the literal control that keeps
# its allow half honest, the escaped-separator pair, 2 per SPLIT_CONTROL row
# — the statement count and the head — the two `~` allow/control assertions,
# and the count check itself.
EXPECTED_CHECKS = (len(FILE_FALSE_POSITIVES_REGEX_CWD)
                   + len(FILE_FALSE_POSITIVES) + len(FILE_TRUE_POSITIVES)
                   # a glob this shell expands: denied for a local head, allowed
                   # for one reading another filesystem, and the literal control
                   # that keeps the allow from reading as a skipped head
                   + len(FILE_TRUE_POSITIVES_REGEX_CWD)
                   + len(FILE_REMOTE_FS_GLOB_PASSES)
                   + len(FILE_REMOTE_FS_LITERAL_CONTROL)
                   # escaped metacharacters: silent, then the genuine separators
                   # that must still deny, then the splitter control (2 each)
                   + len(ESCAPED_SEPARATOR_FALSE_POSITIVES)
                   + len(GENUINE_SEPARATOR_TRUE_POSITIVES)
                   + 2 * len(SPLIT_CONTROL)
                   # the two `~` allow/control assertions
                   + 2
                   + 1)


def run():
    s = Suite("false-positive/file")

    # ── KL-FILE: operands that are not paths ─────────────────────────────────
    root = harness.fixtures()
    home = {"HOME": root}
    regex_cwd = os.path.join(root, "regex-cwd")
    for cmd in FILE_FALSE_POSITIVES_REGEX_CWD:
        s.check("KL-FILE allows: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "silent")
    for cmd in FILE_FALSE_POSITIVES:
        s.check("KL-FILE allows: %s" % cmd[:48],
                drive(bash(cmd, cwd=root), env=home).kind, "silent")
    # a glob this shell expands, judged by WHOSE filesystem the head reads
    for cmd in FILE_TRUE_POSITIVES_REGEX_CWD:
        s.check("KL-FILE denies a local glob: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "deny")
    for cmd in FILE_REMOTE_FS_GLOB_PASSES:
        s.check("KL-FILE allows a remote glob: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "silent")
    for cmd in FILE_REMOTE_FS_LITERAL_CONTROL:
        s.check("remote control: the literal still denies: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "deny")

    # ── KL-FILE: the genuine saves, by measured operand ──────────────────────
    for cmd in FILE_TRUE_POSITIVES:
        s.check("KL-FILE still denies: %s" % cmd[:48],
                drive(bash(cmd, cwd=root), env=home).kind, "deny")

    # ── an escaped metacharacter is an argument, not a separator ─────────────
    for cmd in ESCAPED_SEPARATOR_FALSE_POSITIVES:
        s.check("KL-FILE allows escaped: %s" % cmd[:48].replace("\n", "\\n"),
                drive(bash(cmd, cwd=root), env=home).kind, "silent")
    for cmd in GENUINE_SEPARATOR_TRUE_POSITIVES:
        s.check("a real separator still denies: %s" % cmd[:48].replace("\n", "\\n"),
                drive(bash(cmd, cwd=root), env=home).kind, "deny")

    # control 5: the splitter itself, so the silence above is the CUT's doing
    # rather than KL-FILE having stopped looking at these commands.
    from keyless_hooks.shellview import head_of, statements
    for cmd, count, head in SPLIT_CONTROL:
        label = cmd[:44].replace("\n", "\\n")
        parts = statements(cmd)
        s.check("split control: %d statement(s) in %s" % (count, label),
                len(parts), count)
        s.check("split control: the head is a program in %s" % label,
                head_of(parts[0]) if parts else "<none>", head)

    # ── KL-FILE: a protected name that is READ, but whose file is elsewhere ──
    #
    # The tilde fix must not turn every `~` path into a block. A `.md` under the
    # home directory is on the allow list and stays silent; the credential file
    # beside it does not.
    s.check("KL-FILE allows: Read ~/README.md",
            drive(read("~/README.md", cwd=root), env=home).kind, "silent")
    s.check("KL-FILE control: Read ~/.npmrc is not silent",
            drive(read("~/.npmrc", cwd=root), env=home).kind, "rewrite")

    # ── the count itself ─────────────────────────────────────────────────────
    # A suite that runs nothing exits 0. Asserted last so it counts itself.
    ran = s.passed + len(s.failures)
    s.check("exactly %d checks ran" % EXPECTED_CHECKS, ran + 1, EXPECTED_CHECKS)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
