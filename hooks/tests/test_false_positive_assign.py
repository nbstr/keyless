"""KL-ASSIGN: configuration and references are not credentials.

One of five modules holding this pack's false-positive floor; `_vault.py` carries
the argument for why a false positive removes every other guarantee, and the
count-check discipline all five repeat — a run that exercises nothing exits 0 and
reads as a pass, so `EXPECTED_CHECKS` is asserted against what the run actually
performed, with `tests/run.py`'s own `MIN_CHECKS` floor over it.

This check denies on `Bash`, the most-used tool there is, so its false-positive
floor decides whether the pack survives at all.

**The floor has FIVE controls, and no file holds all five.** Three are stated
here, and each pins a different way these assertions could go vacuous:

    ASSIGN_VALUE_CONTROL     the walk reaches the assignment; the VALUE clears it
    ASSIGN_POSITION_CONTROL  the value WOULD fire; the POSITION is why it does not
    ASSIGN_REMEDIATION_*     the form the refusal PRINTS is still accepted, and
                             one distinct character more is still refused

ASSIGN_VALUE_CONTROL and ASSIGN_POSITION_CONTROL are a pair on purpose. A
KL-ASSIGN whose walk silently stopped finding assignments would keep every
allow-case in this file green while protecting nothing at all, and no assertion
of the form "it is silent" can tell those two apart.

The remediation pair is the same discipline pointed at PROSE. A refusal that
tells the reader how to spell a fixture is making a promise about another
module's predicate, and a promise that has gone false reads to that reader as a
broken gate rather than as stale text.

The other two are PREFIX_RULES and HELP_CONTROL, in
`test_false_positive_vault.py`, whose docstring states them in the same form and
names these three back. They are one argument about one floor, split across two
files; a reader who finds only three here has not found all of them.

**Two fixtures are spelled in halves, and that is not decoration.** This pack's
own live KL-WRITE rewrites the file it is being written into, and
`TOKEN="<12+ opaque characters>"` is exactly the shape it substitutes:
ASSIGN_RUNTIME_FETCH and ASSIGN_PROSE both arrived on disk as `${AUTH_TOKEN}` and
`${PASSWORD}` the first time — fixtures asserting the OPPOSITE of what they were
written to assert, with the suite still green. harness.py splits its decoys for
the same reason, and `test_false_positive_write.py` carries the same scar across
every row of WRITE_REFERENCE_FALSE_POSITIVES and the rewritable tables. Read the
file back after writing it.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, Suite, bash, drive

# ── KL-ASSIGN ───────────────────────────────────────────────────────────────
#
# This check denies on `Bash`, which is the most-used tool there is, so its
# false-positive floor decides whether the pack survives at all. Before it was
# registered it was replayed over a large body of commands that were really run
# rather than invented — agent `Bash` calls and interactive shell history. Of the
# many thousands carrying an `=`, everything it denied was a real credential
# assignment: connection-string passwords, credential-named opaque values, JWTs
# and AWS access keys. It denied nothing else.
#
# The cases below are the shapes that traffic is MADE of. Run the same replay
# over your own history rather than trusting this paragraph.

# Two fixtures spelled in halves, because this pack's own KL-WRITE rewrites the
# file it is being written into. `TOKEN="<12+ opaque characters>"` is exactly the
# shape it substitutes, and both of these arrived on disk as `${AUTH_TOKEN}` and
# `${PASSWORD}` the first time — fixtures asserting the OPPOSITE of what they
# were written to assert, with the suite still green. harness.py splits its
# decoys for the same reason. Read the file back after writing it.
ASSIGN_RUNTIME_FETCH = "export AUTH_TOKEN=" + '"$(cat ~/.token)"'
ASSIGN_PROSE = 'export BANNER="db password: ' + 'correct-horse-battery-staple"'

# The case that PROVES expansion-blanking is load-bearing. It took a mutation to
# find, and two earlier candidates were vacuous — worth recording, because the
# obvious spellings are all covered by something else and a test built on one
# passes whether the blanking is there or not:
#
#   $VAR / ${VAR}   `_PLACEHOLDER` matches, anchored, a value that IS a single
#                   `${VAR}` or a bare `$VAR`. Covered.
#   value opens $   `_ASSIGN`'s value class excludes `$`, so `NAME=$(…)` never
#                   reaches a finding at all. Covered.
#   $( … )          never reaches the scan in one piece: `statement_spans` cuts
#                   at `(` and `)`, so the assignment word is already truncated
#                   to `postgres://app:$` before this check reads it.
#
# A BACKTICK substitution is caught by none of those, and `_URL_AUTH` reads it as
# an eleven-character password. That is the one class where blanking decides the
# verdict — which is also why the other alternatives in `_EXPANSION` stay: they
# keep this check's reasoning its own, rather than resting on another module's
# placeholder list continuing to cover them.
ASSIGN_SUBST_IN_URL = ("export DATABASE_URL=postgres://app:`get-"
                       + "db-pw`@db.internal/app")

ASSIGN_FALSE_POSITIVES = [
    # ordinary configuration — the bulk of every `=` in the corpus
    "export NODE_ENV=production",
    "export PORT=3000",
    "export RUST_LOG=debug",
    "export CI=true",
    "export EDITOR=vim",
    "export TZ=Europe/Brussels",
    "export LANG=en_US.UTF-8",
    "export HOMEBREW_NO_AUTO_UPDATE=1",
    "export PYTHONPATH=./src:./tests",
    "export CONFIG_PATH=/etc/app/config.yaml",
    "export npm_config_registry=https://registry.npmjs.org/",
    "declare -x NODE_ENV=production",
    "VERSION=3.11.4 make install",
    "export GIT_AUTHOR_NAME='Some Person'",
    # a value that is a REFERENCE. This is the correct usage the pack asks for,
    # and a check keyed on the variable NAME refuses every one of them.
    'export PATH="$HOME/.local/bin:$PATH"',
    'export DATABASE_URL="$DATABASE_URL"',
    'export TOKEN="$TOKEN"',
    "export SECRET_KEY=${SECRET_KEY}",
    "export FOO=$(some-command)",
    # A value fetched at run time. Credential-NAMED, and the substitution is
    # opaque enough to satisfy every filter in `fingerprint` — so blanking the
    # expansion is the only thing that keeps this silent.
    ASSIGN_RUNTIME_FETCH,
    ASSIGN_SUBST_IN_URL,
    # Prose. `password:` followed by twelve-plus word characters satisfies the
    # generic NAME=<opaque> rule exactly, and only the whitespace test withholds
    # it. A gate that denies a sentence is a gate that gets uninstalled.
    ASSIGN_PROSE,
    # high-entropy values that are not credentials
    "export COMMIT_SHA=e3b0c44298fc1c149afbf4c8996fb92427ae41e4",
    "export BUILD_ID=550e8400-e29b-41d4-a716-446655440000",
    # `set -x` is tracing, not an assignment. It AMPLIFIES this leak by echoing
    # later assignments, which is a fact about the shell and not an act to judge.
    "set -x",
    "set -euo pipefail",
    # The counter-half of the qualified-`*_KEY` keywords. `secret_key`,
    # `signing_key` and `encryption_key` are keywords; a credential word followed
    # by any OTHER identifier is not, because such a name refers to a credential
    # instead of holding one. Replayed over real commands, admitting a bounded
    # suffix generally adds `AWS_ACCESS_KEY_ID` (the public half of the pair),
    # `apiKeyConnectionId`, `secretRef` and `secretsManager`. These are the shapes
    # that decide it, so they must stay silent.
    "export CACHE_KEY=%s" % DECOY["generic"],
    "export IDEMPOTENCY_KEY=%s" % DECOY["generic"],
    "export SECRET_NAME=%s" % DECOY["generic"],
    "export SECRET_ARN=%s" % DECOY["generic"],
    "export AWS_ACCESS_KEY_ID=%s" % DECOY["generic"],
    "export KEY=%s" % DECOY["generic"],
    # Bare `key=` is an ordinary configuration assignment far more often than it
    # is a credential, which is why `key` is not a keyword on its own.
    "export SORT_KEY=%s" % DECOY["generic"],
]

# The same literal in ARGUMENT position. Each of these carries a value that
# `fingerprint` recognises; they are silent only because the word is past the
# statement's head, where an `=` belongs to the program and not to the shell.
ASSIGN_FALSE_POSITIVES_ARGV = [
    "make BUILD=%s" % DECOY["github_pat"],
    "./configure --with-token=%s" % DECOY["github_pat"],
    'git commit -m "set GITHUB_TOKEN=%s in CI"' % DECOY["github_pat"],
    "dd if=/dev/zero of=/tmp/x bs=1M count=1",
]

ASSIGN_TRUE_POSITIVES = [
    "export GITHUB_TOKEN=%s" % DECOY["github_pat"],
    "STRIPE_SECRET_KEY=%s ./deploy.sh" % DECOY["stripe"],
    "AWS_ACCESS_KEY_ID=%s" % DECOY["aws_key"],
    "env NPM_TOKEN=%s npm publish" % DECOY["npm"],
    "declare -x SLACK_TOKEN=%s" % DECOY["slack"],
    "export FOO=%s" % DECOY["github_pat"],
    "export DATABASE_URL=postgres://admin:%s@db.example.com/prod" % DECOY["generic"],
    # Name-keyed only. DECOY["generic"] is deliberately not a vendor shape, so
    # each of these is denied by the keyword or by nothing — which is what the
    # first version of this suite could not tell apart: it spelled the case as
    # `STRIPE_SECRET_KEY=<a Stripe key>`, where the vendor pattern fires and the
    # keyword never has to.
    "export SECRET_KEY=%s" % DECOY["generic"],
    "export DJANGO_SECRET_KEY=%s" % DECOY["generic"],
    "export SESSION_SIGNING_KEY=%s" % DECOY["generic"],
    "export CREDENTIAL_ENCRYPTION_KEY=%s" % DECOY["generic"],
    # libpq's own variable, and the one name where the left-hand lookbehind costs
    # real coverage: `password` is glued to `pg`, so no separator precedes it.
    "PGPASSWORD=%s psql -h db.example.com -U app" % DECOY["generic"],
]

# ── the assignment NAME, and why the collapse is positional ─────────────────
#
# A quote or a backslash inside a variable NAME is removed by the shell before
# the variable is set — but only where the word is an ARGUMENT. Measured by
# running all three shells, not inferred:
#
#     FOO""_BAR=hello              bash/zsh/sh: command not found, FOO_BAR UNSET
#     export FOO""_BAR=hello       bash/zsh:    FOO_BAR is hello
#     env FOO""_BAR=hello sh -c …  bash/zsh:    FOO_BAR is hello
#
# So collapsing unconditionally would invent an assignment the shell never
# makes, and collapsing nowhere leaves the bypass the adversarial table now
# drives. Each half is asserted, because a rule that is right for one reason and
# wrong for the other reads identically from its call sites.
ASSIGN_NAME_COLLAPSE = [
    ("SECRET''_KEY=x", "SECRET_KEY"),
    ('PG""PASSWORD=x', "PGPASSWORD"),
    ("GITHUB\\_TOKEN=x", "GITHUB_TOKEN"),
    ('"NPM_TOKEN=x"', "NPM_TOKEN"),
]


# ── the two controls, and they prove OPPOSITE things ────────────────────────
#
# Asserting only "it is silent" is worth nothing: a walk that stopped finding
# assignments at all would keep every case above green while the check protected
# nothing. Each pair below names WHICH half is responsible.
#
# VALUE: the walk reaches the assignment, and `fingerprint` clears the value.
# Every one is credential-NAMED, so a name-keyed gate refuses all four.
#
# The first row only started proving that once `secret_key` became a keyword.
# Before it did, `SECRET_KEY` matched no keyword at all, so the row was silent
# whether or not expansion-blanking worked — a control that could not fail,
# sitting inside the suite whose job is to make silence explain itself.
ASSIGN_VALUE_CONTROL = [
    ('export SECRET_KEY="$SECRET_KEY"', "SECRET_KEY"),
    ('export GITHUB_TOKEN="$GITHUB_TOKEN"', "GITHUB_TOKEN"),
    (ASSIGN_RUNTIME_FETCH, "AUTH_TOKEN"),
    ("export AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}", "AWS_SECRET_ACCESS_KEY"),
]

# POSITION: the value WOULD fire, and the walk deliberately never offers it.
ASSIGN_POSITION_CONTROL = [
    ("make BUILD=%s" % DECOY["github_pat"], "BUILD", DECOY["github_pat"]),
    ("npm run build -- --token=%s" % DECOY["npm"], "token", DECOY["npm"]),
]

# ── the remediation names a form, and the form has to stay accepted ──────────
#
# KL-ASSIGN's refusal tells a reader who genuinely has a fixture how to spell it
# so the scanner passes it. That sentence is a promise about `fingerprint`'s
# behaviour, written in prose, in a different module — the exact shape that goes
# wrong without anyone noticing, because a reader who follows a stale remedy sees
# only another refusal and concludes the gate is broken.
#
# So the remedy is read OUT OF THE REFUSAL and then driven. Nothing here retypes
# the floor or the example: the floor comes from the message, the form comes from
# the message, and both are then handed back to the real hook. A floor that moves
# takes the message with it, because the message reads `fingerprint`'s own
# constant; a message that stops naming a form, or names one the scanner no
# longer accepts, is what reds.
#
# These two patterns are deliberately coupled to the remedy SENTENCE. Rewording
# it reds this arm, which is the point: whoever rewrites the promise re-proves it.
ASSIGN_REMEDIATION_FLOOR = re.compile(r"fewer than (\d+) distinct characters")
ASSIGN_REMEDIATION_FORM = re.compile(r"repeated \(`([^`\s]+)`\)")

# A deterministic value holding exactly `k` distinct characters. The alphabet is
# ordinary lower-case letters so the result matches no vendor prefix and no entry
# in `_PLACEHOLDER` — which is what makes the pair below a boundary reading of
# the variety floor and nothing else.
_VARIETY_ALPHABET = "abcdefghijklmnop"


def _variety(k, length=40):
    return "".join(_VARIETY_ALPHABET[i % k] for i in range(length))


# The three case lists, 2 per row in each of the two control pairs, the
# remediation's own 8, 2 per ASSIGN_NAME_COLLAPSE row, and the count check
# itself.
EXPECTED_CHECKS = (len(ASSIGN_FALSE_POSITIVES) + len(ASSIGN_FALSE_POSITIVES_ARGV)
                   + len(ASSIGN_TRUE_POSITIVES)
                   + 2 * len(ASSIGN_VALUE_CONTROL) + 2 * len(ASSIGN_POSITION_CONTROL)
                   # the remediation's form, read out of the refusal: the deny,
                   # the floor and the form are named, the floor is the
                   # scanner's, the form has the property and is accepted, the
                   # boundary one under it is accepted, and the at-floor control
                   + 8
                   + 2 * len(ASSIGN_NAME_COLLAPSE)
                   + 1)


def _assignments_in(cmd):
    """The (name, raw_value) pairs KL-ASSIGN's walk would offer to the scanner."""
    from keyless_hooks.checks.shell_assign import assignments
    from keyless_hooks.shellview import statements, strip_heredocs
    out = []
    for stmt in statements(strip_heredocs(cmd)):
        out.extend(assignments(stmt))
    return out


def run():
    s = Suite("false-positive/assign")

    # ── KL-ASSIGN: configuration and references are not credentials ──────────
    from keyless_hooks.checks.shell_assign import credential_findings
    for cmd in ASSIGN_FALSE_POSITIVES:
        s.check("KL-ASSIGN allows: %s" % cmd[:48], drive(bash(cmd)).kind, "silent")
    for cmd in ASSIGN_FALSE_POSITIVES_ARGV:
        s.check("KL-ASSIGN allows (argv): %s" % cmd[:44],
                drive(bash(cmd)).kind, "silent")
    for cmd in ASSIGN_TRUE_POSITIVES:
        s.check("KL-ASSIGN still denies: %s" % cmd[:44], drive(bash(cmd)).kind, "deny")

    # control 3: silence is the VALUE's doing, not a walk that stopped walking.
    for cmd, name in ASSIGN_VALUE_CONTROL:
        values = [v for n, v in _assignments_in(cmd) if n == name]
        s.check("assign control: the walk reaches %s" % name, bool(values), True)
        s.check("assign control: the value clears %s" % name,
                credential_findings(name, values[0]) if values else ["<not reached>"],
                [])

    # control 4: and the position rule is load-bearing — these values DO fire,
    # and are silent only because the word is an argument.
    for cmd, name, value in ASSIGN_POSITION_CONTROL:
        s.check("assign control: the walk skips %s" % name,
                [n for n, _v in _assignments_in(cmd) if n == name], [])
        s.check("assign control: but that value would fire: %s" % name,
                bool(credential_findings(name, value)), True)

    # ── the remediation's own form, driven out of the refusal that prints it ──
    from keyless_hooks import fingerprint
    refusal = drive(bash("export SECRET_KEY=%s" % DECOY["generic"]))
    s.check("remediation: the refusal that carries it is a deny", refusal.kind, "deny")
    floor_m = ASSIGN_REMEDIATION_FLOOR.search(refusal.message)
    form_m = ASSIGN_REMEDIATION_FORM.search(refusal.message)
    s.check("remediation: the refusal names a distinct-character floor",
            floor_m is not None, True)
    s.check("remediation: the refusal shows a concrete form", form_m is not None, True)
    # The floor it PRINTS is the one the scan DECIDES on. A number retyped into
    # prose can hold a different value from the predicate beside it, and the
    # reader who follows the prose is the only one who finds out.
    s.check("remediation: the printed floor is the scanner's own",
            int(floor_m.group(1)) if floor_m else None, fingerprint._MIN_DISTINCT)
    floor = int(floor_m.group(1)) if floor_m else fingerprint._MIN_DISTINCT
    form = form_m.group(1) if form_m else "<not named>"
    # The form it names has the property it claims, and is accepted.
    s.check("remediation: the form it names is under the floor it names",
            len(set(form)) < floor, True)
    s.check("remediation: the form it names is accepted",
            drive(bash("export SECRET_KEY=%s" % form)).kind, "silent")
    # And the property generalises past that one literal, at the boundary.
    s.check("remediation: a value one under the named floor is accepted",
            drive(bash("export SECRET_KEY=%s" % _variety(floor - 1))).kind, "silent")
    # control 5: the silences above are the FLOOR's doing. The same alphabet, the
    # same length, one more distinct character — a scanner that had stopped
    # reading values at all would pass this too, and every assertion above would
    # still be green.
    s.check("remediation control: a value AT the named floor is still refused",
            drive(bash("export SECRET_KEY=%s" % _variety(floor))).kind, "deny")

    # ── the name collapse is positional, and both halves are load-bearing ────
    from keyless_hooks.shellview import assignment_split
    for token, name in ASSIGN_NAME_COLLAPSE:
        s.check("a spliced NAME in argument position is an assignment: %s" % name,
                (assignment_split(token, declared=True) or ("", ""))[0], name)
        s.check("a spliced NAME in PREFIX position is a command, not an assignment: "
                "%s" % name, assignment_split(token), None)

    # ── the count itself ─────────────────────────────────────────────────────
    # A suite that runs nothing exits 0. Asserted last so it counts itself.
    ran = s.passed + len(s.failures)
    s.check("exactly %d checks ran" % EXPECTED_CHECKS, ran + 1, EXPECTED_CHECKS)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
