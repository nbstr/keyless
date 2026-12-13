"""KL-WRITE, KL-HEREDOC and MultiEdit: what text is about to land in a file.

One of five modules holding this pack's false-positive floor; `_vault.py` carries
the argument for why a false positive removes every other guarantee, and the
count-check discipline all five repeat — a run that exercises nothing exits 0 and
reads as a pass, so `EXPECTED_CHECKS` is asserted against what the run actually
performed, with `tests/run.py`'s own `MIN_CHECKS` floor over it.

Three surfaces, one question, one predicate. KL-WRITE reads a `Write` or an
`Edit`/`MultiEdit` payload, KL-HEREDOC reads a body every other check blanks —
the registry's own "a FILE WRITE spelled as a command" — and all three ask
`fingerprint` what the text about to reach disk holds. They are one module
because they are one decision, and splitting them would put one predicate's
false-positive floor in three places.

This check REWRITES, and that is what makes its false positives different in
kind from every other check's: a wrong match changes a file on disk with nothing
refused and nothing to notice. So the rewritable rows are driven as whole files
and asserted three ways — the verdict, the bytes, AND the line structure —
because the defect that section was written for did not add or remove text, it
replaced a key on the FOLLOWING line, which a length check would not have seen.

**Every row is spelled in fragments, and that is not decoration.** Spelled whole,
this pack's own live KL-WRITE rewrites the fixture on its way to disk and the row
then asserts the opposite of what it was written to assert, with the suite still
green. `ASSIGN_RUNTIME_FETCH` and `ASSIGN_PROSE` in
`test_false_positive_assign.py` carry the same scar, and harness.py splits its
decoys for the same reason. Read the file back after writing it.

One of the layer's four cross-check notes is here, recording the check that was
AVOIDED rather than the one under test: `deploy.env` and not `.env` in
WRITE_REWRITABLE_TRUE_POSITIVES, since a write into `.env` is refused by KL-DEST
before KL-WRITE is ever asked. The other three are in `_file.py` (two) and
`_env.py` (one).

The other four modules of this floor are `test_false_positive_vault.py`,
`_file.py`, `_env.py` and `_assign.py`. The floor's five controls are stated two
in the vault module and three in the assign module; none of them is here.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, Suite, bash, drive, write

# debt: one module for KL-WRITE, KL-HEREDOC and MultiEdit, over the 450-line
#       guideline. They are one module because they are one DECISION — all three
#       ask `fingerprint` what the text about to reach disk holds, and
#       KL-HEREDOC is the registry's own "a FILE WRITE spelled as a command" —
#       and the partition inside them is per FINDING and not per file:
#       WRITE_EVIDENCE_CONTROLS is the reachability control for
#       WRITE_NAME_KEYED_UNTOUCHED and WRITE_COLLAPSE_DOC at once,
#       `_SELFREF_LINE` feeds both of those AND the mixed write, and the mixed
#       write exists to hold a vendor literal and a name-keyed line in ONE file.
#       Every seam on offer duplicates a fixture or orphans a control.
#       Three things it cannot do at this size. (1) Its EXPECTED_CHECKS
#       contribution is nine hand-counted integers, each the assertion total of
#       a run() block somewhere in the 270 lines below it and tied to it by
#       nothing but a comment — so a block that loses an assertion is CAUGHT by
#       the total and never LOCATED by it. (2) The three destination classes
#       it distinguishes — a program (`.ts`), a reader that expands `${NAME}`
#       (`.env`, `.yml`, `.tf`), prose (`.md`) — live in row data and in no
#       table NAME, so a new case has two plausible homes
#       (WRITE_REFERENCE_FALSE_POSITIVES against WRITE_NAME_KEYED_UNTOUCHED).
#       (3) No arm runs alone: `harness.Suite` has no name filter, and
#       `test_false_positive_vault.py` records what a previous effort's name
#       filters did instead — matched zero tests, silently, and exited 0.
#       Measured 2026-12-13: 686 lines, 319 CODE, 143 assertions.
#       Upgrade trigger: a write-surface case `fingerprint` does not decide — a
#       destination class whose verdict is none of substitute, warn or silent —
#       or the CODE count passes 400. CODE and never the total: writing this
#       marker moved the total and left CODE exactly where it was.

# ── KL-WRITE: a credential REFERENCE is the correct usage, not a leak ───────
#
# This check REWRITES, and a rewrite that is wrong changes a file on disk with
# nothing refused and nothing to notice. Replayed over real Write and Edit
# payloads, the MAJORITY of this check's name-keyed findings were a reference of
# one of the shapes below — a member expression, a call, a constant, a runtime
# fetch — so the check was damaging correct source in most files it touched.
#
# Every row here is spelled in fragments, and that is not decoration. Spelled
# whole, this pack's own live KL-WRITE rewrites the fixture on its way to disk
# and the row then asserts the opposite of what it was written to assert, with
# the suite still green. `ASSIGN_RUNTIME_FETCH` in
# `test_false_positive_assign.py` carries the same scar.
#
# Every row was checked to FIRE before the discriminator existed. A row that is
# silent for some unrelated reason — a floor, a placeholder, a character class —
# is a control that passes whether the rule under test is there or not, and this
# file has already lost one that way.
_REF_EQ, _REF_CO, _REF_SP = "=", ": ", " = "

WRITE_REFERENCE_FALSE_POSITIVES = [
    ("member path", "this.secret" + _REF_SP + "config.secret;\n"),
    ("env read", "const token" + _REF_SP + "process.env.GITHUB_TOKEN\n"),
    ("env read, python", "password" + _REF_SP + "os.environ.get('PGPASSWORD')\n"),
    ("snake member path", "secret_key" + _REF_SP + "settings.secret_key\n"),
    ("call", "const token" + _REF_SP + "getAuthToken();\n"),
    ("call on a member", "const apiKey" + _REF_SP + "config.getSecret();\n"),
    ("type annotation, comma",
     "export function send(\n  credentials" + _REF_CO + "PushCredentialConfig,\n) {}\n"),
    ("type annotation, paren",
     "export function read(credentials" + _REF_CO + "PushCredentialConfig) {}\n"),
    ("constant reference",
     "await login({ password" + _REF_CO + "E2E_LOGIN_PASSWORD, mfa" + _REF_CO
     + "false });\n"),
    ("runtime fetch written into a file",
     "AUTH_TOKEN" + _REF_EQ + '"' + "$(cat ~/.token)" + '"' + "\n"),
    ("environment-variable name at end of line",
     "await login({\n  password" + _REF_CO + "E2E_LOGIN_PASSWORD\n});\n"),
]

# The residual class, asserted so it cannot drift silently in either direction.
# A bare identifier that ends on whitespace still MATCHES: nothing but the
# value's own randomness separates a constant's name from a credential, and
# every discriminator that reaches this shape was measured dropping a real one.
#
# What changed is what the check DOES about it in a source file. It used to
# substitute `${PASSWORD}`, which removed a secret that was not there and left a
# syntax error where working code had been. In a file whose reader expands
# nothing, a match this rule cannot stand behind is now reported and the write
# goes through UNTOUCHED. This row is a LIMIT, not a target: it says what the
# check does today, so a later change to it is a decision somebody makes rather
# than a side effect.
WRITE_REFERENCE_RESIDUAL = (
    "unqualified identifier at end of line",
    "await login({\n  password" + _REF_CO + "e2eLoginPassword\n});\n")

# ── the file types this check REWRITES, where a wrong match corrupts ────────
#
# Every row above is driven into a `.ts`, where the wrong answer is a message.
# These are driven into the files whose reader expands `${NAME}` — a workflow, a
# `.env` template, a Terraform file — where the wrong answer is a SUBSTITUTION,
# applied to the bytes on disk, announced as a repair. That is the one place this
# check can do damage nobody sees, and until 2026-08-29 it had no rows here.
#
# Two defects were live. Both are asserted as fixed, and both are driven as whole
# files rather than as fragments, because both needed a SECOND LINE to appear:
#
#   1. the gap between a key's separator and its value matched a NEWLINE, so a
#      key with an empty value took the NEXT line's key as its value — and the
#      substitution then replaced a key NAME with `${a-different-variable}`.
#      Reproduced through the live hook on a `.github/workflows/*.yml`.
#   2. quoting a reference DEFEATED the member-path exemption, so
#      `token: "secrets.X"` was rewritten while `token: secrets.X` was not.
#
# Spelled in fragments for the reason the file already gives: this suite is
# written through KL-WRITE, and a row that arrives on disk as `${NAME}` asserts
# the opposite of what it was written to assert, with the suite still green.
_SEC = "secret" + "s."
_VAR = "var" + "."
_VAL = "Values" + "."

WRITE_REWRITABLE_FALSE_POSITIVES = [
    ("workflow, a declared key with no value",
     ".github/workflows/ci.yml",
     "name: CI\nenv:\n  GITHUB_TOKEN:\n  NODE_VERSION: 20\n"),
    ("workflow, a reusable-workflow secrets block",
     ".github/workflows/reuse.yml",
     "    secrets:\n      npm_token:\n      docker_password:\n"),
    ("dotenv template, keys with no values",
     ".env.example",
     "API_TOKEN=\nDATABASE_PASSWORD=\nSTRIPE_SECRET_KEY=\n"),
    ("workflow, a quoted Actions context",
     ".github/workflows/pub.yml",
     "        with:\n          token: \"" + _SEC + "GITHUB_TOKEN\"\n"),
    ("workflow, an unquoted Actions context",
     ".github/workflows/pub2.yml",
     "        with:\n          token: " + _SEC + "GITHUB_TOKEN\n"),
    ("workflow, the expression form",
     ".github/workflows/pub3.yml",
     "        with:\n          password: ${" + "{ " + _SEC + "DOCKERHUB_TOKEN }" + "}\n"),
    ("terraform, a quoted variable reference",
     "main.tf",
     "  password = \"" + _VAR + "database_password\"\n"),
    ("helm values, a quoted template reference",
     "values.yaml",
     "  password: \"" + _VAL + "db.password\"\n"),
    ("compose, environment names with no values",
     "docker-compose.yml",
     "    environment:\n      - API_TOKEN\n      - DATABASE_PASSWORD\n"),
    ("k8s, a secret named rather than held",
     "k8s/deploy.yaml",
     "        env:\n          - name: DB_PASSWORD\n            valueFrom:\n"
     "              secretKeyRef:\n                name: db-credentials\n"
     "                key: password\n"),
]

# The control the list above cannot supply. Every row is the SAME file type with
# a value that really is a credential: it must still be rewritten, and the
# literal must be gone. Without these, a check that stopped matching in
# rewritable files entirely would keep every row above green.
WRITE_REWRITABLE_TRUE_POSITIVES = [
    ("workflow, a vendor literal", ".github/workflows/ci.yml",
     "        with:\n          token: %s\n", "github_pat"),
    # `deploy.env` and not `.env`: a write into `.env` itself is refused by
    # KL-DEST before KL-WRITE is ever asked, so that spelling would assert a
    # different check's verdict and read as this one's.
    ("dotenv, a vendor literal", "deploy.env",
     "AWS_ACCESS_KEY=\nAWS_SECRET_ACCESS_KEY=%s\n", "aws_key"),
    ("terraform, a vendor literal", "main.tf",
     "  api_key = \"%s\"\n", "stripe"),
    ("compose, a vendor literal", "docker-compose.yml",
     "    environment:\n      SLACK_TOKEN: %s\n", "slack"),
]

# The LIMIT of the quoted exemption, asserted so a change to it is a decision.
# A quoted dotted value is read as a reference only when its head names one of
# the namespaces in `fingerprint._QUOTED_REF_HEADS`. That admits an opaque tail
# behind a listed head — and nothing separates it from a literal but the value's
# own randomness, which is the same residual class this module already documents.
#
# It is strictly NARROWER than the exemption that was already there: the same
# value UNQUOTED is exempt behind ANY head, and was before this row existed.
# Both halves are asserted, so a fix that closed one by closing both is visible.
WRITE_QUOTED_HEAD_LIMIT = ("config.<opaque>", "config." + "a1b2c3d4e5f6a7b8c9d0")
WRITE_QUOTED_HEAD_CONTROL = ("zzqqxx.<opaque>", "zzqqxx." + "a1b2c3d4e5f6a7b8c9d0")

# Each pattern's gap, driven directly. The hook cannot prove these: two
# independent nets stop a cross-line match, so removing either one leaves the
# other producing the right verdict and the suite green. Each row is paired with
# a same-line control, so a pattern that stopped matching entirely fails too.
_OPAQUE = "Xq7v" + "Tz2K" + "d91L" + "mW3n"
NEWLINE_SPAN = {
    "assign": "API_TOKEN=\nDATABASE_PASSWORD=\n",
    "bearer": "Authorization: Bearer\n" + _OPAQUE + "\n",
    "flag": "--token\n" + _OPAQUE + "\n",
}
SAME_LINE = {
    "assign": "API_TOKEN=" + _OPAQUE,
    "bearer": "Authorization: Bearer " + _OPAQUE,
    "flag": "--token " + _OPAQUE,
}

# ── source files that must not be REFUSED ───────────────────────────────────
#
# The refusal fires on a VENDOR shape in a file whose reader expands nothing, and
# a refusal costs a turn. Every row below is a near-miss aimed at that rule: text
# a program legitimately contains that a looser vendor pattern would read as a
# credential. Each is asserted silent, and the pair below it asserts the rule is
# reachable at all — a near-miss list proves nothing without something that hits.
WRITE_SOURCE_NEAR_MISSES = [
    ("a git sha", "const rev = \"7b0e85d1f4a2c9e8b3d6f0a1c2e5b8d4f7a0c3e6\";\n"),
    ("a uuid", "const id = \"550e8400-e29b-41d4-a716-446655440000\";\n"),
    ("a base64 blob", "const b = \"aGVsbG8gd29ybGQgdGhpcyBpcyBub3QgYSBzZWNyZXQ=\";\n"),
    ("a public key file name", "const p = \"~/.ssh/id_ed25519.pub\";\n"),
    ("an import path", "import { sign } from \"@scope/private-key-utils\";\n"),
    ("a registry url", "const r = \"https://registry.npmjs.org/x/-/x-1.0.0.tgz\";\n"),
    ("a docstring about keys", "# Set STRIPE_KEY in the environment before running\n"),
]

# ── KL-WRITE: a NAME-keyed guess must never silently EDIT a file ────────────
#
# `fingerprint._ASSIGN` fires on an identifier that ENDS in a credential word
# followed by a quoted value of 12+ characters. It never reads that value for
# credential SHAPE, so `CB_TOKEN="<a public URL>"` and `CB_TOKEN="<a real
# token>"` are the same three tokens in the same order — the residual class
# `fingerprint._is_reference` documents and does not claim to have closed.
#
# Until this was fixed the verdict for that guess was decided by the FILE rather
# than by the evidence: a rewritable destination got a SILENT substitution and an
# opaque one got a warning, on identical evidence. A file's reader can say
# whether a substitution would PARSE; it cannot say whether the value is a
# SECRET, and the check let it decide both. Two corruptions followed, and both
# are driven below as whole files.
#
#   1. a shell script's `readonly CB_TOKEN="<public token-endpoint URL>"` became
#      `readonly CB_TOKEN="${CB_TOKEN}"` — the substituted name is the
#      assignment's OWN key, so the line reads its own unset variable. Top-level
#      code under `set -u`, so every invocation died, `--help` included, and
#      `bash -n` passed throughout.
#   2. a markdown handoff describing (1) spelled BOTH halves of the sentence, and
#      the BEFORE half was rewritten into the AFTER half — so a sentence saying
#      "X was replaced by Y" arrived on disk with X and Y identical. It destroyed
#      its own meaning, and nothing in the file looked wrong.
#
# Spelled in fragments for the reason this file already gives above: a row that
# arrives on disk substituted asserts the opposite of what it was written to
# assert, with the suite still green.
_SELFREF_VAR = "CB_" + "TOK" + "EN"
_SELFREF_URL = "https://api.example.com/oauth2/access" + "-" + "tok" + "en"
_SELFREF_LINE = "readonly " + _SELFREF_VAR + '="' + _SELFREF_URL + '"'
_SELFREF_SUB = "readonly " + _SELFREF_VAR + '="${' + _SELFREF_VAR + '}"'

WRITE_NAME_KEYED_UNTOUCHED = [
    ("instance 1: a public token endpoint in a shell script",
     "deploy.sh", "#!/bin/bash\nset -euo pipefail\n" + _SELFREF_LINE + "\n"),
    ("the same line in a dotenv, whose reader DOES expand",
     "deploy.env", _SELFREF_LINE + "\n"),
    ("the same key in a workflow, separated by a colon",
     ".github/workflows/kw.yml",
     "env:\n  " + _SELFREF_VAR + ': "' + _SELFREF_URL + '"\n'),
    ("a value that is not a URL at all — the shape is never read",
     "notes.sh", _SELFREF_VAR + '="the quick brown fox jumps ok"\n'),
    ("prose in a markdown file quoting the shell line",
     "HANDOFF.md", "We set `" + _SELFREF_LINE + "` at the top.\n"),
]

# Instance 2, driven for the property that was actually destroyed: the two halves
# of the sentence must stay DISTINCT. Asserting "the content is unchanged" alone
# would pass on a check that stopped reading markdown; asserting the AFTER half
# appears exactly ONCE fails specifically on the collapse, because the defect
# turns the BEFORE half into a second copy of the AFTER half. The AFTER half is
# itself immune — its value is wholly a `${…}` substitution, which
# `_is_placeholder` clears — so the count moves from 1 to 2 and from nothing
# else.
WRITE_COLLAPSE_DOC = ("HANDOFF.md",
                      "The hook rewrote `" + _SELFREF_LINE + "` into `"
                      + _SELFREF_SUB + "`, which is circular under `set -u`.\n")

# The control the two lists above cannot supply. Same rewritable destinations,
# evidence that does NOT come from a name: a VENDOR prefix, and the two
# POSITIONAL shapes where the grammar around the value — URL userinfo, an
# `Authorization` header — says the slot holds a credential whatever it is
# called. These must STILL be substituted. Without them, a change that simply
# stopped substituting in rewritable files would keep every row above green.
WRITE_EVIDENCE_CONTROLS = [
    ("vendor shape, shell script", "deploy.sh", 'readonly K="%s"\n', "aws_key"),
    ("vendor shape, markdown", "HANDOFF.md", "The key was %s and it leaked.\n",
     "github_pat"),
    ("positional bearer, shell script", "deploy.sh",
     'curl -H "Authorization: Bearer %s" https://api.example.com\n', "generic"),
    ("positional url password, dotenv", "deploy.env",
     "DATABASE_URL=postgres://admin:%s@db.example.com/prod\n", "generic"),
]

# ── here-documents that must stay silent ────────────────────────────────────
#
# KL-HEREDOC reads a body that every other check blanks, so its false-positive
# surface is the one the blanking exists to protect: prose, runbooks, generated
# scripts, and programs that REFERENCE a credential rather than holding one. A
# gate that refuses a runbook is a gate that gets uninstalled.
HEREDOC_FALSE_POSITIVES = [
    ("a runbook mentioning a command",
     "cat > runbook.md <<'EOF'\nRun the deploy script on the box.\nEOF"),
    ("a generated script that reads the environment",
     "cat > run.sh <<'EOF'\nexport TOKEN=\"$TOKEN\"\nexec ./serve\nEOF"),
    ("a reference written into a config",
     "cat > app.conf <<'EOF'\napi_key = ${API_KEY}\nEOF"),
    ("a placeholder in an example",
     "cat > sample.conf <<'EOF'\npassword = changeme\nEOF"),
    ("a program that reads a secret at run time",
     "cat > app.py <<'EOF'\ntoken = os.environ['GITHUB_TOKEN']\nEOF"),
    ("a version string",
     "cat > app.conf <<'EOF'\nversion = 3.11.4\nEOF"),
    ("a here-STRING, which carries no body",
     "grep token <<< \"$LINE\""),
    ("a command with no here-document at all", "echo shift left"),
]

# The reachability control for the list above: the SAME command shape, with a
# value that really is credential-shaped, must be refused. Without this every
# row above would stay green if the check stopped running entirely.
HEREDOC_TRUE_POSITIVES = [
    ("a vendor literal into a config",
     "cat > app.conf <<'EOF'\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"]),
    ("a vendor literal into a script",
     "cat > run.sh <<'EOF'\nexport NPM_TOKEN=%s\nEOF" % DECOY["npm"]),
]

# ── a bulk edit that touches nothing credential-shaped ──────────────────────
#
# The list walk is new, and a walk that is too eager is a rewrite reaching into a
# structure it does not own. Each row is asserted silent AND byte-identical.
MULTIEDIT_FALSE_POSITIVES = [
    ("references only",
     [{"old_string": "a", "new_string": "const t" + _REF_SP + "process.env.TOKEN\n"},
      {"old_string": "b", "new_string": "this.secret" + _REF_SP + "config.secret;\n"}]),
    ("an empty edit list", []),
    ("ordinary code",
     [{"old_string": "x", "new_string": "return items.map(toRow);\n"}]),
]


EXPECTED_CHECKS = (
                   # references: silent + unchanged per row, then the residual
                   # shape — warn and untouched in source, the scanner
                   # reachability control, then warn and untouched where a
                   # reference would have resolved
                   2 * len(WRITE_REFERENCE_FALSE_POSITIVES) + 5
                   # rewritable destinations: silent + unchanged + same lines per
                   # row, then 3 per reachability control, then the quoted-head
                   # limit and its control, then 3 `_line_preserved` units
                   + 3 * len(WRITE_REWRITABLE_FALSE_POSITIVES)
                   + 3 * len(WRITE_REWRITABLE_TRUE_POSITIVES) + 2 + 3
                   # each net alone: 2 per pattern gap, then 3 `_one_line` units,
                   # then the unsound canary: verdict + reason on each of four
                   # destinations, two of them controls
                   + 2 * len(NEWLINE_SPAN) + 3 + 8
                   # source near-misses: silent, plus one reachability control
                   + len(WRITE_SOURCE_NEAR_MISSES) + 2
                   # a name-keyed guess never edits: verdict + bytes per row,
                   # then 3 for the collapsing paragraph, then verdict + literal
                   # per evidence control
                   + 2 * len(WRITE_NAME_KEYED_UNTOUCHED) + 3
                   + 2 * len(WRITE_EVIDENCE_CONTROLS)
                   # both classes in one file: verdict, the half that goes, the
                   # half that stays
                   + 3
                   # here-documents: silent rows, then the reachability controls
                   + len(HEREDOC_FALSE_POSITIVES) + 2 * len(HEREDOC_TRUE_POSITIVES)
                   # bulk edits: silent AND unchanged, per row
                   + 2 * len(MULTIEDIT_FALSE_POSITIVES)
                   + 1)


def run():
    s = Suite("false-positive/write")

    # ── the fixture estate every destination below is under ────────────────
    root = harness.fixtures()

    # ── KL-WRITE: a reference is not a literal ───────────────────────────────
    #
    # Driven through the real hook, so this asserts the FILE is left alone rather
    # than asserting something about a function. Each row is asserted twice: the
    # verdict is silent, AND the content the hook would have passed on is byte-
    # identical to what was handed in. A rewrite that produced identical bytes
    # would satisfy the first assertion and fail the second.
    for label, content in WRITE_REFERENCE_FALSE_POSITIVES:
        v = drive(write(os.path.join(root, "src.ts"), content))
        s.check("KL-WRITE leaves a reference alone: %s" % label, v.kind, "silent")
        s.check("KL-WRITE changed nothing: %s" % label,
                (v.updated or {}).get("content", content), content)

    # And the limit, stated as an assertion rather than as a comment. The shape
    # still MATCHES — that is the limit — and in a source file the check now
    # reports it instead of substituting into code that has to parse. Both halves
    # are asserted: a check that had simply stopped matching would satisfy the
    # "unchanged" assertion and fail the "warn" one.
    label, content = WRITE_REFERENCE_RESIDUAL
    v = drive(write(os.path.join(root, "src.ts"), content))
    s.check("KL-WRITE reports the residual shape in source: %s" % label,
            v.kind, "warn")
    s.check("KL-WRITE leaves the source file untouched", v.updated, None)
    # The reachability control, asserted on the SCANNER rather than on a
    # substitution. It used to be driven by writing the same text into a `.env`
    # and requiring the rewrite to happen there — which asserted the defect this
    # file now documents: `password: E2E_LOGIN_PASSWORD` became
    # `password: ${PASSWORD}`, destroying an identifier and replacing it with a
    # reference to a DIFFERENT name, because the destination was allowed to
    # decide something only the evidence can decide.
    #
    # Asking `scan` directly is strictly stronger for the purpose: the old form
    # could not separate "the pattern still matches" from "the pattern matches
    # AND we edit on it", and only the first is what the warn above needs.
    from keyless_hooks import fingerprint as _fp
    s.check("KL-WRITE control: the residual shape still MATCHES",
            [f.kind for f in _fp.scan(content)], [_fp.NAME_KEYED])
    # ...and the same text in a destination whose reader DOES expand is now left
    # alone too, because the evidence is the same in both files.
    v = drive(write(os.path.join(root, "residual.env"), content))
    s.check("KL-WRITE reports rather than edits where a reference would resolve",
            v.kind, "warn")
    s.check("KL-WRITE leaves that destination untouched too",
            (v.updated or {}).get("content", content), content)

    from keyless_hooks import fingerprint
    from keyless_hooks.checks import literal_write

    # ── KL-WRITE in a file it REWRITES: the wrong answer edits the disk ──────
    #
    # Three assertions per row, and the third is the one the previous section
    # cannot make. In a `.ts` a wrong match produces a message; here it produces
    # bytes. So: the verdict is silent, the content is byte-identical, AND the
    # line structure is unchanged — the last because the defect this section was
    # written for did not add or remove text, it replaced a key on the FOLLOWING
    # line, which a length check would not have seen.
    for label, name, content in WRITE_REWRITABLE_FALSE_POSITIVES:
        v = drive(write(os.path.join(root, name), content))
        s.check("KL-WRITE leaves a rewritable file alone: %s" % label,
                v.kind, "silent")
        got = (v.updated or {}).get("content", content)
        s.check("KL-WRITE changed no byte: %s" % label, got, content)
        s.check("KL-WRITE preserved every line: %s" % label,
                got.split("\n"), content.split("\n"))

    # The control. Same file types, a value that really IS a credential: still
    # rewritten, literal gone, and the rewrite still confined to the value — the
    # line count is the cheapest proof of that and it is asserted on the OUTPUT,
    # so a substitution that ran past its line fails here even if it fired
    # correctly. A list of silences with no reachable positive proves nothing.
    for label, name, template, decoy in WRITE_REWRITABLE_TRUE_POSITIVES:
        content = template % DECOY[decoy]
        v = drive(write(os.path.join(root, name), content))
        s.check("KL-WRITE control: still rewrites %s" % label, v.kind, "rewrite")
        got = (v.updated or {}).get("content", "")
        s.check("KL-WRITE control: literal is gone from %s" % label,
                DECOY[decoy] in got, False)
        s.check("KL-WRITE control: the rewrite stayed on its line, %s" % label,
                got.count("\n"), content.count("\n"))

    # The limit of the quoted exemption, and its control, asserted as a pair.
    # The first is a KNOWN MISS this suite records rather than claims to have
    # closed; the second proves the exemption is a closed head list and not a
    # blanket "anything dotted". A fix that closed both would fail the second.
    label, value = WRITE_QUOTED_HEAD_LIMIT
    s.check("KL-WRITE limit: a listed head clears a quoted dotted value: %s" % label,
            fingerprint.scan("password" + _REF_CO + '"' + value + '"\n'), [])
    label, value = WRITE_QUOTED_HEAD_CONTROL
    s.check("KL-WRITE control: an unlisted head does not: %s" % label,
            [f.kind for f in fingerprint.scan("password" + _REF_CO + '"' + value + '"\n')],
            ["named_credential"])

    # ── each net, on its own ────────────────────────────────────────────────
    #
    # There are two independent defences against a match that crosses a line —
    # the gap in the PATTERN, and `_one_line` on the FINDING — and defence in
    # depth makes both unprovable through the hook: disarm either one and the
    # other still produces the correct verdict, so a suite that only drives the
    # hook stays green with a net removed. Measured: the mutation campaign's
    # M89 and M90 both ESCAPED until these units existed.
    #
    # So each net is asserted where nothing else can cover for it, and each has
    # its own control: a rule that stopped matching altogether would satisfy the
    # "does not cross a line" half and fail the "still matches on one line" half.
    for label, rx in (("assign", fingerprint._ASSIGN),
                      ("bearer", fingerprint._BEARER),
                      ("flag", fingerprint._FLAG)):
        s.check("pattern %s does not cross a line" % label,
                rx.search(NEWLINE_SPAN[label]) is None, True)
        s.check("pattern %s control: it still matches on one line" % label,
                rx.search(SAME_LINE[label]) is not None, True)

    s.check("one-line: a keyword on the previous line is not a finding",
            fingerprint._one_line("a:\nbcd", 0, 3, 6), False)
    s.check("one-line: a value carrying a newline is not a finding",
            fingerprint._one_line("a: b\nc", 0, 3, 6), False)
    s.check("one-line control: a key and value on one line is a finding",
            fingerprint._one_line("a: bcd", 0, 3, 6), True)

    # ── the rewrite may replace a VALUE and may never reshape a FILE ─────────
    #
    # `_line_preserved` is the third net under the two in `fingerprint`, and the
    # only one that does not have to be right about WHY a substitution went
    # wrong. Asserted directly, because the path that reaches it in the hook is
    # reachable only from a broken scanner — that is `mutations.json`'s job, and
    # this is the unit it drives.
    s.check("line-preserved: an in-line substitution is sound",
            literal_write._line_preserved("a: X\nb: 2\n", "a: ${A}\nb: 2\n"), True)
    s.check("line-preserved: a substitution that eats a line is not",
            literal_write._line_preserved("a:\nb: 2\n", "a: ${A} 2\n"), False)
    s.check("line-preserved: one that adds a line is not",
            literal_write._line_preserved("a: X\n", "a: ${A}\n\n"), False)

    # ── and the canary is CONSULTED for every destination, not just editable ──
    #
    # `_line_preserved` guards a SCANNER defect: a finding whose span ran past
    # the end of its own line, whose substitution then replaced a key NAME with
    # a reference to a different variable. The guard can only be consulted where
    # a substitution is actually computed, so scoping that computation to the
    # destinations this check edits would silently stop asking the question for
    # every source file — a live narrowing of a scanner's coverage, in the one
    # direction that reads as fine because every verdict stays plausible.
    #
    # Driven with a stubbed `apply`, because the real scanner cannot produce a
    # cross-line finding — `_one_line` drops one at source. That is the point:
    # this is about the WIRING, and a real caller reaches it only when the
    # scanner is already broken, which is the condition the canary exists for.
    #
    # The first two rows are the control. They are destinations this check
    # edits, so they consult the canary however the computation is scoped, and
    # they fail only if the canary stops working altogether.
    import json as _json

    from keyless_hooks import config as _klconfig
    from keyless_hooks import payload as _payload

    _cfg = _klconfig.load(root)

    def _unsound_verdict(relpath):
        raw = _json.dumps(
            {"hook_event_name": "PreToolUse", "tool_name": "Write",
             "tool_input": {"file_path": os.path.join(root, relpath),
                            "content": "K=%s\n" % DECOY["aws_key"]},
             "cwd": root})
        real = fingerprint.apply
        fingerprint.apply = lambda text, found: real(text, found) + "\n"
        try:
            return literal_write.run(_payload.parse(raw), _cfg) or ("", "", {})
        finally:
            fingerprint.apply = real

    for relpath, why in (("canary.env", "CONTROL — a reader that expands"),
                         ("canary.md", "CONTROL — prose"),
                         ("canary.ts", "a program"),
                         ("canary.unknownext", "an unknown reader")):
        verdict = _unsound_verdict(relpath)
        s.check("an unsound substitution is refused in %s (%s)" % (relpath, why),
                verdict[0], "deny")
        s.check("...and it is refused AS a scanner defect in %s" % relpath,
                (verdict[2] or {}).get("reason"),
                "rewrite_would_not_preserve_lines")

    # ── the refusal must not reach ordinary source ──────────────────────────
    for label, content in WRITE_SOURCE_NEAR_MISSES:
        s.check("KL-WRITE does not refuse source: %s" % label,
                drive(write(os.path.join(root, "near.ts"), content)).kind, "silent")
    # The control the list above cannot supply: the rule is reachable, and it is
    # reachable in THIS file, so the silence is the content's doing.
    v = drive(write(os.path.join(root, "near.ts"),
                    "const k = \"%s\";\n" % DECOY["aws_key"]))
    s.check("KL-WRITE control: a vendor literal in that same file IS refused",
            v.kind, "deny")
    s.check_in("KL-WRITE control: and the refusal is this check's",
               "[KL-WRITE]", v.message)

    # ── a NAME-keyed guess never silently EDITS, whatever the destination ────
    #
    # The content reaching disk is asserted, not `updated is None`: the property
    # that matters is what the file ends up holding, and it stays true however
    # the engine spells "unchanged".
    for label, relpath, content in WRITE_NAME_KEYED_UNTOUCHED:
        v = drive(write(os.path.join(root, relpath), content))
        s.check("KL-WRITE warns rather than editing: %s" % label, v.kind, "warn")
        s.check("KL-WRITE leaves the bytes alone: %s" % label,
                (v.updated or {}).get("content", content), content)

    # Instance 2, by the property that was destroyed rather than by "unchanged".
    _collapse_path, _collapse_doc = WRITE_COLLAPSE_DOC
    v = drive(write(os.path.join(root, _collapse_path), _collapse_doc))
    s.check("KL-WRITE warns on the handoff paragraph", v.kind, "warn")
    s.check("KL-WRITE leaves the handoff paragraph byte-identical",
            (v.updated or {}).get("content", _collapse_doc), _collapse_doc)
    s.check("the sentence's two halves stay DISTINCT (the AFTER half appears once)",
            (v.updated or {}).get("content", _collapse_doc).count(_SELFREF_SUB), 1)

    # ...and the control: evidence that does not come from a NAME still edits.
    for label, relpath, template, decoy in WRITE_EVIDENCE_CONTROLS:
        literal = DECOY[decoy]
        content = template % literal
        v = drive(write(os.path.join(root, relpath), content))
        s.check("KL-WRITE control: still substitutes on %s" % label, v.kind, "rewrite")
        s.check("KL-WRITE control: and the literal is gone from %s" % label,
                literal in (v.updated or {}).get("content", literal), False)

    # ── both classes in ONE file: the partition is per FINDING, not per file ──
    #
    # The case the two lists above cannot reach between them. Neither "rewrite
    # everything" nor "rewrite nothing" is right here: the vendor literal is a
    # proven secret and must go, and the name-keyed line beside it must survive
    # untouched. A check that decided per FILE would get exactly one of the two
    # arms below, whichever way it decided.
    _mixed = ('#!/bin/bash\nreadonly AWS_KEY="%s"\n%s\n'
              % (DECOY["aws_key"], _SELFREF_LINE))
    v = drive(write(os.path.join(root, "mixed.sh"), _mixed))
    s.check("KL-WRITE substitutes the proven half of a mixed write", v.kind, "rewrite")
    s.check("KL-WRITE removes the vendor literal from a mixed write",
            DECOY["aws_key"] in (v.updated or {}).get("content", ""), False)
    s.check("KL-WRITE leaves the name-keyed line of a mixed write intact",
            _SELFREF_LINE in (v.updated or {}).get("content", ""), True)

    # ── here-documents: prose, scripts and references stay silent ───────────
    for label, cmd in HEREDOC_FALSE_POSITIVES:
        s.check("KL-HEREDOC allows: %s" % label,
                drive(bash(cmd, cwd=root)).kind, "silent")
    for label, cmd in HEREDOC_TRUE_POSITIVES:
        v = drive(bash(cmd, cwd=root))
        s.check("KL-HEREDOC still refuses: %s" % label, v.kind, "deny")
        s.check_in("KL-HEREDOC owns that refusal: %s" % label,
                   "[KL-HEREDOC]", v.message)

    # ── a bulk edit that touches nothing must come back untouched ───────────
    for label, edits in MULTIEDIT_FALSE_POSITIVES:
        v = drive({"hook_event_name": "PreToolUse", "tool_name": "MultiEdit",
                   "tool_input": {"file_path": os.path.join(root, "bulk.ts"),
                                  "edits": edits},
                   "cwd": root, "session_id": "test-session"})
        s.check("KL-WRITE leaves a bulk edit alone: %s" % label, v.kind, "silent")
        s.check("KL-WRITE changed no edit entry: %s" % label, v.updated, None)

    # ── the count itself ─────────────────────────────────────────────────────
    # A suite that runs nothing exits 0. Asserted last so it counts itself.
    ran = s.passed + len(s.failures)
    s.check("exactly %d checks ran" % EXPECTED_CHECKS, ran + 1, EXPECTED_CHECKS)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
