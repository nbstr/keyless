"""KL-ENVVAR and KL-ENV: a lower-case name, and a copy made for a CHILD.

One of five modules holding this pack's false-positive floor; `_vault.py` carries
the argument for why a false positive removes every other guarantee, and the
count-check discipline all five repeat — a run that exercises nothing exits 0 and
reads as a pass, so `EXPECTED_CHECKS` is asserted against what the run actually
performed, with `tests/run.py`'s own `MIN_CHECKS` floor over it.

Two checks, one shape of mistake — a gate reading a NAME or an EXPRESSION rather
than what is done with it.

**KL-ENVVAR** fired on a lower-case `pat`, a PATTERN variable, in a session
writing regular expressions. The upper-case spellings must still warn, which is
why both lists are here: neither is a control for the other on its own, and a
check that stopped warning altogether would keep the allow list green.

**KL-ENV** denied the ordinary way a program builds an environment for a child
process, in four languages, on every call — the same act `keyless run` performs,
and not one of those cases prints, serialises or sends anything.

The last two rows of ENV_COPY_FALSE_POSITIVES are KL-FILE's doing and not
KL-ENV's, and they stay filed under the check that was BLAMED rather than the one
that fired. That filing is the record of the misattribution, and moving them to
`test_false_positive_file.py` would delete it.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import Suite, bash, drive

# ── KL-ENVVAR: a lower-case name is not a credential name ───────────────────
# The `pat` class. Every organic KL-ENVVAR warn this check produced before the
# case test fired on a lower-case `pat` in a session writing regular expressions
# — a PATTERN variable. The upper-case spellings below are the genuine act and
# must still warn.
ENVVAR_FALSE_POSITIVES = [
    "pat = re.compile(r'x')",
    "echo $pat",
    "echo $path",
    "echo ${pat}",
    "printenv pat",
]

# ── KL-ENV: copying the environment for a CHILD is not dumping it ───────────
#
# Every one of these is the ordinary way a program in that language builds an
# environment for a child process — the same act `keyless run` performs — and
# every one was DENIED, on every call, because the gate fired on the whole-env
# expression rather than on where it went. That is a tax on daily work paid in
# exchange for nothing: not one of these prints, serialises or sends anything.
#
# The last two are not KL-ENV's doing at all and belong here for the same reason:
# `{ ...process.env }` reaches the path matcher as the operand `...process.env`,
# which `*.env` matches and the exact `process.env` exclusion does not cover. The
# node idiom was refused by KL-FILE while KL-ENV was being blamed for it.
ENV_COPY_FALSE_POSITIVES = [
    'python3 -c "import os; env = dict(os.environ)"',
    'python3 -c "import os; env = os.environ.copy()"',
    'python3 -c "import os,subprocess; e = dict(os.environ); e[\'A\']=\'1\'; '
    'subprocess.run([\'ls\'], env=e)"',
    'python3 -c "import os,subprocess; subprocess.run([\'ls\'], env=dict(os.environ))"',
    'ruby -e "env = ENV.to_h; system(cmd)"',
    'node -e "const e = Object.assign({}, process.env); execFile(b, {env: e})"',
    'node -e "const env = { ...process.env }; spawn(c, {env})"',
    'bun -e "spawn(c, { env: { ...process.env } })"',
    # `p` is Ruby's printer and an ordinary Python variable. Scoping the sink to
    # the interpreter is what keeps this line silent while `ruby -e "p env"` is
    # refused — assert both halves or the scoping is untested in one direction.
    'python3 -c "import os,subprocess; e=dict(os.environ); p = subprocess.run(c, env=e)"',
    # The same copy through the shell wrapper this gate now looks inside. Looking
    # inside must not turn the inert case into a block.
    'bash -c \'python3 -c "import os,subprocess; e=dict(os.environ); subprocess.run(cmd, env=e)"\'',
    # PHP's single-key read, the counter-half of the two whole-environment forms.
    'php -r "echo getenv(\'PATH\');"',
]

ENVVAR_TRUE_POSITIVES = [
    "echo $GITHUB_TOKEN",
    "echo $STRIPE_SECRET",
    "echo $GITHUB_PAT",
    "echo $GH_PAT",
    "printenv GITHUB_TOKEN",
]


# The copy idioms, the two KL-ENVVAR lists, and the count check itself. The
# two `~` allow/control assertions that shared a physical line with the copy
# idioms in the single-file layout are KL-FILE's, and are counted in
# test_false_positive_file.py.
EXPECTED_CHECKS = (len(ENV_COPY_FALSE_POSITIVES)
                   + len(ENVVAR_FALSE_POSITIVES) + len(ENVVAR_TRUE_POSITIVES)
                   + 1)


def run():
    s = Suite("false-positive/env")

    # ── the fixture estate the copy idioms are driven against ───────────────
    root = harness.fixtures()
    home = {"HOME": root}

    # ── KL-ENV: the copy idiom, in four languages ────────────────────────────
    for cmd in ENV_COPY_FALSE_POSITIVES:
        s.check("KL-ENV allows: %s" % cmd[:52],
                drive(bash(cmd, cwd=root), env=home).kind, "silent")

    # ── KL-ENVVAR: a lower-case name is not a credential name ────────────────
    for cmd in ENVVAR_FALSE_POSITIVES:
        s.check("KL-ENVVAR allows: %s" % cmd[:40], drive(bash(cmd)).kind, "silent")
    for cmd in ENVVAR_TRUE_POSITIVES:
        s.check("KL-ENVVAR still warns: %s" % cmd[:40], drive(bash(cmd)).kind, "warn")

    # ── the count itself ─────────────────────────────────────────────────────
    # A suite that runs nothing exits 0. Asserted last so it counts itself.
    ran = s.passed + len(s.failures)
    s.check("exactly %d checks ran" % EXPECTED_CHECKS, ran + 1, EXPECTED_CHECKS)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
