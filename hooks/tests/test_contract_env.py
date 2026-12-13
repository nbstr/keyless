"""Contract for KL-ENV and KL-ENVVAR: the whole environment, and one name.

One of the modules `test_contract.py` was split into; that file's docstring
carries the four case classes every one of them keeps to.
"""

import harness
from harness import Suite, bash, drive


def run():
    s = Suite("contract-env")
    _env_reaching_a_sink(s)
    _envvar_is_advisory_only(s)
    return s


def _env_reaching_a_sink(s):
    # ── KL-ENV ──────────────────────────────────────────────────────────────
    v = drive(bash("env"))
    s.check("KL-ENV bare env rewrites", v.kind, "rewrite")
    s.check_in("KL-ENV rewrite masks", "keyless:redacted", (v.updated or {}).get("command", ""))
    v = drive(bash("env | grep -i token"))
    s.check("KL-ENV pipeline preserved",
            (v.updated or {}).get("command", "").endswith("| grep -i token"), True)
    s.check("KL-ENV redirect denies", drive(bash("env > /tmp/e")).kind, "deny")
    s.check("KL-ENV printenv rewrites", drive(bash("printenv")).kind, "rewrite")
    s.check("KL-ENV export -p rewrites", drive(bash("export -p")).kind, "rewrite")
    s.check("KL-ENV node whole-env denies",
            drive(bash('node -e "console.log(process.env)"')).kind, "deny")
    s.check("KL-ENV python whole-env denies",
            drive(bash('python3 -c "import os; print(dict(os.environ))"')).kind, "deny")

    # The whole environment reaching a SINK. This gate used to fire on the
    # expression alone, which denied the copy idiom every language uses to build
    # a child's environment; it now fires on where the expression GOES. These are
    # the shapes that must still be refused, and the last three are the exact
    # bypasses the assignment exemption would otherwise have opened.
    for label, cmd in (
            ("print", 'python3 -c "import os; print(os.environ)"'),
            ("json.dumps", 'python3 -c "import os,json; print(json.dumps(os.environ))"'),
            ("JSON.stringify", 'node -e "console.log(JSON.stringify(process.env))"'),
            ("ruby puts", 'ruby -e "puts ENV.to_h"'),
            ("perl", 'perl -e "print %ENV"'),
            # A serialisation ASSIGNED to a name. `_COPY_LHS` matches here — the
            # match really is the right-hand side of an assignment — so the ONLY
            # thing refusing it is the sink word standing in front of it.
            ("serialise into a variable",
             'node -e "const s = JSON.stringify(process.env); post(s)"'),
            ("py serialise into a variable",
             'python3 -c "import os,json; s = json.dumps(os.environ)"'),
            # One hop: copied in one statement, printed in the next. Nothing but
            # the dataflow pass reaches these two.
            ("copy then print",
             'python3 -c "import os; e = dict(os.environ); print(e)"'),
            ("copy then log",
             'node -e "const e = { ...process.env }; console.log(e)"'),
            # A printer that is a printer in ONE language only. Ruby's `p` is a
            # full dump and an ordinary variable name everywhere else, so it is
            # scoped to ruby — and re-aiming this gate at the act had quietly
            # reopened it until an adversarial sweep found it.
            ("ruby p", 'ruby -e "env = ENV.to_h; p env"'),
            ("ruby p direct", 'ruby -e "p ENV.to_h"'),
            ("perl say", 'perl -e "say %ENV"'),
            # An interpreter nested in a shell. The outer head is `bash`, which
            # this gate does not read, and nothing looked inside the quoted
            # argument — so the cheapest wrapper in existence walked past it.
            # This one predates the re-aiming; it was silent on both sides.
            ("bash -c wrapper",
             'bash -c \'python3 -c "import os; print(os.environ)"\''),
            ("sh -c wrapper",
             'sh -c \'node -e "console.log(process.env)"\''),
            ("bash -c copy then print",
             'bash -c \'python3 -c "import os; e=dict(os.environ); print(e)"\''),
            # PHP was an interpreter head with no pattern behind it, so a PHP
            # dump was never seen at all.
            ("php superglobal", 'php -r "print_r($_ENV);"'),
            ("php bare getenv", 'php -r "var_dump(getenv());"'),
    ):
        s.check("KL-ENV dump denies (%s)" % label, drive(bash(cmd)).kind, "deny")

    for cmd in ("set -e",
                "set -euo pipefail",
                "export FOO=1",
                "env FOO=1 ./run.sh",
                'node -e "console.log(process.env.PATH)"',
                'python3 -c "import os; print(os.environ.get(\'PATH\'))"'):
        s.check("KL-ENV silent: %s" % cmd[:34], drive(bash(cmd)).kind, "silent")


def _envvar_is_advisory_only(s):
    # ── KL-ENVVAR: advisory only ────────────────────────────────────────────
    s.check("KL-ENVVAR warns", drive(bash("echo $GITHUB_TOKEN")).kind, "warn")
    s.check("KL-ENVVAR warns on braces", drive(bash("echo ${STRIPE_SECRET}")).kind, "warn")
    s.check("KL-ENVVAR warns on printenv NAME",
            drive(bash("printenv GITHUB_TOKEN")).kind, "warn")
    s.check("KL-ENVVAR silent on PATH", drive(bash("echo $PATH")).kind, "silent")
    s.check("KL-ENVVAR silent on PWD", drive(bash("echo $PWD")).kind, "silent")
    s.check("KL-ENVVAR silent on non-printer", drive(bash("test -n $API_TOKEN")).kind, "silent")


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
