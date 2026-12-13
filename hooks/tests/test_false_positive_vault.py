"""Every metadata, listing, navigation and help verb must PASS.

This is the layer that did not exist. KL-VAULT was built and tested from the
attacker's side only — "does the print verb get refused" — and a table of prefix
negations passed that suite completely while refusing `infisical secrets folders
get`, which lists folder NAMES and prints no value at all. It was refused twice
in one session, by a session that wanted the gate to work.

**A gate that cries wolf gets switched off, and then it protects nothing.** So a
false positive is not a lesser bug than a false negative here — it is the bug
that eventually removes every other guarantee in the pack. A false negative
leaks one secret; a false positive spends the pack's credibility, and the pack
is uninstalled as a whole. That argument is the whole floor's, not this module's:
`test_false_positive_file.py`, `_env.py`, `_assign.py` and `_write.py` are the
other four, each a layer in `tests/run.py` with its own `MIN_CHECKS` floor.

Two properties are asserted, and the second is what stops this file rotting into
theatre:

**Exactly the expected number of checks must run.** A filtered or mis-imported
run that exercises nothing exits 0 and reads as a pass — a previous effort's
negative controls silently ran zero tests because the name filters were wrong.
`EXPECTED_CHECKS` is asserted against the count the suite actually performed, so
a case list that quietly empties out fails instead of passing. Every one of the
five modules repeats this, and `tests/run.py`'s per-module `MIN_CHECKS` floor is
the independent half of it.

**The suite is proven able to fail, against the shape that actually failed.**
`PREFIX_RULES` below is the prefix-negation shape this table must never return
to. It is not kept as history; it is an executable control. Every safe command
is replayed against it through the real config file, and the run asserts that it
refuses a named set of them. If that control ever comes back clean, the case list
has drifted somewhere harmless and none of the assertions above mean anything.

**The floor has FIVE controls, and no file holds all five.** Two are stated here:

    PREFIX_RULES             the vault TABLE shape that refused safe verbs
    HELP_CONTROL             the row still matches; `is_help` is why it is silent

The other three are in `test_false_positive_assign.py` — ASSIGN_VALUE_CONTROL,
ASSIGN_POSITION_CONTROL and the ASSIGN_REMEDIATION_* pair — and that module's
docstring states them in the same form and names these two back. They are one
argument about one floor, split across two files; a reader who finds only two
here has not found all of them.
"""

import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, Suite, bash, drive

# Verbs that print no credential value. Grouped by store, with how each was
# established. `measured` means the tool's own help output was read, at the
# version named; `documented` means the vendor's documentation, with no local
# binary to check.
#
# Deliberately absent, because asserting them PASSES would assert they are safe
# and they are not: `vault login`, `infisical login`, `pass-cli login`,
# `pass-cli agent create`, `pass-cli agent renew`, `bw unlock`. Each prints a
# token. They stay unblocked because they are a store's own bootstrap path, and
# that is a named gap, not a safe verb. The stores' runners are absent for the
# opposite reason: KL-RUNNER refuses them, and test_no_value_reaches_a_transcript
# holds those arms.
SAFE = [
    # ── Infisical 0.43.114 — measured ───────────────────────────────────────
    # The first entry is the exact command that was refused twice.
    "infisical secrets folders get --env=prod --path=/",
    "infisical secrets folders get",
    "infisical secrets folders create /new",
    "infisical secrets folders delete /old",
    "infisical secrets --env=prod folders get",
    "infisical secrets --help",
    "infisical secrets folders --help",
    "infisical secrets -h",
    "infisical help secrets",
    "infisical secrets set FOO=bar",
    "infisical secrets agent-proxy",
    "infisical init",
    "infisical scan",
    "infisical ssh connect myhost",
    "infisical vault set file",
    # ── 1Password 2.39.0 — measured ─────────────────────────────────────────
    "op item list",
    "op item list --vault company --format json --include-archive",
    "op vault list",
    "op vault get company --format json",
    "op user list",
    "op signin",
    "op item get --help",
    # The write forms that keep the value off the command line: a template on
    # stdin, and no `--reveal`. What the verb prints back has concealed fields
    # hidden, which is what the flag condition on that row reads.
    "op item create --vault company -",
    "op item create --vault company --title demo --category Password -",
    "op item edit demo --title demo",
    "op item template get Password",
    "op whoami",
    # ── Proton Pass CLI 2.2.5 — measured ────────────────────────────────────
    "pass-cli item list",
    "pass-cli vault list",
    "pass-cli share list",
    "pass-cli info",
    "pass-cli info -o json",
    "pass-cli agent list",
    "pass-cli agent monitor",
    "pass-cli agent access list",
    "pass-cli agent instructions",
    "pass-cli password generate",
    "pass-cli session lock",
    "pass-cli item create",
    "pass-cli item move github work",
    "pass-cli item list --help",
    "pass-cli --help",
    # ── pass / gopass — documented ──────────────────────────────────────────
    # Bare `pass` prints the store's tree of names, not a value.
    "pass",
    "pass ls",
    "pass find github",
    "pass insert newsecret",
    "pass git push",
    "gopass ls",
    "gopass sync",
    "gopass --help",
    # ── HashiCorp Vault — documented ────────────────────────────────────────
    "vault kv list secret/",
    "vault kv metadata get secret/app",
    "vault kv put secret/app foo=bar",
    "vault status",
    "vault kv get --help",
    # ── Doppler — documented ────────────────────────────────────────────────
    "doppler secrets set FOO=bar",
    "doppler secrets delete FOO",
    "doppler setup",
    "doppler secrets --help",
    # ── AWS — verb list measured, output shapes documented ──────────────────
    "aws secretsmanager describe-secret --secret-id prod/db",
    "aws secretsmanager list-secrets",
    "aws secretsmanager list-secret-version-ids --secret-id prod/db",
    "aws ssm get-parameter --name /a/b",
    "aws ssm describe-parameters",
    "aws s3 ls",
    # ── GCP / Azure — documented ────────────────────────────────────────────
    "gcloud secrets list",
    "gcloud secrets versions list --secret=api-key",
    "gcloud secrets describe api-key",
    "az keyvault secret list --vault-name kv",
    "az keyvault list",
    # ── macOS keychain — measured ───────────────────────────────────────────
    # Measured: with no flags this prints the item attributes and no password
    # blob. The second case is the one the flag pattern must not match on its
    # own `-widget`.
    "security find-generic-password -s keyless -a TOKEN",
    "security find-generic-password -s my-widget",
    "security find-internet-password -s example.com",
    "security dump-keychain",
    "security list-keychains",
    "security find-certificate -a",
    # ── Bitwarden / python-keyring / Heroku — documented ────────────────────
    "bw list folders",
    "bw list collections",
    "bw status",
    "bw sync",
    "keyring set svc user",
    "keyring --help",
    "heroku config:set K=V",
    "heroku config:unset K",
    "heroku config:edit",
    "heroku logs --tail",
    # ── Kubernetes — verb list measured, format behaviour documented ────────
    # All four `name` spellings, because the exclusion is the whole rule.
    "kubectl get secret db",
    "kubectl get secret db -o name",
    "kubectl get secret db --output=name",
    "kubectl get secret db -oname",
    "kubectl get secret db -o=name",
    "kubectl describe secret db",
    "kubectl get pods -o yaml",
    # A variable in a NAME slot names an object of a literal type; a variable in
    # the TYPE slot is only refused when the format can render `.data`.
    "kubectl get pod $P -o yaml",
    "kubectl get $2 db",
    "kubectl get $2 db -o name",
    "kubectl describe $2 db",
    # `all` is a category that does not contain Secrets.
    "kubectl get all -A -o yaml",
    "kubectl -n prod get configmap app -o yaml",
    "kubectl get configmap secret-config -o yaml",
    "kubectl get --raw /api/v1/namespaces/default/pods",
    "kubectl edit deployment web",
    "porter kubectl --project 1 --cluster 5281 -- get pods -n default -o yaml",
    # ── Railway — documented ────────────────────────────────────────────────
    "railway variables --help",
    "railway status",
    "railway logs",
    # ── mentions, not acts ──────────────────────────────────────────────────
    'git commit -m "use infisical secrets get for prod"',
    'echo "run pass-cli item view to see it"',
    "grep -rn 'vault kv get' docs/",
]

# The prefix-negation shape this table must never return to. An executable
# control, not a record: it must refuse the commands below, or the case list has
# drifted somewhere harmless and every assertion in this file is vacuous.
PREFIX_RULES = [
    ["infisical", r"^secrets\b(?!\s+set)", "", None],
    ["railway", r"^variables\b(?!\s+set)", "", None],
    ["pass", r"^(?!(?:insert|generate|git|init|ls|list|find|search|rm|edit|cp|mv|"
             r"grep|help|version|--)\b)", "pass is a print verb", None],
]

# Commands the prefix TABLE refuses and the verb-path table allows. Named one by
# one: a bare count would still pass if the control started refusing a different
# set for a different reason.
#
# The `--help` false positives are absent on purpose. They are fixed in the CHECK
# rather than in the table, so they survive a table swap and this control cannot
# see them — HELP_CONTROL below is their control instead. Two bugs, two shapes,
# two independent proofs.
PREFIX_REFUSES = [
    "infisical secrets folders get --env=prod --path=/",
    "infisical secrets folders get",
    "infisical secrets folders create /new",
    "infisical secrets folders delete /old",
    "infisical secrets --env=prod folders get",
    "infisical secrets agent-proxy",
    "pass",
]

# Arguments that ask for documentation, and the row that WOULD refuse each one if
# the help exemption were removed. Asserted in-process against the check's own
# primitives, because a subprocess cannot be run with one code path deleted.
#
# The pairing is the point: each case proves the verb path still matches a
# blocking row, AND that `is_help` is the single reason nothing fires. Asserting
# only "it is silent" would stay green if the row had merely stopped matching.
# `infisical secrets folders --help` is absent because it needs no exemption: its
# verb path is `secrets folders`, which matches no blocking row. Only a help flag
# that TRUNCATES the path back onto a blocking row needs saving, and those are the
# three below.
HELP_CONTROL = [
    ("secrets --help", "secrets", r"^secrets$"),
    ("secrets -h", "secrets", r"^secrets$"),
    ("variables --help", "variables", r"^variables$"),
]

# A secret that arrives as a POSITIONAL argument. `pass-cli totp generate` takes
# the base32 seed on the command line, so the block message must name the verb
# and never echo what was typed — a hook that prints a secret in its own refusal
# is the leak it exists to prevent.
ARGV_SECRET = ["pass-cli totp generate " + DECOY["generic"]]


# len(SAFE) allow-assertions + len(PREFIX_REFUSES) table-control assertions
# + 1 table-control-total + 3 per HELP_CONTROL case + 2 per ARGV_SECRET case
# + the count check itself.
EXPECTED_CHECKS = (len(SAFE) + len(PREFIX_REFUSES) + 1 + 3 * len(HELP_CONTROL)
                   + 2 * len(ARGV_SECRET)
                   + 1)


def _config(rows):
    """A real config file, so this also exercises `vault_verbs` REPLACE semantics."""
    fd, path = tempfile.mkstemp(prefix="keyless-fp-cfg-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump({"vault_verbs": rows}, fh)
    return path


def run():
    s = Suite("false-positive/vault")

    # ── every safe verb passes ───────────────────────────────────────────────
    for cmd in SAFE:
        s.check("allows: %s" % cmd[:52], drive(bash(cmd)).kind, "silent")

    # ── control 1: the table shape that failed must still fail ───────────────
    cfg = _config(PREFIX_RULES)
    try:
        refused = [c for c in SAFE
                   if drive(bash(c), env={"KEYLESS_HOOKS_CONFIG": cfg}).kind == "deny"]
        for cmd in PREFIX_REFUSES:
            s.check("prefix table refuses (control): %s" % cmd[:40],
                    cmd in refused, True)
        # Nothing beyond the named set: a control that refuses MORE than expected
        # is measuring something other than the prefix bug.
        s.check("table control refuses exactly the named set",
                sorted(refused), sorted(PREFIX_REFUSES))
    finally:
        os.unlink(cfg)

    # ── control 2: the help exemption is the only thing saving these ─────────
    from keyless_hooks.checks.vault_cli import is_help, verb_path
    for rest, path, row in HELP_CONTROL:
        s.check("help control path: %s" % rest, verb_path(rest), path)
        s.check("help control row matches: %s" % rest,
                re.search(row, path) is not None, True)
        s.check("help control is_help: %s" % rest, is_help(rest), True)

    # ── a refusal never echoes a secret it was handed ────────────────────────
    for cmd in ARGV_SECRET:
        v = drive(bash(cmd))
        s.check("argv secret is refused: %s" % cmd[:30], v.kind, "deny")
        s.check("refusal does not echo the secret: %s" % cmd[:30],
                DECOY["generic"] in v.message, False)

    # ── the count itself ─────────────────────────────────────────────────────
    # A suite that runs nothing exits 0. Asserted last so it counts itself.
    ran = s.passed + len(s.failures)
    s.check("exactly %d checks ran" % EXPECTED_CHECKS, ran + 1, EXPECTED_CHECKS)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
