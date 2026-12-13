"""`fingerprint` as a unit: which text is a credential, and which a reference.

The one module of the `test_contract.py` split that drives no hook at all —
every arm here calls `fingerprint.scan` / `.redact` / `.may_substitute`
directly, so it asserts the classifier rather than a verdict. That is why it is
named for the module under test and not for a check id.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, VENDOR_DECOYS, Suite

from keyless_hooks import fingerprint


def run():
    s = Suite("fingerprint")
    _every_vendor_pattern_matches_its_own_instance(s)
    _the_name_keyed_rule(s)
    _the_value_reference_line(s)
    _a_substitution_beside_a_literal(s)
    return s


def _every_vendor_pattern_matches_its_own_instance(s):
    # ── every vendor pattern must match ITS OWN instance ────────────────────
    # By KIND, and through `scan` rather than through a rewrite: a rewrite can be
    # produced by the generic NAME=<opaque> rule while the vendor pattern matches
    # nothing at all. That is exactly what happened — `ghp_` + 34 characters is
    # two short of the real format, and the test was green for the wrong reason.
    for kind, literal in sorted(VENDOR_DECOYS.items()):
        kinds = [f.kind for f in fingerprint.scan("value: %s" % literal)]
        s.check("pattern matches its own instance: %s" % kind, kind in kinds, True)

    # The rewrite must name the FILE's key, not the pattern's label — a file
    # referencing ${STRIPE_KEY} when the key is STRIPE_SECRET_KEY names a
    # variable nobody set.
    for text, want in (("GITHUB_TOKEN=%s" % DECOY["github_pat"], "${GITHUB_TOKEN}"),
                       ("STRIPE_SECRET_KEY=%s" % DECOY["stripe"], "${STRIPE_SECRET_KEY}"),
                       ("AWS_SECRET_ACCESS_KEY=%s" % DECOY["aws_key"],
                        "${AWS_SECRET_ACCESS_KEY}")):
        s.check("rewrite keeps the file's key: %s" % want,
                want in fingerprint.redact(text)[0], True)


def _the_name_keyed_rule(s):
    # ── the name-keyed rule, where the keyword is not the whole identifier ──
    #
    # Every case below uses DECOY["generic"] — deliberately NOT a vendor shape.
    # The three cases above pass through a vendor pattern, so they stayed green
    # while `STRIPE_SECRET_KEY=<an opaque value>` matched nothing at all: the
    # keyword has to be followed immediately by `=`, and `SECRET` is followed by
    # `_KEY`. A decoy that two rules can catch cannot tell you which one did.
    #
    # The names are spelled out rather than read from `_ASSIGN` — a table driven
    # by the pattern it is testing goes green the moment an entry is deleted from
    # both at once.
    for name in ("SECRET_KEY", "DJANGO_SECRET_KEY", "STRIPE_SECRET_KEY",
                 "SIGNING_KEY", "SESSION_SIGNING_KEY", "ENCRYPTION_KEY",
                 "CREDENTIAL_ENCRYPTION_KEY", "PGPASSWORD"):
        found = fingerprint.scan("%s=%s" % (name, DECOY["generic"]))
        s.check("name-keyed catches %s" % name,
                [f.kind for f in found], ["named_credential"])
        # The reference has to resolve. Reading only as far as the KEYWORD is the
        # bug that turned GITHUB_TOKEN into ${GITHUB}; a qualified tail puts the
        # other half of the same name at risk.
        s.check("name-keyed names %s in full" % name,
                "${%s}" % name in fingerprint.redact("%s=%s"
                                                     % (name, DECOY["generic"]))[0], True)

    # The counter-half, and it is what keeps the rule above narrow. A credential
    # word with MORE identifier after it names a credential rather than holding
    # one, so these must stay silent — `AWS_ACCESS_KEY_ID` is the public half of
    # the pair and `SECRET_ARN` is an address.
    #
    # Each name goes red under a mutation, and two different ones: the first
    # group under M42 (`key` promoted to a keyword on its own), the second under
    # M41 (any bounded suffix allowed after a keyword). A silence assertion that
    # no mutation can break is a comment with a `check` call around it.
    for name in ("CACHE_KEY", "SORT_KEY", "OBJECT_KEY", "PARTITION_KEY",
                 "IDEMPOTENCY_KEY", "KEY", "ROW_KEY",
                 "SECRET_NAME", "SECRET_REF", "SECRET_ARN",
                 "AWS_ACCESS_KEY_ID", "TOKEN_DOCS_URL", "SECRETS_MANAGER_ARN"):
        s.check("name-keyed leaves %s alone" % name,
                fingerprint.scan("%s=%s" % (name, DECOY["generic"])), [])


def _the_value_reference_line(s):
    # ── the VALUE/REFERENCE line, from the VALUE side ───────────────────────
    #
    # `fingerprint` withholds a name-keyed finding when the value is a reference
    # rather than a literal — a member path, a call, an expression ending on code
    # punctuation, a run-time substitution. Every row below sits ONE CHARACTER
    # from one of those exemptions and must still be caught, because an exemption
    # that also swallows the literal beside it is a hole, not a fix.
    #
    # Each is written as `%s` against a decoy rather than spelled out: this file
    # is itself written through KL-WRITE, and a spelled literal arrives on disk
    # as `${NAME}`.
    for label, text in (
            # a data grammar terminates a bare value on whitespace or end of line
            ("end of line", "GITHUB_TOKEN=%s\n" % DECOY["generic"]),
            ("space", "PGPASSWORD=%s psql -h db" % DECOY["generic"]),
            # `;` ends a shell statement, so it is NOT code punctuation here
            ("shell semicolon", "SECRET_KEY=%s; ./deploy.sh" % DECOY["generic"]),
            # `:` sits INSIDE composite tokens. Reading it as code punctuation
            # was tried and it dropped a real credential.
            ("colon inside a composite token",
             "ACCESS_TOKEN=%s::readonly" % DECOY["generic"]),
            ("yaml mapping", "secret: %s\n" % DECOY["generic"]),
            ("http header", "X-Hook-Token: %s\n" % DECOY["generic"]),
            # a generated password truncates the value class at its first symbol
            ("password with punctuation", "DB_PASSWORD=%s!aQ\n" % DECOY["generic"]),
            # QUOTED beats every exemption: someone spelled it, whatever it looks
            # like. This is the row that keeps `TOKEN = "a.b.c"` — a JWT — caught.
            ("quoted, dotted like a member path",
             'const TOKEN = "%s";' % ("abcdefgh" + ".ijklmnop" + ".qrstuvwx")),
            ("quoted, ends on code punctuation",
             'client({ apiKey: "%s", region: "eu" });' % DECOY["generic"]),
    ):
        s.check("still a literal: %s" % label,
                [f.kind for f in fingerprint.scan(text)], ["named_credential"])

    # A vendor pattern is never reachable by the exemption, because the exemption
    # withholds only the name-keyed finding. Asserted by KIND on the exact shapes
    # a reference test could otherwise swallow.
    for kind, text in (
            ("jwt", "TOKEN=%s" % DECOY["jwt"]),
            ("openai_key", "TOKEN=%s," % DECOY["openai"]),
            ("aws_access_key", "client(SECRET=%s)" % DECOY["aws_key"]),
    ):
        s.check("vendor pattern survives the exemption: %s" % kind,
                [f.kind for f in fingerprint.scan(text)], [kind])


def _a_substitution_beside_a_literal(s):
    # ── a SUBSTITUTION standing beside a LITERAL ────────────────────────────
    #
    # `_is_placeholder` removes every `${...}` and `[keyless:...]` from a value
    # and judges what is LEFT. Judging the value by CONTAINMENT instead clears
    # any value that merely holds one of those spellings ANYWHERE, so a real
    # credential concatenated with a substitution is never reported at all —
    # and the cure cannot be to drop the clearing, because `_PLACEHOLDER` is
    # anchored to ONE alternative and nothing else clears a value made of
    # SEVERAL. Both directions are below, which is what pins the predicate
    # between them.
    #
    # Every spelling is at least 12 characters, because `_ASSIGN`'s value class
    # starts there: a shorter one makes `scan` return nothing because the
    # pattern never matched, which reads exactly like a value the predicate
    # cleared. The two INERT rows are the other discriminator — same LENGTH as
    # the spelling they sit beside, one character away from being it — so a row
    # that moves names the substitution SPELLING and not the value's size.
    _SUB = "$" + "{DB_HOSTNAME}"           # 14 characters
    _INERT_SUB = "xyDB_HOSTNAME}"          # 14 characters, substitutes nothing
    _MARK = "[" + "keyless:DB_HOST]"       # 17 characters
    _INERT_MARK = "[" + "keyles5:DB_HOST]"  # 17 characters, marks nothing
    _SUB2 = "$" + "{DB_PORTNUM}"           # 14 characters, a second one
    for label, value in (
            ("substitution appended", DECOY["generic"] + _SUB),
            ("substitution prepended", _SUB + DECOY["generic"]),
            ("keyless marker appended", DECOY["generic"] + _MARK),
            # BETWEEN two substitutions, which is the row a strip whose brace
            # class is widened to `.*` swallows whole: one greedy match running
            # from the first `${` to the last `}` takes the credential with it.
            ("between two substitutions", _SUB + DECOY["generic"] + _SUB2),
            ("inert tail, same length as the substitution",
             DECOY["generic"] + _INERT_SUB),
            ("inert tail, same length as the marker",
             DECOY["generic"] + _INERT_MARK),
    ):
        s.check("a substitution does not clear the literal beside it: %s" % label,
                [f.kind for f in fingerprint.scan('API_TOKEN="%s"' % value)],
                ["named_credential"])

    for label, value in (
            ("one substitution", _SUB),
            ("TWO substitutions, which no anchored alternative reaches",
             "$" + "{A_LONG_NAME}" + "$" + "{B_LONG_NAME}"),
            ("a keyless marker", "[" + "keyless:MY_LONG_TOKEN]"),
            ("TWO keyless markers, which no anchored alternative reaches",
             "[" + "keyless:A_LONG_NAME]" + "[" + "keyless:B_LONG_NAME]"),
            ("a substitution and a residue too short to be a credential",
             _SUB + "abcde"),
    ):
        s.check("a value that is only substitution stays clear: %s" % label,
                fingerprint.scan('API_TOKEN="%s"' % value), [])


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
