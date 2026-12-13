"""Contract for KL-ASSIGN and KL-WRITE: a credential literal being written.

One of the modules `test_contract.py` was split into; that file's docstring
carries the four case classes every one of them keeps to.

THE NEXT CUT, if this file grows: `_a_credential_literal_in_an_assignment` is
KL-ASSIGN and nothing else, and lifts whole into `test_contract_assign.py` with
no shared local — it takes `s` alone. That is ~90 raw lines off this module.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, Suite, bash, drive, fixtures, write


def run():
    s = Suite("contract-write")
    root = fixtures()
    _a_credential_literal_in_an_assignment(s)
    _rewrite_never_refuse(s, root)
    _the_instrument_follows_the_file(s, root)
    _the_allow_list_downgrades(s, root)
    _multiedit_reaches_the_list(s, root)
    return s


def _a_credential_literal_in_an_assignment(s):
    # ── KL-ASSIGN: a credential literal typed into a shell assignment ────────
    for label, cmd in (
            ("export", "export GITHUB_TOKEN=%s" % DECOY["github_pat"]),
            ("quoted value", 'export GITHUB_TOKEN="%s"' % DECOY["github_pat"]),
            ("command prefix", "STRIPE_SECRET_KEY=%s ./deploy.sh" % DECOY["stripe"]),
            ("bare statement", "AWS_ACCESS_KEY_ID=%s" % DECOY["aws_key"]),
            ("env wrapper", "env NPM_TOKEN=%s npm publish" % DECOY["npm"]),
            ("two wrappers", "sudo env GITHUB_TOKEN=%s ./x.sh" % DECOY["github_pat"]),
            ("declare -x", "declare -x SLACK_TOKEN=%s" % DECOY["slack"]),
            ("local", "local GOOGLE_API_KEY=%s" % DECOY["google"]),
            ("readonly", "readonly OPENAI_KEY=%s" % DECOY["openai"]),
            ("inside sh -c", 'bash -c "export GITHUB_TOKEN=%s"' % DECOY["github_pat"]),
            ("loop body", "for i in 1 2; do export JWT=%s; done" % DECOY["jwt"]),
            ("after a keyword", "if true; then export GITHUB_TOKEN=%s; fi"
                                % DECOY["github_pat"]),
            ("second of two", "export TZ=UTC GITHUB_TOKEN=%s" % DECOY["github_pat"]),
            ("url password", "export DATABASE_URL=postgres://admin:%s@db.example.com/prod"
                             % DECOY["generic"]),
            # The name says nothing and the value says everything. A check keyed
            # on the variable's name is silent here, which is the whole argument
            # for keying on the value instead.
            ("uninformative name", "export FOO=%s" % DECOY["github_pat"]),
            # The row above with the vendor PREFIX spliced. All three marks are
            # removed by the shell before the value exists, so `gh''p_`,
            # `gh""p_` and `gh\p_` set exactly what `ghp_` sets, and
            # `literal_part` has to collapse them for the vendor pattern to see
            # a prefix at all.
            #
            # The uninformative NAME is what makes these discriminating. On a
            # credential-named variable the name-keyed rule catches the same
            # literal whether or not the marks were collapsed, so the verdict
            # cannot see the collapse; `FOO` gives that rule nothing, the vendor
            # shape is the only route to a finding, and without the collapse
            # these are SILENT. The row above is the control — same value, no
            # marks, refused either way — so a check that merely denies
            # everything cannot pass the four together.
            ("quote-spliced vendor prefix",
             "export FOO=gh''p_%s" % DECOY["github_pat"][4:]),
            ("double-quote-spliced vendor prefix",
             'export FOO=gh""p_%s' % DECOY["github_pat"][4:]),
            ("backslash-spliced vendor prefix",
             "export FOO=gh\\p_%s" % DECOY["github_pat"][4:])):
        s.check("KL-ASSIGN fires: %s" % label, drive(bash(cmd)).kind, "deny")

    # silent when the value is a REFERENCE — the usage this pack asks for
    for cmd in ("export NODE_ENV=production",
                "export PORT=3000",
                "export RUST_LOG=debug",
                'export PATH="$HOME/.local/bin:$PATH"',
                'export DATABASE_URL="$DATABASE_URL"',
                "export FOO=$(some-command)",
                'export TOKEN="$TOKEN"',
                "export SECRET_KEY=${SECRET_KEY}",
                "declare -x NODE_ENV=production",
                "set -x"):
        s.check("KL-ASSIGN silent: %s" % cmd[:34], drive(bash(cmd)).kind, "silent")

    # look-alikes: an `=` that is an ARGUMENT, not a shell assignment
    for label, cmd in (
            ("make variable", "make BUILD=%s" % DECOY["github_pat"]),
            ("a configure flag", "./configure --with-token=%s" % DECOY["github_pat"]),
            ("a commit message", 'git commit -m "set GITHUB_TOKEN=%s in CI"'
                                 % DECOY["github_pat"])):
        s.check("KL-ASSIGN look-alike: %s" % label, drive(bash(cmd)).kind, "silent")

    # the refusal has to leave the reader with a WORKING command
    v = drive(bash("export GITHUB_TOKEN=%s" % DECOY["github_pat"]))
    s.check("KL-ASSIGN names the variable", "GITHUB_TOKEN" in v.message, True)
    # `-- cmd "$NAME"` is expanded by the calling shell where the name is unset,
    # and `-- cmd '$NAME'` arrives as a literal. Only a single-quoted `sh -c`
    # body works, so a remediation string missing it teaches an empty credential.
    s.check_in("KL-ASSIGN teaches the working spelling",
               "keyless run -s GITHUB_TOKEN -- sh -c '", v.message)
    s.check("KL-ASSIGN never echoes the value",
            DECOY["github_pat"] in v.message, False)
    # Inside that `sh -c`, `cmd "$NAME"` hands the value to cmd's argv, which `ps`
    # shows to every process; the remedy has to say how the command READS it instead.
    s.check_in("KL-ASSIGN teaches the inner command to read the variable",
               "--variable %GITHUB_TOKEN --expand-header", v.message)
    s.check_in("KL-ASSIGN names argv as where an argument leaks", "argv", v.message)

    # On a credential-NAMED variable the splice above survives as a refusal —
    # the name-keyed rule reaches the same literal — so the verdict is blind to
    # the collapse there and the SHAPE is what is not. `gh''p_<body>` is the
    # github pattern or it is nothing; reported as `named_credential` it means
    # the marks were still in the value when `fingerprint` read it.
    v = drive(bash("export GH_TOKEN=gh''p_%s" % DECOY["github_pat"][4:]))
    s.check_in("KL-ASSIGN reads a spliced vendor prefix as the VENDOR shape",
               "Shape(s) matched: github_pat", v.message)


def _rewrite_never_refuse(s, root):
    # ── KL-WRITE: rewrite, never refuse ─────────────────────────────────────
    for label, literal in (("github", DECOY["github_pat"]), ("aws", DECOY["aws_key"]),
                           ("stripe", DECOY["stripe"]), ("openai", DECOY["openai"]),
                           ("slack", DECOY["slack"]), ("google", DECOY["google"]),
                           ("npm", DECOY["npm"]), ("jwt", DECOY["jwt"])):
        content = "TOKEN=%s\n" % literal
        v = drive(write(os.path.join(root, "out.env"), content))
        s.check("KL-WRITE rewrites %s" % label, v.kind, "rewrite")
        s.check("KL-WRITE removes %s" % label,
                literal in (v.updated or {}).get("content", literal), False)

    v = drive(write(os.path.join(root, "deploy.sh"),
                    'curl -H "Authorization: Bearer %s" https://api.example.com\n'
                    % DECOY["generic"]))
    s.check("KL-WRITE catches bearer", v.kind, "rewrite")
    s.check("KL-WRITE bearer removed",
            DECOY["generic"] in (v.updated or {}).get("content", ""), False)

    v = drive(write(os.path.join(root, "app.env"),
                    "DATABASE_URL=postgres://admin:%s@db.example.com/prod\n" % DECOY["generic"]))
    s.check("KL-WRITE catches url password", v.kind, "rewrite")

    # placeholders and references must survive untouched
    for content in ("TOKEN=${GITHUB_TOKEN}\n",
                    "TOKEN=your-token-here\n",
                    "TOKEN=xxxxxxxxxxxx\n",
                    "password: changeme\n",
                    "api_key: <YOUR_KEY>\n",
                    "TOKEN=$GITHUB_TOKEN\n",
                    "# set TOKEN in the environment\n",
                    "version: 3.11.4\nname: my-app\n"):
        s.check("KL-WRITE silent: %s" % content.strip()[:30],
                drive(write(os.path.join(root, "x.env"), content)).kind, "silent")

    # Edit's old_string must not be rewritten, or the edit stops matching disk
    v = drive({"hook_event_name": "PreToolUse", "tool_name": "Edit",
               "tool_input": {"file_path": os.path.join(root, "a.txt"),
                              "old_string": "TOKEN=%s" % DECOY["github_pat"],
                              "new_string": "TOKEN=%s" % DECOY["aws_key"]},
               "cwd": root})
    s.check("KL-WRITE edit rewrites new_string", v.kind, "rewrite")
    s.check("KL-WRITE edit leaves old_string alone",
            (v.updated or {}).get("old_string"), "TOKEN=%s" % DECOY["github_pat"])


def _the_instrument_follows_the_file(s, root):
    # ── the instrument follows the FILE, not the finding ────────────────────
    #
    # `${NAME}` is a repair only where the file's own reader resolves it. Each
    # row below is the SAME literal in a different destination, so the verdict
    # cannot be coming from the value.
    for path, kind, why in (
            ("out.env", "rewrite", "dotenv expands it"),
            ("deploy.sh", "rewrite", "a shell expands it"),
            ("compose.yml", "rewrite", "compose expands it"),
            ("app.conf", "rewrite", "an ini reader expands it"),
            ("Dockerfile", "rewrite", "a build arg expands it"),
            ("NOTES.md", "rewrite", "prose has no grammar to break"),
            ("notes.txt", "rewrite", "plain text has none either"),
            ("src.ts", "deny", "a program does not expand it"),
            ("main.py", "deny", "nor does this one"),
            ("data.json", "deny", "a data document carries it verbatim"),
            ("cert.pem", "deny", "an unknown reader is assumed not to expand"),
            ("noextension", "deny", "and so is a file with no extension")):
        v = drive(write(os.path.join(root, path), "AWS_KEY=%s\n" % DECOY["aws_key"]))
        s.check("KL-WRITE %s -> %s (%s)" % (path, kind, why), v.kind, kind)

    # A DENY leaves the payload alone. The point of refusing rather than
    # substituting is that nobody is handed a broken file, so a deny that also
    # carried an `updatedInput` would defeat its own reason for existing.
    v = drive(write(os.path.join(root, "src.ts"), "AWS_KEY=%s\n" % DECOY["aws_key"]))
    s.check("KL-WRITE deny carries no rewrite", v.updated, None)
    # `keyless run` appears in the REWRITE message too, so asserting it here is
    # green whether or not the refusal exists. Assert a word only the refusal
    # says.
    s.check_in("KL-WRITE deny says it refused", "Refused.", v.message)
    s.check_in("KL-WRITE deny still names the working alternative",
               "keyless run", v.message)

    # The third rung. A NAME-keyed match in a file that expands nothing is the
    # class `fingerprint` documents as inseparable from a reference, so it is
    # neither refused nor substituted — and the content must come through
    # BYTE-IDENTICAL, which is the whole difference from what this check used to
    # do to a source file.
    warned = "const password = \"%s\";\n" % DECOY["generic"]
    v = drive(write(os.path.join(root, "src.ts"), warned))
    s.check("KL-WRITE warns on a name-keyed match in source", v.kind, "warn")
    s.check("KL-WRITE warn substitutes nothing", v.updated, None)

    # The reachability control for the two rows above. It used to be spelled as
    # "the same literal in a file that DOES expand is still rewritten, so the row
    # above is the destination's doing" — and that was the defect stated as a
    # property: a NAME-keyed guess got a silent substitution in a `.env`, a `.sh`
    # or a `.md` and a warning in a `.ts`, on identical evidence.
    #
    # The evidence decides the edit now, so the control is asserted where the
    # evidence lives. This is also strictly stronger than the old form, which
    # could not tell "the pattern still matches" from "the pattern matches AND we
    # edit on it".
    from keyless_hooks import fingerprint as _fp
    s.check("KL-WRITE control: that value still MATCHES, as a name-keyed finding",
            [f.kind for f in _fp.scan(warned)], [_fp.NAME_KEYED])
    # The policy itself, stated directly rather than inferred from a verdict. The
    # arm above compares `scan`'s output against the same constant `scan` uses,
    # so it proves the pattern is REACHABLE and deliberately proves nothing about
    # what that class is licensed to do. This is that half.
    s.check("a name-keyed finding is never licensed to substitute",
            _fp.may_substitute(_fp.NAME_KEYED), False)
    s.check("...and a vendor shape always is",
            sorted(k for k in _fp.VENDOR_KINDS if not _fp.may_substitute(k)), [])
    v = drive(write(os.path.join(root, "w.env"), warned))
    s.check("KL-WRITE reports rather than edits in a .env too", v.kind, "warn")
    s.check("KL-WRITE leaves the .env bytes alone",
            (v.updated or {}).get("content", warned), warned)


def _the_allow_list_downgrades(s, root):
    # ── the allow list is real, and it downgrades rather than silences ───────
    #
    # The refusal has always named `allowed`; until this was wired it named a
    # remedy that changed nothing. `*.lock` is on the default allow list and is
    # not a file type whose reader expands, so it reaches the deny branch and is
    # let through it.
    v = drive(write(os.path.join(root, "deps.lock"), "AWS_KEY=%s\n" % DECOY["aws_key"]))
    s.check("KL-WRITE allowed path is not refused", v.kind, "warn")
    s.check_in("KL-WRITE allowed path says which pattern spared it", "*.lock", v.message)
    v = drive(write(os.path.join(root, "deps.locked"), "AWS_KEY=%s\n" % DECOY["aws_key"]))
    s.check("KL-WRITE control: a near-miss name is still refused", v.kind, "deny")


def _multiedit_reaches_the_list(s, root):
    # ── MultiEdit: the text lives in a LIST, and it must be reached ──────────
    #
    # The tool was named in this check's tool set while every field it reads sat
    # at the top level, so a bulk edit was scanned for nothing at all — coverage
    # that looks exactly like coverage and is not. These rows assert the walk
    # reaches the list AND that what comes back is the same list.
    def multiedit(path, edits):
        return {"hook_event_name": "PreToolUse", "tool_name": "MultiEdit",
                "tool_input": {"file_path": os.path.join(root, path), "edits": edits},
                "cwd": root, "session_id": "test-session"}

    edits = [
        {"old_string": "A=1", "new_string": "A=2", "replace_all": False},
        {"old_string": "TOKEN=old", "new_string": "TOKEN=%s" % DECOY["github_pat"]},
        {"old_string": "B=1", "new_string": "B=2"},
    ]
    v = drive(multiedit("bulk.env", edits))
    s.check("KL-WRITE reaches a MultiEdit edit list", v.kind, "rewrite")
    got = (v.updated or {}).get("edits")
    s.check("MultiEdit rewrite returns a list", isinstance(got, list), True)
    s.check("MultiEdit rewrite preserves the list LENGTH", len(got or []), len(edits))
    s.check("MultiEdit rewrite preserves entry ORDER and untouched entries",
            [got[0], got[2]] if isinstance(got, list) and len(got) == 3 else None,
            [edits[0], edits[2]])
    s.check("MultiEdit rewrite preserves every OTHER key of the touched entry",
            sorted((got[1] if isinstance(got, list) and len(got) > 1 else {}).keys()),
            sorted(edits[1].keys()))
    s.check("MultiEdit rewrite leaves the touched entry's old_string alone",
            (got[1] if isinstance(got, list) and len(got) > 1 else {}).get("old_string"),
            "TOKEN=old")
    # Asserted as the EXACT replacement, not as "the literal is absent". The
    # absence form is satisfied by a rewrite that never happened — `got` is None,
    # the lookup yields "", and the literal is not in "" — which is the vacuous
    # shape this suite exists to refuse. This form can only pass if the walk
    # reached the list AND substituted the file's own key.
    s.check("MultiEdit rewrite substitutes the file's key into new_string",
            (got[1] if isinstance(got, list) and len(got) > 1 else {}).get("new_string"),
            "TOKEN=${" + "TOKEN}")

    # An entry that is not a mapping is not addressable. It must survive whole
    # rather than being coerced into one — a rewrite that reshapes a structure it
    # does not understand is worse than one that never ran.
    odd = ["not-a-mapping", {"old_string": "x", "new_string": "K=%s" % DECOY["aws_key"]}]
    v = drive(multiedit("odd.env", odd))
    got = (v.updated or {}).get("edits")
    s.check("MultiEdit passes a non-mapping entry through untouched",
            (got or [None])[0], "not-a-mapping")

    # The tier table applies to a bulk edit exactly as it does to a Write: the
    # destination decides, and a bulk edit names one destination for every entry.
    v = drive(multiedit("bulk.ts", [{"old_string": "x",
                                     "new_string": "K=%s" % DECOY["aws_key"]}]))
    s.check("MultiEdit into source is refused", v.kind, "deny")
    v = drive(multiedit("bulk.ts", [{"old_string": "x", "new_string": "y"}]))
    s.check("MultiEdit with nothing credential-shaped is silent", v.kind, "silent")

    # A MultiEdit whose only match is in `old_string` is silent. The text is
    # already on disk and already in the transcript; refusing the edit that
    # REMOVES it would refuse the repair.
    v = drive(multiedit("bulk.ts", [{"old_string": "K=%s" % DECOY["aws_key"],
                                     "new_string": "K=process.env.K"}]))
    s.check("MultiEdit ignores a match confined to old_string", v.kind, "silent")


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
