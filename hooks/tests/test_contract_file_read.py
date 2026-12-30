"""Contract for KL-FILE: a credential FILE read, refused or rewritten.

One of the modules `test_contract.py` was split into; that file's docstring
carries the four case classes every one of them keeps to, and the cross-check
invariants that span all nine checks stay there.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, Suite, bash, drive, fixtures, read


def run():
    s = Suite("contract-file-read")
    root = fixtures()
    _fires(s, root)
    _tilde_and_unresolvable_paths(s, root)
    _silent_when_the_act_is_elsewhere(s)
    _look_alikes(s)
    _the_refusal_says_how(s, root)
    _read_is_rewritten_not_refused(s, root)
    return s


def _fires(s, root):
    # ── KL-FILE: fires ──────────────────────────────────────────────────────
    for cmd in ("cat .env",
                "head -20 .env",
                "grep DATABASE_URL .env",
                "awk '{print}' .env",
                "xxd .env",
                "cat < .env",
                "cat ./nested/app/.env",
                "cat %s/.env" % root,
                "cat ~/.aws/credentials",
                "cat id_ed25519"):
        s.check("KL-FILE fires: %s" % cmd, drive(bash(cmd)).kind, "deny")


def _tilde_and_unresolvable_paths(s, root):
    # ── KL-FILE: a path spelled with a leading tilde ────────────────────────
    #
    # A config file is not a shell, and neither is a tool payload: nothing expands
    # `~` unless something is written to. Joining the raw string onto the working
    # directory produced `<cwd>/~/.cckeys.json`, which no filesystem test will ever
    # find — so `isfile` said no, and BOTH the Read rewrite and the Grep deny read
    # that as "no file here, nothing to protect" and allowed the read outright.
    # The block was lost, not merely its list of names.
    #
    # HOME points at the fixture tree, so `~/...` resolves to a decoy and no test
    # reads a real credential.
    home = {"HOME": root}
    s.check("KL-FILE Read on ~ does not silently allow",
            drive(read("~/.cckeys.json", cwd=root), env=home).kind, "rewrite")
    s.check("KL-FILE Grep on ~ does not silently allow",
            drive({"hook_event_name": "PreToolUse", "tool_name": "Grep",
                   "tool_input": {"pattern": "key", "path": "~/.cckeys.json"},
                   "cwd": root, "session_id": "test-session"}, env=home).kind, "deny")

    # An unresolvable path is not an absent one. A hook holds no model of shell
    # state, so `$SOMEWHERE/.env` cannot be resolved — and "I could not look" must
    # not be reported as "there is nothing here".
    s.check("KL-FILE Read on an unresolvable path denies",
            drive(read("$SECRETS_DIR/.env", cwd=root), env=home).kind, "deny")

    # The same trap on the sibling tool, which had nothing watching it. A Grep
    # whose path cannot be resolved is a Grep this process cannot describe, and
    # allowing it is the Read defect above on the other half of the check.
    s.check("KL-FILE Grep on an unresolvable path denies",
            drive({"hook_event_name": "PreToolUse", "tool_name": "Grep",
                   "tool_input": {"pattern": "key", "path": "$SECRETS_DIR/.env"},
                   "cwd": root, "session_id": "test-session"}, env=home).kind, "deny")

    # CONTROL for both arms above: unresolvability ALONE does not deny. Each
    # branch fires on protected AND unresolvable, so a path nothing protects and
    # an ALLOWED look-alike must stay silent even though neither can be resolved.
    # Without this, an arm asserting `deny` on an unexpandable string would pass
    # just as well against a check that refused every path it could not expand.
    for p in ("$SECRETS_DIR/notes.md", "$SECRETS_DIR/.env.example"):
        s.check("KL-FILE unresolvable alone does not deny: %s" % p,
                drive({"hook_event_name": "PreToolUse", "tool_name": "Grep",
                       "tool_input": {"pattern": "key", "path": p},
                       "cwd": root, "session_id": "test-session"}, env=home).kind,
                "silent")

    # The courtesy half: the refusal says WHICH credentials the session was
    # reaching for. Both halves had to be fixed for this to work — the tilde, and
    # a key/value ratio that counted a JSON file's brace lines against it and so
    # produced `names: 0` for every `.json` in the protected list.
    v = drive(bash("jq -r '.github.key' ~/.cckeys.json", cwd=root), env=home)
    s.check("KL-FILE ~ deny still fires", v.kind, "deny")
    s.check_in("KL-FILE ~ deny names the credential", "github", v.message)
    s.check("KL-FILE ~ deny leaks no value", DECOY["github_pat"] in v.message, False)
    # EVERY name on the line, not just the first. A credential store written on
    # one line declares several, and reading one key per line named the first
    # service and stayed silent about the rest.
    s.check_in("KL-FILE compact JSON names every key", "github, scope, key", v.message)

    # The pretty-printed shape of the same store. Its brace lines used to count
    # against the key/value ratio and take the whole file under the threshold, so
    # a nested `.json` — most of the protected list — reported no names at all.
    v = drive(bash("cat .credentials.json", cwd=root), env=home)
    s.check("KL-FILE nested JSON deny fires", v.kind, "deny")
    s.check_in("KL-FILE nested JSON names its keys", "aws, access_key, gcp", v.message)
    s.check("KL-FILE nested JSON leaks no value", DECOY["aws_key"] in v.message, False)

    # And the property the ratio exists to protect, asserted rather than assumed:
    # a private key yields NO names, because a plausible-looking fragment of key
    # material is worse than an honest refusal to describe the file.
    v = drive(bash("cat id_ed25519", cwd=root), env=home)
    s.check("KL-FILE private key deny fires", v.kind, "deny")
    s.check_in("KL-FILE private key yields no names", "(none readable", v.message)


def _silent_when_the_act_is_elsewhere(s):
    # ── KL-FILE: silent when the act is elsewhere ───────────────────────────
    for cmd in ("cat .env.example",
                "cat README.md",
                "ls -la .env",
                "stat .env",
                "touch .env",
                "test -f .env && echo yes",
                "keyless run -s DATABASE_URL -- psql"):
        s.check("KL-FILE silent: %s" % cmd, drive(bash(cmd)).kind, "silent")
    # `rm` reads nothing, so KL-FILE has no opinion on it. Removing a real
    # credential file is KL-CLOBBER's refusal, and the message says whose.
    v = drive(bash("rm .env"))
    s.check("KL-FILE does not read-refuse rm", "[KL-FILE]" in v.message, False)
    s.check_in("rm .env is KL-CLOBBER's", "[KL-CLOBBER]", v.message)


def _look_alikes(s):
    # ── KL-FILE: look-alikes — the act NAMED, not performed ─────────────────
    for cmd in ('git commit -m "fix .env loading in the app"',
                'echo "remember to add .env to .gitignore"',
                "echo .env >> .gitignore",
                'printf "%s\\n" "the .env file is generated"'):
        s.check("KL-FILE look-alike: %s" % cmd, drive(bash(cmd)).kind, "silent")

    # a heredoc writing a runbook that MENTIONS the command
    doc = "cat <<'EOF' > runbook.md\nDo not run: cat .env\nEOF"
    s.check("KL-FILE heredoc mention", drive(bash(doc)).kind, "silent")


def _the_refusal_says_how(s, root):
    # ── KL-FILE: the refusal says HOW the match was reached ─────────────────
    #
    # A refusal on an operand that NAMES a credential file and a refusal on a
    # regex fragment the matcher expanded onto one are the same verdict, and
    # were the same message. They prescribe opposite next actions — accept the
    # first and never re-spell past it, rewrite the command for the second — so
    # the message has to separate them, and the provenance clause is the only
    # thing in it that does.
    #
    # Both directions are asserted on both arms. A clause that said `literally`
    # on every refusal would satisfy the first assertion of each pair and
    # discriminate nothing, which is the shape this whole file exists to catch.
    regex_cwd = os.path.join(root, "regex-cwd")
    literal = drive(bash("cat .env"))
    bridged = drive(bash("cat .*", cwd=regex_cwd))
    s.check("KL-FILE literal deny still fires", literal.kind, "deny")
    s.check("KL-FILE glob-bridged deny still fires", bridged.kind, "deny")
    s.check_in("KL-FILE literal deny says LITERALLY",
               "matched `.env` literally, as written", literal.message)
    s.check_in("KL-FILE literal deny names what the operand argued to",
               "as an argument of `cat`", literal.message)
    s.check("KL-FILE literal deny never claims an expansion",
            "expanded as a glob" in literal.message, False)
    s.check_in("KL-FILE glob-bridged deny says NOT literally",
               "did NOT match `.npmrc` literally", bridged.message)
    s.check_in("KL-FILE glob-bridged deny names the expansion",
               "expanded as a glob", bridged.message)
    s.check_in("KL-FILE glob-bridged deny names where it expanded",
               regex_cwd, bridged.message)

    # WHICH view the operand came out of is the other half of the answer, and a
    # candidate carved out of a substitution BODY is the shape the real false
    # positives arrive in: a regex holding `$(` is read as a command, because
    # that view reads raw text and ignores quoting on purpose.
    s.check_in("KL-FILE as-written deny names its view",
               "out of the command as written", literal.message)
    body = drive(bash('echo "$(cat .env)"'))
    s.check("KL-FILE substitution-body bypass is still refused", body.kind, "deny")
    s.check_in("KL-FILE substitution-body deny names its view",
               "out of the body of a `$( … )` command substitution", body.message)
    dollar = drive(bash("""python3 -c "import re; re.search(r'^a.*?$(.*?)b', t)" """,
                        cwd=regex_cwd))
    s.check("KL-FILE a regex holding a substitution still denies",
            dollar.kind, "deny")
    s.check_in("KL-FILE names a head that is not spelled like a command",
               "carries a regex or glob metacharacter", dollar.message)

    # A real command spelled WITH a metacharacter must not be accused of being a
    # regex. `[` and `[[` are both on `non_readers`, so no payload can carry one
    # as far as this clause — which is exactly why the exemption is asserted as
    # a unit rather than through a command.
    from keyless_hooks.checks.file_read import _statement_sentence
    from keyless_hooks.config import load as _load_cfg
    _cfg = _load_cfg(root)
    s.check("a metacharacter head is named as not-a-command",
            "carries a regex or glob metacharacter"
            in _statement_sentence("a view", ".*?", _cfg), True)
    s.check("a real command spelled with a metacharacter is not accused",
            "carries a regex or glob metacharacter"
            in _statement_sentence("a view", "[", _cfg), False)
    s.check_in("a known command is named as what the operand argued to",
               "as an argument of `[`", _statement_sentence("a view", "[", _cfg))

    # Every ORIGIN the matcher can produce gets a sentence, and the sentence says
    # LITERAL or not. A branch nobody exercised would fall through to the default
    # and report a symlink-resolved or glob-expanded match as "literally, as
    # written" — a false claim in a refusal, which is worse than a vague one. The
    # `via` half is asserted too: each origin reads a different intermediate
    # string, so a wrong one prints `None` into the message rather than failing.
    # `names` is what the sentence must spell out. For `literal` the matched form
    # IS the candidate, so naming the candidate names the form; every other
    # origin reached a DIFFERENT string and has to say which.
    #
    # 🔴 `path` and `via` are deliberately NON-OVERLAPPING, and the loop asserts
    # that rather than trusting the table. The first cut of this used a `via`
    # that was a prefix of its own `path` — the realistic spelling — so a
    # mutation printing `path` where `via` belongs still contained the needle,
    # and the arm passed over its own mutant. The needle has to sit in exactly
    # one field or the assertion cannot fail.
    from keyless_hooks import secretpaths as _sp
    ORIGINS = [
        # origin           path              via          literal  names
        (_sp.LITERAL,      "/alpha/.env",    None,         True,  "cand"),
        (_sp.HOME,         "/alpha/.npmrc",  None,         True,  "/alpha/.npmrc"),
        (_sp.CWD,          "/alpha/.env",    "/bravo",     True,  "/bravo"),
        (_sp.SYMLINK,      "/alpha/.env",    "/bravo/ln",  True,  "/bravo/ln"),
        (_sp.GLOB,         "/alpha/.npmrc",  "/bravo/.*",  False, "/bravo/.*"),
        (_sp.GLOB_SYMLINK, "/alpha/.npmrc",  "/bravo/.*",  False, "/alpha/.npmrc"),
    ]
    for origin, path, via, literally, names in ORIGINS:
        sentence = _sp.match_sentence(
            _sp.Protection(".env", path, origin, via), "cand")
        s.check("origin %s says literal=%s" % (origin, literally),
                "did NOT match" not in sentence, literally)
        s.check("origin %s prints no None" % origin, "None" in sentence, False)
        s.check_in("origin %s names what it reached through" % origin,
                   names, sentence)
        s.check("origin %s needle sits in exactly one field" % origin,
                sum(1 for f in (path, via) if f and names in f),
                0 if names == "cand" else 1)


def _read_is_rewritten_not_refused(s, root):
    # ── KL-FILE: Read is rewritten, not refused ─────────────────────────────
    v = drive(read(os.path.join(root, ".env")))
    s.check("KL-FILE Read rewrites", v.kind, "rewrite")
    if v.updated:
        view = v.updated.get("file_path", "")
        s.check("KL-FILE view path differs", view != os.path.join(root, ".env"), True)
        body = open(view).read() if os.path.isfile(view) else ""
        s.check("KL-FILE view carries names", "STRIPE_KEY" in body, True)
        s.check("KL-FILE view carries NO value", DECOY["stripe"] in body, False)
        s.check("KL-FILE view carries NO url password", DECOY["generic"] in body, False)

    # a private key has no key/value shape, so it yields no names at all
    v = drive(read(os.path.join(root, "id_ed25519")))
    s.check("KL-FILE pem rewrites", v.kind, "rewrite")
    if v.updated:
        body = open(v.updated["file_path"]).read()
        s.check("KL-FILE pem yields no names", "no names could be read" in body, True)
        s.check("KL-FILE pem leaks no material", "b3BlbnNzaC1r" in body, False)

    s.check("KL-FILE Read of example is silent",
            drive(read(os.path.join(root, ".env.example"))).kind, "silent")


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
