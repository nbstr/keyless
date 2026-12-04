"""Contract: payload in, decision out, for every check.

Four case classes per check, which is the minimum that proves anything:
it fires · it is silent when the act is not there · it is silent on a
LOOK-ALIKE (the act named rather than performed) · the message says something
the reader can act on.

The look-alike rows are the expensive ones to omit. A guard that fires on a
commit message about `.env`, or on a runbook explaining `op read`, is a guard
its owner disables — and then it protects nothing at all.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import (DECOY, VENDOR_DECOYS, Suite, bash, drive, fixtures,
                     read, write)


def run():
    s = Suite("contract")
    root = fixtures()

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

    # ── KL-FILE: silent when the act is elsewhere ───────────────────────────
    for cmd in ("cat .env.example",
                "cat README.md",
                "ls -la .env",
                "stat .env",
                "rm .env",
                "touch .env",
                "test -f .env && echo yes",
                "keyless run -s DATABASE_URL -- psql"):
        s.check("KL-FILE silent: %s" % cmd, drive(bash(cmd)).kind, "silent")

    # ── KL-FILE: look-alikes — the act NAMED, not performed ─────────────────
    for cmd in ('git commit -m "fix .env loading in the app"',
                'echo "remember to add .env to .gitignore"',
                "echo .env >> .gitignore",
                'printf "%s\\n" "the .env file is generated"'):
        s.check("KL-FILE look-alike: %s" % cmd, drive(bash(cmd)).kind, "silent")

    # a heredoc writing a runbook that MENTIONS the command
    doc = "cat <<'EOF' > runbook.md\nDo not run: cat .env\nEOF"
    s.check("KL-FILE heredoc mention", drive(bash(doc)).kind, "silent")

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

    # ── KL-VAULT: fires, across stores ──────────────────────────────────────
    for cmd in ("op read op://vault/item/field",
                "op item get github --fields label=token",
                "infisical secrets",
                "infisical secrets get DATABASE_URL",
                "infisical export --format=dotenv",
                "vault kv get secret/app",
                "doppler secrets",
                "aws secretsmanager get-secret-value --secret-id prod/db",
                "gcloud secrets versions access latest --secret=api-key",
                "az keyvault secret show --name apikey --vault-name kv",
                "security find-generic-password -s keyless -a TOKEN -w",
                "bw get password github",
                "aws ssm get-parameter --name /a/b --with-decryption",
                "kubectl get secret db -o yaml",
                # A flag that may or may not consume the next word truncates the
                # verb path back to bare `secrets`, which prints everything. The
                # truncation must fail toward blocking, not toward silence.
                "infisical secrets --env prod get DB_URL",
                # Rows added after reading each CLI's own help output. Every one
                # of these prints a credential and none was blocked before.
                "infisical dynamic-secrets",
                "infisical dynamic-secrets lease create --lease-id abc",
                "infisical ssh issue-credentials --templateName t",
                "infisical token renew",
                "infisical service-token create",
                "pass-cli item totp github",
                "pass-cli inject -i template.env",
                "pass-cli personal-access-token create",
                "op document get deploy-key",
                # Rows measured against `op` 2.39.0: each prints a credential.
                "op item create --vault company --reveal -",
                "op item edit demo --reveal 'password[password]='",
                "op service-account create agent --vault company:read_items",
                "op connect token create agent --server dev --vault company",
                "vault print token",
                "doppler secrets get STRIPE_KEY",
                "doppler secrets download --no-file",
                "aws secretsmanager batch-get-secret-value --secret-id-list a b",
                "security dump-keychain -d",
                "heroku config",
                "heroku config:get DATABASE_URL",
                "railway variables",
                "pass work/github",
                "gopass work/github",
                "bw get item github",
                "keyring get svc user",
                # `-ojson` with no separator, and `-ws` with the password flag
                # clustered ahead of another flag. Both parse, and both used to
                # walk past the flag condition.
                "kubectl get secret db -ojson",
                "security find-generic-password -ws keyless",
                # The subcommand that reads ~/.claude.json on the agent's
                # behalf. KL-FILE already refuses a direct read of that file;
                # this is the door beside it, and it printed a live token.
                "claude mcp get 1up"):
        s.check("KL-VAULT fires: %s" % cmd[:38], drive(bash(cmd)).kind, "deny")

    # ── KL-VAULT: a reader inside a DOUBLE-QUOTED substitution ─────────────
    #
    # `echo "$(op read …)"` is the same read as `echo $(op read …)`; the quotes
    # change how the shell splits the RESULT, never whether the reader runs. The
    # quote-stripped view blanks the whole span, so the statement scan never sees
    # the reader — the spelling that leaks the value is the one that passed.
    # KL-FILE already reads quoted substitutions (`echo "$(cat .env)"`); this
    # check has to read them the same way.
    for cmd in ('echo "$(op read op://vault/item/field)"',
                'printf %s "$(op read op://vault/item/field)"',
                'T="$(op read op://vault/item/field)"',
                'curl -H "Authorization: Bearer $(op read op://vault/item/field)" https://x',
                'echo "$(infisical secrets get TOKEN --plain)"',
                'echo "`op read op://vault/item/field`"'):
        s.check("KL-VAULT fires quoted: %s" % cmd[:34], drive(bash(cmd)).kind, "deny")

    # ── KL-VAULT: the safe sibling verb stays open ──────────────────────────
    for cmd in ("op signin",
                "op item list",
                # The write form that keeps the value off the command line:
                # a template on stdin, and no `--reveal`.
                "op item create --vault company -",
                "op vault get company",
                "infisical secrets set FOO=bar",
                "doppler secrets set FOO=bar",
                "vault kv put secret/app foo=bar",
                "security find-generic-password -s keyless -a TOKEN",
                "kubectl get secret db",
                "aws ssm get-parameter --name /a/b",
                # Every other `claude` verb must stay open, or the gate blocks
                # the working path and gets uninstalled. `mcp list` names the
                # servers and prints no env; `mcp add` writes and prints
                # nothing; `-p` never reaches a verb path at all.
                "claude mcp list",
                "claude mcp add 1up -- bun server.ts",
                "claude mcp remove 1up -s user",
                "claude -p 'what changed'",
                "claude mcp get --help"):
        s.check("KL-VAULT silent: %s" % cmd[:38], drive(bash(cmd)).kind, "silent")

    # ── KL-VAULT: a kubectl TYPE that is not a literal, or not where the generic
    # path looks ─────────────────────────────────────────────────────────────
    #
    # Measured on a real session: a loop calling `kubectl get $2 …` read
    # production Secrets while the literal spelling was refused. A type decided
    # at run time cannot be proven not to be `secret`, so it is read as one.
    # The rest are the same act with the type somewhere the verb-path rule did
    # not look: behind a flag, in a comma list, in a TYPE/NAME pair, in another
    # case, behind `porter kubectl`, or fetched by URL.
    for cmd in ("kubectl get $2 db -o yaml",
                'kubectl get "$2" db -o json',
                "kubectl get ${KIND} db -o yaml",
                "kubectl get $(echo secret) db -o yaml",
                "kubectl get `echo secret` db -o yaml",
                "for r in secret cm; do kubectl get $r x -n prod -o json; done",
                "f(){ kubectl get $2 $3 -n $1 -o json | python3 -c 'x'; }; f p secret a",
                "echo secret | xargs -I{} kubectl get {} db -o yaml",
                "kubectl $VERB secret db -o yaml",
                "kubectl -n prod get secret db -o yaml",
                "kubectl get -n prod secret db -o yaml",
                "kubectl --context prod get secrets -o json",
                "kubectl get -o yaml -- secret db",
                "kubectl get cm,secret -o yaml",
                "kubectl get pod/a secret/b -o yaml",
                "kubectl get Secret db -o yaml",
                "kubectl get SECRETS -A -o json",
                "kubectl get secrets.v1. db -o yaml",
                "kubectl get se\\cret db -o yaml",
                'kubectl get "sec"ret db -o yaml',
                # An unknown flag before the type may or may not eat the next
                # word; the reading that finds a Secret wins.
                "kubectl get --weird val secret db -o yaml",
                "kubectl --weird val get secret db -o yaml",
                "kubectl get secret db --template={{.data}}",
                "kubectl get --raw /api/v1/namespaces/default/secrets/db",
                "kubectl get --raw=/api/v1/namespaces/default/secrets",
                "kubectl get --raw $URL",
                "kubectl edit secret db",
                "kubectl edit $2 db",
                "kubectl apply view-last-applied secret/db",
                "porter kubectl -- get secret db -o yaml",
                "porter kubectl --project 1 --cluster 5281 -- get $R db -o json"):
        s.check("KL-VAULT fires kubectl: %s" % cmd[:34], drive(bash(cmd)).kind, "deny")

    # The same verbs on a type that is provably not a Secret, and on a Secret
    # rendered in a form that carries no value, stay open.
    for cmd in ("kubectl get pod $P -o yaml",
                "kubectl get $2 db",
                "kubectl get $2 db -o name",
                "kubectl describe $2 db",
                "kubectl get all -A -o yaml",
                "kubectl get pods,svc -o wide",
                "kubectl get deploy/web -o yaml",
                "kubectl -n prod get configmap app -o yaml",
                "kubectl get configmap secret-config -o yaml",
                "kubectl get --weird val pods -o yaml",
                "kubectl get --raw /api/v1/namespaces/default/pods",
                "kubectl edit deployment web",
                "kubectl apply view-last-applied deploy/web",
                "kubectl get secret --help",
                "porter kubectl --print-kubeconfig",
                "porter kubectl --project 1 --cluster 5281 -- get pods -n default -o yaml",
                'git commit -m "kubectl get $2 -o yaml read the secret"'):
        s.check("KL-VAULT silent kubectl: %s" % cmd[:34], drive(bash(cmd)).kind, "silent")

    # ── KL-VAULT: look-alikes ───────────────────────────────────────────────
    for cmd in ('git commit -m "document op read usage"',
                'echo "use op read to fetch it"',
                "grep -rn 'op read' docs/",
                'git commit -m "wrap claude mcp get in keyless"'):
        s.check("KL-VAULT look-alike: %s" % cmd[:38], drive(bash(cmd)).kind, "silent")

    # ── KL-VAULT: arithmetic is not a command ───────────────────────────────
    #
    # `$(( … ))` and `(( … ))` hold variables and operators. Read as command
    # substitution / a subshell, `pass=$((pass + 1))` — a bash counter — was a
    # statement headed `pass` with the verb `+`, refused as a password-manager
    # read. That is the false positive that makes a pack get uninstalled.
    for cmd in ("echo $((pass + 1))",
                "pass=0; pass=$((pass + 1))",
                'echo "$((pass + 1))"',
                "(( pass += 1 ))",
                "let pass+=1",
                'echo "pass"',
                "echo $(( $(echo $((pass+1))) ))"):
        s.check("KL-VAULT arithmetic silent: %s" % cmd[:34], drive(bash(cmd)).kind, "silent")

    # ...but a COMMAND inside arithmetic is still a command, and a `$((` whose
    # parentheses do not close as `))` is a command substitution with a subshell
    # in it — bash reads it that way, so this does too.
    for cmd in ("echo $(( $(pass show y) + 1 ))",
                "echo $(( `pass show y` + 1 ))",
                "(( $(pass show y) > 0 ))",
                "echo $((pass show y) )",
                "((pass++)); pass show z",
                "( pass show z )"):
        s.check("KL-VAULT inside arithmetic fires: %s" % cmd[:26], drive(bash(cmd)).kind, "deny")

    # ── KL-VAULT: through the job queue ─────────────────────────────────────
    #
    # `cq run [flags] -- <cmd>` runs <cmd>; every heavy command on this machine
    # goes through it. Its head was `cq`, so every head-anchored gate was blind
    # to the child: a print verb, `env`, a nested `keyless run` child.
    for cmd in ("cq run -- pass show x",
                "cq run --kind vitest -- pass show x",
                "cq run -- sudo pass show x",
                "cq run -- keyless run -s X -- pass show y"):
        s.check("KL-VAULT through cq run fires: %s" % cmd[:30], drive(bash(cmd)).kind, "deny")
    for cmd in ("cq status", "cq run -- pass ls", "cq run -- pnpm test"):
        s.check("KL-VAULT through cq run silent: %s" % cmd[:30], drive(bash(cmd)).kind, "silent")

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

    # ── KL-ENVVAR: advisory only ────────────────────────────────────────────
    s.check("KL-ENVVAR warns", drive(bash("echo $GITHUB_TOKEN")).kind, "warn")
    s.check("KL-ENVVAR warns on braces", drive(bash("echo ${STRIPE_SECRET}")).kind, "warn")
    s.check("KL-ENVVAR warns on printenv NAME",
            drive(bash("printenv GITHUB_TOKEN")).kind, "warn")
    s.check("KL-ENVVAR silent on PATH", drive(bash("echo $PATH")).kind, "silent")
    s.check("KL-ENVVAR silent on PWD", drive(bash("echo $PWD")).kind, "silent")
    s.check("KL-ENVVAR silent on non-printer", drive(bash("test -n $API_TOKEN")).kind, "silent")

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

    # ── KL-HEREDOC: the KL-WRITE act, spelled as a command ──────────────────
    #
    # Every destination here is deliberately NOT a protected name. `cat > x.env
    # <<EOF` is refused by KL-FILE — which reads `cat` plus a `.env` operand as a
    # credential read — so a row written that way is green whatever this check
    # does. Each row asserts the CHECK ID in the message for the same reason: a
    # verdict alone cannot say which gate produced it.
    for cmd, kind, why in (
            ("cat > app.conf <<'EOF'\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "redirect before the opener"),
            ("cat <<'EOF' > app.conf\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "redirect after the opener"),
            ("cat >> app.conf <<'EOF'\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "an append redirect"),
            ("cat <<-EOF > app.conf\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "the tab-stripping opener"),
            ("cat <<EOF > app.conf\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "an unquoted delimiter"),
            ("cat > deploy.sh <<'EOF'\nexport STRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "a shell script destination"),
            ("cat > app.ts <<'EOF'\nconst k = \"%s\";\nEOF" % DECOY["aws_key"],
             "deny", "a vendor shape into source"),
            ("cat > app.ts <<'EOF'\nconst password = \"%s\";\nEOF" % DECOY["generic"],
             "warn", "a name-keyed match into source"),
            ("node <<'EOF'\nconst k = \"%s\";\nEOF" % DECOY["aws_key"],
             "warn", "no redirect, so the destination is stdin"),
            ("cat > notes.md <<'EOF'\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "warn", "an allowed destination downgrades the refusal"),
            ("cat > app.conf <<'EOF'\nSTRIPE_KEY=${STRIPE_KEY}\nEOF",
             "silent", "a reference is not a literal"),
            ("cat > app.conf <<'EOF'\nDEBUG=true\nEOF",
             "silent", "nothing credential-shaped"),
            ("cat > runbook.txt <<'EOF'\nRun the deploy on the box.\nEOF",
             "silent", "prose is not a credential")):
        v = drive(bash(cmd, cwd=root))
        s.check("KL-HEREDOC %s (%s)" % (kind, why), v.kind, kind)
        if kind != "silent":
            s.check_in("KL-HEREDOC owns that verdict (%s)" % why,
                       "[KL-HEREDOC]", v.message)

    # The stdin remedy prescribes `sh -c`; it must also keep the value out of the
    # inner command's argv, or it teaches the leak it was written to prevent.
    v = drive(bash("node <<'EOF'\nconst k = \"%s\";\nEOF" % DECOY["aws_key"], cwd=root))
    s.check_in("KL-HEREDOC stdin remedy keeps the value out of argv",
               "--variable %NAME --expand-header", v.message)

    # A heredoc body must reach the check WHOLE. Truncating it at the first line
    # would keep every row above green while missing a literal further down.
    v = drive(bash("cat > app.conf <<'EOF'\nA=1\nB=2\nC=3\nSTRIPE_KEY=%s\nEOF"
                   % DECOY["stripe"], cwd=root))
    s.check("KL-HEREDOC reads past the first body line", v.kind, "deny")

    # An UNTERMINATED heredoc still carries its body into the tool call.
    v = drive(bash("cat > app.conf <<'EOF'\nSTRIPE_KEY=%s" % DECOY["stripe"], cwd=root))
    s.check("KL-HEREDOC reads an unterminated body", v.kind, "deny")

    # ── reading the DESTINATION off the opener ──────────────────────────────
    #
    # Every row is the same body into the same kind of file, spelled differently.
    # A destination read wrongly is silent in both directions: the wrong file's
    # reader class picks the wrong tier, and no failure says so.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from keyless_hooks.checks.heredoc_write import _destination
    for opener, want, why in (
            ("cat > app.conf <<'EOF'", "app.conf", "operator and operand apart"),
            ("cat >app.conf <<'EOF'", "app.conf", "operand glued to the operator"),
            ("cat >> app.conf <<'EOF'", "app.conf", "an append"),
            ("cat 1> app.conf <<'EOF'", "app.conf", "an explicit stdout descriptor"),
            ("cat <<'EOF' > app.conf", "app.conf", "the redirect after the opener"),
            ("cat > 'my file.conf' <<'EOF'", "my file.conf", "a quoted path with a space"),
            ("cat 2> err.log > app.conf <<'EOF'", "app.conf",
             "stderr first — it names where ERRORS go, not the body"),
            ("cat <<'EOF' >&2", "", "a descriptor duplication names no file"),
            ("cat <<'EOF' &> all.log", "",
             "and neither does the both-streams form"),
            ("cat <<'EOF' >>&1", "", "nor a malformed one, by backtracking"),
            ("node <<'EOF'", "", "no redirect at all"),
            ("cat <<'EOF' | tee app.conf", "",
             "a destination named by a program is not a redirect")):
        s.check("KL-HEREDOC destination: %s" % why, _destination(opener), want)

    # And the tier really follows what that read returned: stderr going to a
    # `.log` must not decide the verdict for a body landing in a `.conf`.
    v = drive(bash("cat 2> err.log > app.conf <<'EOF'\nSTRIPE_KEY=%s\nEOF"
                   % DECOY["stripe"], cwd=root))
    s.check("KL-HEREDOC judges the stdout destination, not the stderr one",
            v.kind, "deny")

    # The BODY is what is judged, not the command line around it. The same
    # literal outside a heredoc is KL-ASSIGN's, and the same command with the
    # literal removed is nobody's — so a row that passed because the text merely
    # appeared somewhere would fail one of these two.
    v = drive(bash("cat > app.conf <<'EOF'\nnothing here\nEOF\n# %s" % DECOY["stripe"],
                   cwd=root))
    s.check("KL-HEREDOC judges the body, not the surrounding text", v.kind, "silent")

    # The two views of a heredoc must stay the same set. `strip_heredocs` blanks
    # exactly the spans `heredocs()` reports, so a body can never become visible
    # to an act-detection trigger by accident.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from keyless_hooks import shellview as _sv
    _cmd = "cat > x <<'EOF'\ncat .env\nEOF\necho done"
    _blanked = _sv.strip_heredocs(_cmd)
    s.check("strip_heredocs preserves length", len(_blanked), len(_cmd))
    s.check("strip_heredocs blanks exactly what heredocs() reports",
            [_blanked[a:b].strip() for doc in _sv.heredocs(_cmd) for a, b in doc.spans],
            [""])
    s.check("heredocs() reports the body it blanked",
            [doc.body for doc in _sv.heredocs(_cmd)], ["cat .env"])

    # ── every vendor pattern must match ITS OWN instance ────────────────────
    # By KIND, and through `scan` rather than through a rewrite: a rewrite can be
    # produced by the generic NAME=<opaque> rule while the vendor pattern matches
    # nothing at all. That is exactly what happened — `ghp_` + 34 characters is
    # two short of the real format, and the test was green for the wrong reason.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from keyless_hooks import fingerprint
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

    # ── the never-allow invariant ───────────────────────────────────────────
    for payload in (bash("cat .env"), bash("env"), read(os.path.join(root, ".env")),
                    write(os.path.join(root, "o.env"), "T=%s" % DECOY["github_pat"]),
                    bash("ls")):
        s.check("never emits allow", drive(payload).kind == "allow", False)

    # ── operator levers ─────────────────────────────────────────────────────
    s.check("KEYLESS_HOOKS_DISABLE silences everything",
            drive(bash("cat .env"), env={"KEYLESS_HOOKS_DISABLE": "1"}).kind, "silent")
    v = drive(bash("cat .env"), env={"KEYLESS_HOOKS_OBSERVE": "1"})
    s.check("observe mode does not deny", v.kind, "warn")
    s.check_in("observe mode says so", "[observe]", v.message)

    # ── PostToolUse is a detector, never a censor ───────────────────────────
    v = drive({"hook_event_name": "PostToolUse", "tool_name": "Bash",
               "tool_input": {"command": "./print.sh"},
               "tool_response": {"stdout": "TOKEN=%s\n" % DECOY["github_pat"]},
               "cwd": root})
    s.check("KL-SEEN warns on output", v.kind, "warn")
    s.check("KL-SEEN does not echo the value", DECOY["github_pat"] in v.message, False)

    # ── KL-DEST: the DESTINATION is a credential file ───────────────────────
    #
    # KL-WRITE asks what is in the text; this asks what the text lands on. The
    # two are independent, and the gap between them is the whole reason this
    # check exists: an edit that changes a hostname inside a `.env` carries no
    # credential literal, so KL-WRITE is silent by design — and the host still
    # copies every other line of that file, verbatim, into ~/.claude/file-history/.
    # So every "fires" row below deliberately writes INNOCENT text.
    def edit(path, old="HOST=old", new="HOST=new", cwd=None):
        return {"hook_event_name": "PreToolUse", "tool_name": "Edit",
                "tool_input": {"file_path": path, "old_string": old,
                               "new_string": new},
                "cwd": cwd or root, "session_id": "test-session"}

    for path in (os.path.join(root, ".env"),
                 os.path.join(root, "prod.env"),
                 os.path.join(root, ".npmrc"),
                 os.path.join(root, "nested", "app", ".env"),
                 os.path.join(root, "packages", "prisma-db", ".env")):
        s.check("KL-DEST fires: Edit %s" % os.path.basename(path),
                drive(edit(path)).kind, "deny")

    s.check("KL-DEST fires: Write over an existing credential file",
            drive(write(os.path.join(root, ".env"), "HOST=new\n")).kind, "deny")
    s.check("KL-DEST fires: MultiEdit",
            drive({"hook_event_name": "PreToolUse", "tool_name": "MultiEdit",
                   "tool_input": {"file_path": os.path.join(root, ".env"),
                                  "edits": [{"old_string": "HOST=old",
                                             "new_string": "HOST=new"}]},
                   "cwd": root, "session_id": "test-session"}).kind, "deny")
    s.check("KL-DEST fires: NotebookEdit via notebook_path",
            drive({"hook_event_name": "PreToolUse", "tool_name": "NotebookEdit",
                   "tool_input": {"notebook_path": os.path.join(root, ".env"),
                                  "new_source": "HOST=new"},
                   "cwd": root, "session_id": "test-session"}).kind, "deny")

    # A relative destination, resolved against the payload's cwd. The absolute
    # form is the one every other row uses, and a matcher can pass on it while
    # failing on the spelling an agent actually writes.
    s.check("KL-DEST fires: a relative destination",
            drive(edit(".env")).kind, "deny")

    # A symlink onto a credential file. `expansions` walks realpath, and this is
    # the row that proves it: the NAME here is protected by nothing.
    if os.path.islink(os.path.join(root, "config-link")):
        s.check("KL-DEST fires: through a symlink whose own name is innocent",
                drive(edit(os.path.join(root, "config-link"))).kind, "deny")

    # An unresolvable protected path. "I could not look" and "there is nothing
    # there" are the same empty answer from a filesystem test, and only one of
    # them is safe — the tilde bug that cost `file_read` a whole block.
    v = drive({"hook_event_name": "PreToolUse", "tool_name": "Edit",
               "tool_input": {"file_path": "$SOMEWHERE/prod.env",
                              "old_string": "a", "new_string": "b"},
               "cwd": root, "session_id": "test-session"})
    s.check("KL-DEST fires: an unresolvable protected path", v.kind, "deny")
    s.check_in("KL-DEST says it could not resolve it", "unresolvable path", v.message)

    # ── KL-DEST stops where the copy stops, and KL-WRITE keeps its repair ────
    #
    # These two rows are the seam between the checks, and they are the rows that
    # caught this check denying too widely on its first run. A write CREATING a
    # protected path copies nothing — there is no prior content — so KL-DEST has
    # no opinion, and KL-WRITE's rewrite survives to do the useful thing:
    # the write lands, the secret does not. A deny here returns above KL-WRITE
    # and throws that away, handing back a refusal instead of a working file.
    fresh = os.path.join(root, "brand-new.env")
    if os.path.exists(fresh):
        os.unlink(fresh)
    s.check("KL-DEST silent: a protected path that does not exist yet",
            drive(write(fresh, "HOST=new\n")).kind, "silent")
    v = drive(write(fresh, "STRIPE_KEY=%s\n" % DECOY["stripe"]))
    s.check("KL-WRITE still rewrites a literal into a NEW protected file",
            v.kind, "rewrite")
    s.check("KL-DEST did not swallow that rewrite",
            DECOY["stripe"] in str(v.updated), False)

    # ── KL-DEST: silent when the destination is not a credential file ───────
    for path in ("README.md", "src/app.ts", "package.json", "docs/setup.md",
                 "logs/.env/notes.txt"):
        s.check("KL-DEST silent: Edit %s" % path,
                drive(edit(os.path.join(root, path))).kind, "silent")

    # The allow list wins, and cannot be shadowed by a broader protected glob.
    # `.env.example` is matched by `.env.*`; editing one is ordinary work.
    for path in (".env.example", ".env.sample", ".env.template"):
        s.check("KL-DEST silent: allowed look-alike %s" % path,
                drive(edit(os.path.join(root, path))).kind, "silent")

    # The language idioms. `*.env` is the loosest entry in the protected list and
    # these are the strings it was measured refusing for no reason.
    for path in ("process.env", "import.meta.env"):
        s.check("KL-DEST silent: idiom %s" % path,
                drive(edit(os.path.join(root, path))).kind, "silent")

    # ── KL-DEST: look-alikes — the file NAMED, never written ────────────────
    s.check("KL-DEST look-alike: a source file that MENTIONS the path",
            drive(edit(os.path.join(root, "src", "config.ts"),
                       old="const p = 'nope'",
                       new="const p = '.env'")).kind, "silent")
    s.check("KL-DEST look-alike: prose about editing one",
            drive(edit(os.path.join(root, "README.md"),
                       old="x", new="Copy .env.example to .env.")).kind, "silent")

    # ── KL-DEST: empty parse is no opinion, never an approval ───────────────
    for ti in ({}, {"file_path": ""}, {"file_path": ["/x/.env"]},
               {"file_path": None}):
        v = drive({"hook_event_name": "PreToolUse", "tool_name": "Edit",
                   "tool_input": ti, "cwd": root, "session_id": "test-session"})
        s.check("KL-DEST empty parse is silent: %r" % ti, v.kind, "silent")
        s.check("KL-DEST empty parse never allows: %r" % ti,
                v.kind == "allow", False)

    # ── KL-DEST: the message is a prompt, not an error code ─────────────────
    #
    # STRIPE_KEY is declared in a throwaway keyless config here so the message
    # legitimately offers the `keyless run -s` route for it — the remedy is
    # per name (see test_daemon_advice), and a name declared nowhere gets a
    # plain "keyless does not serve this" instead, never the run command.
    dest_cfg = harness.keyless_config(
        os.path.join(harness._state_dir(), "kl-dest-cfg", "config.json"),
        secrets=["STRIPE_KEY"])
    v = drive(edit(os.path.join(root, ".env")), env={"KEYLESS_CONFIG": dest_cfg})
    s.check("KL-DEST message fires as a deny", v.kind, "deny")
    s.check_in("KL-DEST names itself", "[KL-DEST]", v.message)
    s.check_in("KL-DEST names the pattern that matched", "`.env`", v.message)
    s.check_in("KL-DEST names WHERE the copy goes", "file-history", v.message)
    s.check_in("KL-DEST names the runnable alternative", "sed -i", v.message)
    s.check_in("KL-DEST names the keyless route", "keyless run -s STRIPE_KEY", v.message)
    s.check_in("KL-DEST names the explicit no-op exit", "allowed", v.message)
    s.check_in("KL-DEST names what the copy would contain", "STRIPE_KEY", v.message)
    s.check("KL-DEST leaks no value", DECOY["stripe"] in v.message, False)
    s.check("KL-DEST leaks no value on stdout", DECOY["stripe"] in v.stdout, False)

    # ── KL-DEST: registered, and registered as a block ──────────────────────
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))))
    from keyless_hooks import registry as _reg
    _rows = {cid: (event, tier) for cid, event, tier, _run in _reg.all_checks()}
    s.check("KL-DEST is registered", "KL-DEST" in _rows, True)
    s.check("KL-DEST is registered on PreToolUse",
            _rows.get("KL-DEST", (None, None))[0], "PreToolUse")
    s.check("KL-DEST is registered at BLOCK",
            _rows.get("KL-DEST", (None, None))[1], _reg.BLOCK)

    # ── no message ever carries a value ─────────────────────────────────────
    leaky = []
    for payload in (bash("cat .env"), read(os.path.join(root, ".env")),
                    bash("cat %s/.env" % root),
                    bash("export GITHUB_TOKEN=%s" % DECOY["github_pat"]),
                    bash("DB=postgres://a:%s@h/d ./run.sh" % DECOY["generic"]),
                    write(os.path.join(root, "o.env"), "T=%s" % DECOY["stripe"])):
        v = drive(payload)
        for value in DECOY.values():
            if value in v.stdout:
                leaky.append(value[:12])
    s.check("no verdict prints a decoy value", leaky, [])

    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
