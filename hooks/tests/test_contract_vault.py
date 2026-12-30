"""Contract for KL-VAULT: a secret-store reader refused, its siblings open.

One of the modules `test_contract.py` was split into; that file's docstring
carries the four case classes every one of them keeps to.
"""

import harness
from harness import Suite, bash, drive


def run():
    s = Suite("contract-vault")
    _fires_across_stores(s)
    _fires_inside_a_quoted_substitution(s)
    _fires_when_a_substitution_prints_the_program(s)
    _a_redirect_is_not_part_of_the_verb(s)
    _the_safe_sibling_verb_stays_open(s)
    _kubectl_type_that_is_not_a_literal(s)
    _look_alikes(s)
    _arithmetic_is_not_a_command(s)
    _through_the_job_queue(s)
    _the_message_is_a_prompt_not_an_error_code(s)
    return s


def _fires_across_stores(s):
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


def _fires_inside_a_quoted_substitution(s):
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


def _fires_when_a_substitution_prints_the_program(s):
    # ── KL-VAULT: a reader a literal printer hands a shell through a substitution
    #
    # `piped.py` reads `echo '<verb>' | sh`. The same program reaches a shell
    # with no pipe: as the command word, `$(echo <verb>)`; as the code `eval` or
    # `sh -c` is handed, `eval "$(echo <verb>)"`; and as the file a shell or
    # `source` reads, `sh <(echo <verb>)`. Reported 2026-12-21 with `eval`
    # named; every row below was allowed after the pipe fix landed.
    for cmd in ('eval "$(echo infisical secrets get FOO)"',
                "eval $(echo op read op://vault/item/field)",
                "eval `echo op read op://vault/item/field`",
                "$(echo op read op://vault/item/field)",
                'bash -c "$(printf \'op read op://vault/item/field\')"',
                "sh <(echo op read op://vault/item/field)",
                "bash < <(echo op read op://vault/item/field)",
                "source <(echo op read op://vault/item/field)",
                ". <(printf 'op read %s' op://vault/item/field)"):
        s.check("KL-VAULT fires substituted: %s" % cmd[:36], drive(bash(cmd)).kind, "deny")
    # CONTROLS: a substitution whose output is data, and the everyday `eval` of
    # a program built at run time — refusing those blocks the working path.
    for cmd in ('eval "$(brew shellenv)"',
                "$(which python3) script.py",
                'git commit -m "$(echo op read x)"',
                "diff <(echo op read x) notes.txt",
                "eval \"$(echo echo hi)\"",
                "sh <(echo 'op item list')"):
        s.check("KL-VAULT silent substituted: %s" % cmd[:34], drive(bash(cmd)).kind, "silent")


def _a_redirect_is_not_part_of_the_verb(s):
    # ── KL-VAULT: a redirect after the verb ─────────────────────────────────
    #
    # The shell removes a redirect from the argv. Read as a subcommand word it
    # made the verb path `variables 2>/dev/null`, which the end-anchored rows
    # never match, so the spelling that hides stderr printed stdout's table.
    for cmd in ("railway variables 2>/dev/null",
                "railway variables >out.txt",
                "railway variables > out.txt",
                "railway variables 2>&1",
                "infisical secrets 2>&1",
                "doppler secrets >/dev/stderr",
                "heroku config &>/dev/null"):
        s.check("KL-VAULT fires past a redirect: %s" % cmd[:34], drive(bash(cmd)).kind, "deny")
    for cmd in ("railway status 2>/dev/null", "op item list >items.txt"):
        s.check("KL-VAULT silent past a redirect: %s" % cmd[:34], drive(bash(cmd)).kind,
                "silent")


def _the_safe_sibling_verb_stays_open(s):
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


def _kubectl_type_that_is_not_a_literal(s):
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


def _look_alikes(s):
    # ── KL-VAULT: look-alikes ───────────────────────────────────────────────
    for cmd in ('git commit -m "document op read usage"',
                'echo "use op read to fetch it"',
                "grep -rn 'op read' docs/",
                'git commit -m "wrap claude mcp get in keyless"'):
        s.check("KL-VAULT look-alike: %s" % cmd[:38], drive(bash(cmd)).kind, "silent")


def _arithmetic_is_not_a_command(s):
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


def _through_the_job_queue(s):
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


def _the_message_is_a_prompt_not_an_error_code(s):
    # ── KL-VAULT: the message is a prompt, not an error code ────────────────
    #
    # The fourth case class. The three above read `.kind` only, so until these
    # arms the whole refusal TEXT was asserted by nothing — an operator handed
    # it has to be able to finish the job the gate just stopped, and a check
    # that only proves a deny happened cannot see a message that says so and
    # nothing else.
    #
    # Each arm names a property, never the sentence that carries it, so a
    # reworded refusal that still answers the same question stays green and only
    # a refusal that stops answering it reds. Two shapes are read, because the
    # table has two: a row whose third element is empty, where the whole remedy
    # is the shared recipes, and a row that carries an adjacent verb.

    # ── a row with no adjacent verb: the recipes are the whole remedy ───────
    v = drive(bash("infisical secrets get DATABASE_URL"))
    s.check("KL-VAULT message fires as a deny", v.kind, "deny")
    s.check_in("KL-VAULT names itself", "[KL-VAULT]", v.message)
    # The verb path, truncated to two words. The operator has to know WHICH of
    # a store's verbs was refused to pick another one.
    s.check_in("KL-VAULT names the verb it refused",
               "`infisical secrets get` prints a plaintext credential", v.message)
    s.check_in("KL-VAULT names where the value would have landed",
               "in this transcript, in the scrollback, and in any log that "
               "captures tool output", v.message)
    # The working path. Without this the refusal is a wall: the agent either
    # stops, or starts hunting for the spelling that gets through.
    s.check_in("KL-VAULT names the runnable route",
               "keyless run -s <NAME> -- <the command you were going to run>",
               v.message)
    s.check_in("KL-VAULT names the presence check that prints no value",
               'echo "set, ${#A} chars"', v.message)
    s.check_in("KL-VAULT names how to find a servable name",
               "`keyless items` lists the names keyless can resolve", v.message)
    # The dead end, stated. An agent that is not told the gate has no bypass
    # spends its next turns looking for one.
    s.check_in("KL-VAULT closes off the search for a spelling that passes",
               "There is no flag on this gate and no spelling of the print verb "
               "that passes", v.message)
    # The exemption route, and who owns it.
    s.check_in("KL-VAULT names where the rule can be changed",
               "~/.config/keyless/hooks.json", v.message)
    s.check_in("KL-VAULT says the session cannot change it itself",
               "not writable from inside a session", v.message)
    # A row whose alternative is empty must not leave the sentence that
    # introduces one standing over nothing.
    s.check("KL-VAULT offers no adjacent verb when the row carries none",
            "The verb beside this one" in v.message, False)

    # ── a row that carries an adjacent verb ────────────────────────────────
    v = drive(bash("claude mcp get 1up"))
    s.check("KL-VAULT alternative message fires as a deny", v.kind, "deny")
    s.check_in("KL-VAULT introduces the adjacent verb",
               "The verb beside this one that answers the adjacent question and "
               "prints no value:", v.message)
    # On its own indented line, so it can be copied and run as it stands.
    s.check_in("KL-VAULT names the adjacent verb as a runnable line",
               "\n    claude mcp list\n", v.message)
    s.check_in("KL-VAULT still names the keyless route beside the adjacent verb",
               "keyless run -s <NAME> -- <the command you were going to run>",
               v.message)

    # ── the verb is named, and the operand is not ──────────────────────────
    #
    # `pass-cli totp generate <base32-seed>` takes the credential as a
    # POSITIONAL argument, which is why the message shows two words of the verb
    # path and never the raw arguments. The pair is one property: the operator
    # learns which verb was refused WITHOUT the refusal printing what was typed.
    # Either arm alone is satisfied by a message that is wrong in the other
    # direction — a bare tag, or the whole command line echoed back.
    v = drive(bash("pass-cli totp generate JBSWY3DPEHPK3PXP"))
    s.check_in("KL-VAULT names a verb whose operand is a credential",
               "`pass-cli totp generate` prints", v.message)
    s.check("KL-VAULT stops short of that verb's positional operand",
            "JBSWY3DPEHPK3PXP" in v.message, False)


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
