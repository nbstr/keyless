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
is uninstalled as a whole.

Two properties are asserted, and the second is what stops this file rotting into
theatre:

**Exactly the expected number of checks must run.** A filtered or mis-imported
run that exercises nothing exits 0 and reads as a pass — a previous effort's
negative controls silently ran zero tests because the name filters were wrong.
`EXPECTED_CHECKS` is asserted against the count the suite actually performed, so
a case list that quietly empties out fails instead of passing.

**The suite is proven able to fail, against the shape that actually failed.**
`PREFIX_RULES` below is the prefix-negation shape this table must never return
to. It is not kept as history; it is an executable control. Every safe command
is replayed against it through the real config file, and the run asserts that it
refuses a named set of them. If that control ever comes back clean, the case list
has drifted somewhere harmless and none of the assertions above mean anything.

Five controls now, and each pins a different way this file could go vacuous:

    PREFIX_RULES             the vault TABLE shape that refused safe verbs
    HELP_CONTROL             the row still matches; `is_help` is why it is silent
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
"""

import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, Suite, bash, drive, read, write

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

# ── KL-FILE and KL-ENVVAR, from the pack's own decision log ─────────────────
#
# Every command below is built from an operand the deployed pack was MEASURED
# acting on, with the suite's own synthetic `test-session` rows and the
# fail-open suite's deliberate `KL-BOOM` rows excluded. Close to a THIRD of the
# real KL-FILE denies had an operand that was not a file path at all — a false
# positive rate on the pack's largest block category, and that is how sessions
# learn to route around a gate.
#
# These are the real strings, not synthetic stand-ins, and `.*` handed to `grep`
# was most of the class on its own.
# These run in `regex-cwd`, which holds a protected dotfile and no allowed
# look-alike. In the fixture ROOT, `.*` also globs onto `.env.example` and one
# allowed form clears the candidate — so the assertion would pass without the
# rule under test ever running, and it survived its own mutation that way.
FILE_FALSE_POSITIVES_REGEX_CWD = [
    # A regex, expanded against a real directory and matching every dotfile.
    "grep -rn '.*' src/",
    "grep -E '.*' notes.txt",
    "python3 -c \"import re; re.findall('.*', s)\"",
    "sed -n 's/.*/x/p' notes.txt",
    "awk '/.*/ {print}' notes.txt",
    # A non-greedy regex. Same class, one character longer.
    "grep -oP '.*?' notes.txt",
    # ── the pattern's FRAGMENTS, not the pattern ────────────────────────────
    #
    # Every case above has `.*` as the WHOLE first positional, which the
    # string-comparison exemption could see. `candidate_operands` carves
    # fragments out of every token, so the moment the regex is longer than its
    # metacharacter blob the candidate `.*` is no longer equal to the pattern,
    # the exemption misses it, and it expands against the cwd onto `.npmrc`.
    #
    # The first of these is verbatim what a lane was refused on, and it is the
    # single most ordinary command shape an agent runs. Replayed against a body
    # of real Bash commands, this class was a large minority of every KL-FILE
    # deny — a rate no gate survives, because a `git grep` with a regex is not a
    # rare spelling an operator can be asked to avoid.
    "grep -rnE \"(if|\\?|&&|\\|\\|).*\\b(requireReview|startPaused)\\b\" src/",
    "grep -inE 'cloudflare|^.*\\bcf\\b' notes.txt",
    "sed 's/.*\\(rows=.*\\)/\\1/' notes.txt",
    # A head whose own first positional is a SUBCOMMAND. Reading position 0 here
    # yields the word `grep`, so the pattern was never exempt at all and the
    # metacharacter blob expanded onto the cwd's dotfiles.
    "git grep -nE \".*\"",
    "git grep -nE \"(if|\\?|&&|\\|\\|).*\\b(requireReview|startPaused)\\b\"",
]

FILE_FALSE_POSITIVES = [
    # A jq filter that happens to end in a protected suffix. Both halves matter:
    # the whole token contains `==` and is not a path, AND the flag-attached
    # operand split must not carve `staging.env` out of the comparison.
    "jq -r '.name==\"staging.env\"' config.json",
    "jq -r '.name==staging.env' config.json",
    # A trailing separator names a directory. `.env/` cannot open the file `.env`.
    # The spelling WITHOUT the slash is deliberately absent: distinguishing it
    # needs an `isdir` test against the payload's cwd, which answers about the
    # wrong directory after a `cd` and would hand back a real read.
    "wc -l logs/.env/",
    # A JS property access, not a file. `process.env` matched `*.env` — the
    # loosest entry in the protected list — and this operand refused one of this
    # suite's own test commands while it was being written.
    #
    # Honest scope: the two logged rows for this operand came from the test
    # battery and from the session writing this fix, not from an organic session.
    # It is a real defect in the same class, and it is not one of the organic
    # false positives counted against the deployed pack.
    "grep -rn 'process.env' src/",
    # A heredoc body is text ABOUT commands. This shape refused a real `git
    # commit` while this branch was being written: markdown back-quotes in the
    # message are read as command substitution, so the prose inside them became a
    # command with an operand. The body was blanked for ACT detection and scanned
    # raw for OPERANDS, and only making those agree fixes it.
    "git commit -F - <<'MSG'\nfix: stop reading it at boot\n\n- `grep TOKEN .env` is what broke\n- `jq -r .k ~/.cckeys.json` stays refused\nMSG",
    "node -e \"console.log(process.env.PORT)\"",
    # `console.log(process.env)` is deliberately NOT here: that one serialises
    # every value and KL-ENV refuses it correctly.
]

# A glob the shell DOES expand, under a head that runs it HERE. These run in
# `regex-cwd`, which holds `.npmrc` and `notes.txt`, so `.n*` names exactly one
# protected file and no allowed look-alike can clear the candidate.
#
# The pairing with FILE_REMOTE_FS_GLOB_PASSES below is the whole arm: the glob,
# the argument position and — for `deploy.sh` — the program are held CONSTANT,
# and only the head moves. So what is asserted is the FILESYSTEM the head runs
# on, not the shape of the glob, and a rule that keyed on the glob instead would
# red one list or the other.
#
# `shellglob.REMOTE_FS` is the withholding set and these heads are not on it. A
# whole-interpreter-list withholding silences every row here while leaving every
# row below green, which is the one wrong rule the two lists exist to separate.
FILE_TRUE_POSITIVES_REGEX_CWD = [
    # First positional: the interpreter opens the match and executes it.
    "python3 .n*",
    # `node` as well as `python3`, because these two are also on `pattern_tools`
    # and `pattern_token.pattern_token_start` is what refuses them the pattern
    # exemption. One head cannot show that clause is reached for the list.
    "node .n*",
    # `make` is NOT on `pattern_tools`, so this row holds with that clause gone —
    # the cure must not rest on it alone.
    "make .n*",
    # Not the first positional. The glob is argv to a LOCAL script, which is the
    # same read as `cat .n*` one level of indirection along.
    "bash deploy.sh .n*",
    # A QUOTED glob, left alone by this shell and expanded by `find`, handed to a
    # local interpreter by `-exec`. `keeps_glob` answers True on `own_head`, so a
    # rule reading only unquoted words would miss it.
    "find . -name '.n*' -exec python3 {} +",
]

# The same expansion, withheld — because the head runs on a filesystem this cwd
# does not describe. `ssh host deploy.sh .n*` runs the REMOTE `deploy.sh`,
# `docker run … cat .n*` the container's `cat`, and `kubectl cp` reads the pod's
# own path. This shell really does expand `.n*`, and what it produces is a NAME
# sent elsewhere rather than a file opened here.
#
# `docker` and `kubectl` are both named: the rule is a property of the
# `REMOTE_FS` list, and a change that special-cases `ssh` and forgets one of the
# other two leaves a row passing on its own.
#
# No row here repeats a string asserted in another suite, so each is this file's
# own evidence. FILE_REMOTE_FS_LITERAL_CONTROL is what stops the list reading as
# "KL-FILE gave up on these heads".
FILE_REMOTE_FS_GLOB_PASSES = [
    "ssh host deploy.sh .n*",
    "docker run -it img cat .n*",
    "kubectl cp .n* pod:/x",
]

# Control: the same three commands with the glob spelled as a LITERAL. Each is
# still refused, so the silence above is about the EXPANSION and not about these
# heads being skipped. Without this the list above passes identically if KL-FILE
# stops looking at a remote head at all.
FILE_REMOTE_FS_LITERAL_CONTROL = [
    "ssh host deploy.sh .npmrc",
    "docker run -it img cat .npmrc",
    "kubectl cp .npmrc pod:/x",
]


# The genuine saves, by measured operand — the majority of the real denies, and
# every one must stay refused: a fix for the `.*` class that quietly opens these has
# traded a credibility problem for a leak. Driven with HOME pointed at the fixture
# tree, so `~/...` resolves to a decoy and no test reads a real credential.
FILE_TRUE_POSITIVES = [
    "jq -r '.github.key' ~/.cckeys.json",
    "jq -r .github ~/.cckeys.json",
    "python3 -c \"import json; json.load(open('~/.cckeys.json'))\"",
    "cat ~/.npmrc",
    "grep -n DATABASE_URL .env",
    "grep -n STRIPE prod.env",
    "grep -rn KEY dev.env",
    "cat peg-prod.env",
    "grep -n DATABASE_URL packages/prisma-db/.env",
    "cat .claude.json",
    "cat *.env",
    # `cat` is not a pattern tool, so its glob IS a path and still expands. A
    # stem-length threshold on the string would have allowed this whole shape.
    #
    # `cat .*` is deliberately not the case used: in this fixture tree that glob
    # also matches `.env.example`, and one allowed form clears the candidate.
    # That is the pack's standing "exclusions win" rule, identical before and
    # after this branch, and it is not what this assertion is about.
    "cat .npmrc*",
    # A pattern tool reading a real file through a glob. Only the FIRST
    # positional is the pattern; a later glob is a path and still expands.
    "grep -n STRIPE prod.*",
    # A pattern supplied by a flag means no positional is the pattern, so the
    # first one is a path again. The GLOB spelling is the discriminating case:
    # `-f prod.env` is caught by the literal match either way, and only
    # `-f prod.*` needs the expansion the flag test preserves.
    "grep -f patterns.txt prod.env",
    "grep -f prod.* notes.txt",
    # Unexpanded substitutions: the literal still carries a protected basename.
    "grep -n KEY $W/packages/prisma-db/.env",
    "python3 -c \"open('$d/.claude.json')\"",
    # ── what the pattern-token exemption must NOT swallow ───────────────────
    #
    # The same string in both roles. This is why the exemption is keyed on the
    # token's OFFSET and not on its text: a string comparison exempts every
    # candidate spelled `.env`, including the second one, which really is a read.
    # This case is the whole argument for `positional_span` over `first_positional`.
    "grep .env .env",
    # An INTERPRETER's first positional is a script it opens and executes, not a
    # pattern. `python3`/`node` are on `pattern_tools` for their `-c`/`-e`
    # payloads only, and extending the exemption to position 0 would have opened
    # a real read on every one of them.
    "python3 .env",
    "node .env",
    # After a recognised subcommand, the pathspec is still a path.
    "git grep TOKEN .npmrc",
    # `git` alone never earns the exemption — only the listed PAIR does — or a
    # first positional that is a real read would be exempted too.
    "git grep -nE \"TOKEN\" .npmrc",
    # A PATTERN shaped like an assignment. The positional walk skips `EMAIL=` as
    # an assignment prefix and calls the FILE the pattern — so this row is here
    # to hold the consequence of that mistake to a missed glob rather than a
    # missed read. It went SILENT the one time the exemption dropped the token's
    # candidates instead of only their glob expansion, and this is the assertion
    # that caught it.
    "grep EMAIL= /tmp/e2e.env",
]

# ── an ESCAPED shell metacharacter is an argument, never a separator ────────
#
# A `find` expression carries its own parentheses and its own `-exec` terminator,
# and they are written with a backslash precisely so the shell hands them over as
# literals. The statement splitter cut at them anyway: the tail of
#
#     find ~ -maxdepth 2 \( -name ".netrc" -o -name ".pgpass" \)
#
# carried no command word, `.netrc` was read as the head, and a filesystem sweep
# for credential files — the exact audit a session runs while doing security work
# — was refused as a credential READ. The refusal named the head as `.netrc`,
# which is the tell: it believed the filename was the program.
#
# `find` is on `non_readers` and the simple spelling always passed, so this was
# never about the allowlist. Every row is a spelling the shell passes through as
# an argument: escaped parens, the `-exec` terminator, an escaped pipe, an escaped
# ampersand, an escaped semicolon, and a line continuation — which is the same
# defect and the cheaper one to hit, because `ls -la \<newline> .netrc` was
# refused for naming a file `ls` cannot print.
ESCAPED_SEPARATOR_FALSE_POSITIVES = [
    'find . -maxdepth 2 \\( -name ".netrc" -o -name ".pgpass" \\)',
    'find . -maxdepth 3 \\( -name "id_rsa*" -o -name "*.pem" \\) -print',
    # The `-exec` terminator. The row that CARRIES the proof is the one with an
    # operand after it: the bare `find … {} \\;` spellings sit at the end of the
    # line, so the cut lands past the last character and they were silent before
    # this fix as well. They are a regression guard; this one is the evidence.
    'find . -name "*.log" -exec rm {} \\; -o -name ".netrc" -print',
    "find . -name x -exec grep -l TOKEN {} \\;",
    'find . -name ".netrc" -exec ls -l {} \\;',
    # `-exec` delegating to something that still cannot print the file. The
    # delegated-head rule withdraws `find`'s pass only when the program it runs is
    # a reader, so these stay silent on the same list that always covered them.
    'find . -name ".env" -exec ls -l {} \\;',
    'find . -name ".env" -exec rm {} \\;',
    'find . -name ".env" -exec dirname {} \\;',
    "ls \\( .netrc \\)",
    "echo a \\| .netrc",
    "echo a \\& .netrc",
    "stat \\; .netrc",
    'find . -maxdepth 2 \\\n  -name ".netrc"',
    "ls -la \\\n  .netrc",
    "stat \\\n  .npmrc",
]

# The other direction, and it is the half that keeps this from being a hole. The
# splitter exists so `cat foo && cat ~/.netrc` cannot smuggle a read past a check
# that only reads the head. Every genuine separator below is unescaped and
# unquoted, and every row must still be REFUSED.
#
# `cat foo \; cat .env` belongs here rather than above: the escape makes the
# whole line ONE statement headed by `cat`, and `.env` is that statement's own
# operand. Not splitting it is what refuses it.
#
# `\\;` is the discriminating row — an escaped BACKSLASH followed by a real
# separator. The escape branch consumes the pair, never reaches the `;`, and the
# cut still lands. A fix that blanked one character instead of two would open
# exactly this spelling.
GENUINE_SEPARATOR_TRUE_POSITIVES = [
    "cat foo && cat .env",
    "cat foo || cat .env",
    "cat foo ; cat .env",
    "cat foo | cat .env",
    "cat foo & cat .env",
    "(cat .env)",
    "for f in *; do cat .env; done",
    "cat foo \\; cat .env",
    "echo a \\\\; cat .env",
    "cat foo \\\n  && cat .env",
]

# Silence has to explain itself. Every row above could pass because the splitter
# was fixed, or because KL-FILE stopped looking at `find` commands entirely — and
# no assertion of the form "it is silent" tells the two apart. These read the
# splitter directly: ONE statement, and its head is the PROGRAM.
#
# The head is the assertion that actually pins the bug. `.netrc` as a head is the
# defect in one word.
SPLIT_CONTROL = [
    ('find . -maxdepth 2 \\( -name ".netrc" -o -name ".pgpass" \\)', 1, "find"),
    ('find . -name "*.log" -exec rm {} \\; -o -name ".netrc" -print', 1, "find"),
    ("ls -la \\\n  .netrc", 1, "ls"),
    # ...and the control on the control: a real separator still yields two.
    ("cat foo && cat .env", 2, "cat"),
    ("cat foo ; cat .env", 2, "cat"),
]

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
# the suite still green. `ASSIGN_RUNTIME_FETCH` above carries the same scar.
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


# len(SAFE) allow-assertions + len(PREFIX_REFUSES) table-control assertions
# + 1 table-control-total + 3 per HELP_CONTROL case + 2 per ARGV_SECRET case
# + the count check itself.
EXPECTED_CHECKS = (len(SAFE) + len(PREFIX_REFUSES) + 1 + 3 * len(HELP_CONTROL)
                   + 2 * len(ARGV_SECRET)
                   + len(FILE_FALSE_POSITIVES_REGEX_CWD)
                   + len(FILE_FALSE_POSITIVES) + len(FILE_TRUE_POSITIVES)
                   # a glob this shell expands: denied for a local head, allowed
                   # for one reading another filesystem, and the literal control
                   # that keeps the allow from reading as a skipped head
                   + len(FILE_TRUE_POSITIVES_REGEX_CWD)
                   + len(FILE_REMOTE_FS_GLOB_PASSES)
                   + len(FILE_REMOTE_FS_LITERAL_CONTROL)
                   # escaped metacharacters: silent, then the genuine separators
                   # that must still deny, then the splitter control (2 each)
                   + len(ESCAPED_SEPARATOR_FALSE_POSITIVES)
                   + len(GENUINE_SEPARATOR_TRUE_POSITIVES)
                   + 2 * len(SPLIT_CONTROL)
                   # the two `~` allow/control assertions, then the copy idioms
                   + 2 + len(ENV_COPY_FALSE_POSITIVES)
                   + len(ENVVAR_FALSE_POSITIVES) + len(ENVVAR_TRUE_POSITIVES)
                   + len(ASSIGN_FALSE_POSITIVES) + len(ASSIGN_FALSE_POSITIVES_ARGV)
                   + len(ASSIGN_TRUE_POSITIVES)
                   + 2 * len(ASSIGN_VALUE_CONTROL) + 2 * len(ASSIGN_POSITION_CONTROL)
                   # the remediation's form, read out of the refusal: the deny,
                   # the floor and the form are named, the floor is the
                   # scanner's, the form has the property and is accepted, the
                   # boundary one under it is accepted, and the at-floor control
                   + 8
                   # references: silent + unchanged per row, then the residual
                   # shape — warn and untouched in source, the scanner
                   # reachability control, then warn and untouched where a
                   # reference would have resolved
                   + 2 * len(WRITE_REFERENCE_FALSE_POSITIVES) + 5
                   # rewritable destinations: silent + unchanged + same lines per
                   # row, then 3 per reachability control, then the quoted-head
                   # limit and its control, then 3 `_line_preserved` units
                   + 3 * len(WRITE_REWRITABLE_FALSE_POSITIVES)
                   + 3 * len(WRITE_REWRITABLE_TRUE_POSITIVES) + 2 + 3
                   # each net alone: 2 per pattern gap, then 3 `_one_line` units,
                   # then the unsound canary: verdict + reason on each of four
                   # destinations, two of them controls
                   + 2 * len(NEWLINE_SPAN) + 3 + 8
                   + 2 * len(ASSIGN_NAME_COLLAPSE)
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


def _assignments_in(cmd):
    """The (name, raw_value) pairs KL-ASSIGN's walk would offer to the scanner."""
    from keyless_hooks.checks.shell_assign import assignments
    from keyless_hooks.shellview import statements, strip_heredocs
    out = []
    for stmt in statements(strip_heredocs(cmd)):
        out.extend(assignments(stmt))
    return out


def _config(rows):
    """A real config file, so this also exercises `vault_verbs` REPLACE semantics."""
    fd, path = tempfile.mkstemp(prefix="keyless-fp-cfg-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump({"vault_verbs": rows}, fh)
    return path


def run():
    s = Suite("false-positive")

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

    # ── KL-FILE: operands that are not paths ─────────────────────────────────
    root = harness.fixtures()
    home = {"HOME": root}
    regex_cwd = os.path.join(root, "regex-cwd")
    for cmd in FILE_FALSE_POSITIVES_REGEX_CWD:
        s.check("KL-FILE allows: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "silent")
    for cmd in FILE_FALSE_POSITIVES:
        s.check("KL-FILE allows: %s" % cmd[:48],
                drive(bash(cmd, cwd=root), env=home).kind, "silent")
    # a glob this shell expands, judged by WHOSE filesystem the head reads
    for cmd in FILE_TRUE_POSITIVES_REGEX_CWD:
        s.check("KL-FILE denies a local glob: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "deny")
    for cmd in FILE_REMOTE_FS_GLOB_PASSES:
        s.check("KL-FILE allows a remote glob: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "silent")
    for cmd in FILE_REMOTE_FS_LITERAL_CONTROL:
        s.check("remote control: the literal still denies: %s" % cmd[:48],
                drive(bash(cmd, cwd=regex_cwd), env=home).kind, "deny")

    # ── KL-FILE: the genuine saves, by measured operand ──────────────────────
    for cmd in FILE_TRUE_POSITIVES:
        s.check("KL-FILE still denies: %s" % cmd[:48],
                drive(bash(cmd, cwd=root), env=home).kind, "deny")

    # ── an escaped metacharacter is an argument, not a separator ─────────────
    for cmd in ESCAPED_SEPARATOR_FALSE_POSITIVES:
        s.check("KL-FILE allows escaped: %s" % cmd[:48].replace("\n", "\\n"),
                drive(bash(cmd, cwd=root), env=home).kind, "silent")
    for cmd in GENUINE_SEPARATOR_TRUE_POSITIVES:
        s.check("a real separator still denies: %s" % cmd[:48].replace("\n", "\\n"),
                drive(bash(cmd, cwd=root), env=home).kind, "deny")

    # control 5: the splitter itself, so the silence above is the CUT's doing
    # rather than KL-FILE having stopped looking at these commands.
    from keyless_hooks.shellview import head_of, statements
    for cmd, count, head in SPLIT_CONTROL:
        label = cmd[:44].replace("\n", "\\n")
        parts = statements(cmd)
        s.check("split control: %d statement(s) in %s" % (count, label),
                len(parts), count)
        s.check("split control: the head is a program in %s" % label,
                head_of(parts[0]) if parts else "<none>", head)

    # ── KL-FILE: a protected name that is READ, but whose file is elsewhere ──
    #
    # The tilde fix must not turn every `~` path into a block. A `.md` under the
    # home directory is on the allow list and stays silent; the credential file
    # beside it does not.
    s.check("KL-FILE allows: Read ~/README.md",
            drive(read("~/README.md", cwd=root), env=home).kind, "silent")
    s.check("KL-FILE control: Read ~/.npmrc is not silent",
            drive(read("~/.npmrc", cwd=root), env=home).kind, "rewrite")

    # ── KL-ENV: the copy idiom, in four languages ────────────────────────────
    for cmd in ENV_COPY_FALSE_POSITIVES:
        s.check("KL-ENV allows: %s" % cmd[:52],
                drive(bash(cmd, cwd=root), env=home).kind, "silent")

    # ── KL-ENVVAR: a lower-case name is not a credential name ────────────────
    for cmd in ENVVAR_FALSE_POSITIVES:
        s.check("KL-ENVVAR allows: %s" % cmd[:40], drive(bash(cmd)).kind, "silent")
    for cmd in ENVVAR_TRUE_POSITIVES:
        s.check("KL-ENVVAR still warns: %s" % cmd[:40], drive(bash(cmd)).kind, "warn")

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
