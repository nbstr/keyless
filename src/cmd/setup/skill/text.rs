//! The text `keyless setup` installs as the agent skill.

/// The agent instructions, and why there are so few of them.
///
/// Every line here had to survive one question: **could this have been designed
/// away instead?** Most could, and were:
///
/// - "there is no verb that prints a value" teaches itself — `keyless get`
///   answers with the reason rather than an unknown-subcommand error.
/// - "do not `cat` a `.env`" teaches itself — the guard refuses the read and
///   names the working command in the same breath.
/// - "quote the body and keep it inside `sh -c`" is now half a runtime warning:
///   an unexpanded `$NAME` handed to a program that is not a shell is reported
///   by `run` itself, at the moment it happens, naming the corrected line.
///
/// What is left is the half no design can remove: a DEGRADED `run`, whose store
/// could not answer, is INDISTINGUISHABLE from a successful one by exit code,
/// because the exit code belongs to the child and this tool refuses to invent
/// one. A refused run has an exit code of its own, so it needs only a sentence
/// saying what to do next. `--require` turns that DEGRADED into a refusal, but
/// only the caller knows whether its command falls back to another identity or
/// target without the secret, so no runtime message can decide it for them.
/// There is no mechanism that can teach that at the moment it matters, because
/// at that moment nothing has gone wrong yet.
///
/// The same is true of `declare`. The hook pack names it when it refuses a
/// shell write to the config, but a session told "point this name at the other
/// field" reaches for the file first, and a refusal is a turn spent learning
/// what one line here says up front. And `--retarget` is a judgement no refusal
/// can make for the reader: whether moving the name is the task, or a mistake
/// the refusal just caught.
///
/// Keeping the value out of argv is the last half no design can remove. `run`
/// hands the value to the child's environment and its job ends there: a child
/// shell that expands it into a grandchild's arguments does so after `run` has
/// handed over, and masking filters streams, not a process table (see the
/// threat model). Nothing has gone wrong at the moment the expansion is
/// written, so only a line read beforehand can steer it to a form that keeps the
/// value in the environment.
pub(super) const SKILL: &str = concat!(
    "---\n",
    "name: keyless\n",
    "description: >-\n",
    "  Use a credential without ever reading one. Load when a command needs an API key,\n",
    "  a token, a database URL or any other secret; when a `.env` or credential file read\n",
    "  is refused; when `keyless run` exits 64 with REFUSED; or when a command fails to\n",
    "  authenticate and the value came from a secret store.\n",
    "---\n",
    "\n",
    "# keyless\n",
    "\n",
    "A credential reaches one child process's environment and nothing else.\n",
    "You never receive the value, and this transcript never contains it.\n",
    "\n",
    "## Find it, then bind exactly one value\n",
    "\n",
    "```\n",
    "keyless items acme                          1. find the item\n",
    "keyless fields ACME_HOSTING                 2. its addresses, and which are filled\n",
    "keyless run -s TOKEN=ACME_HOSTING__API_TOKEN -- cmd     3. bind one address\n",
    "```\n",
    "\n",
    "`run` binds an ADDRESS, a name that denotes exactly one value: `ITEM__FIELD`\n",
    "for an item with fields, the name itself for a flat store (`items` marks\n",
    "those `address`). An item name alone is refused. `password` is a field like\n",
    "any other: `ITEM__PASSWORD`. Add `--json` to `items` or `fields` for\n",
    "`[{address, item, field, store, state}]`.\n",
    "\n",
    "A state is `filled`, `empty`, `unknown` (the store cannot answer right now)\n",
    "or `collision` (two fields mint one address; the user renames one in the\n",
    "store). Ask the user for a new credential ONLY when `fields` shows nothing\n",
    "filled: an empty `password` usually means the credential sits in another\n",
    "field of the same item.\n",
    "\n",
    "## REFUSED and DEGRADED\n",
    "\n",
    "**`REFUSED`, exit 64: your command did not run.** The name is not an\n",
    "address, the store holds no such name, the address collides, or this caller\n",
    "failed attestation. stderr lists the item's addresses with their states and a\n",
    "`retry:` line: pick the filled field and run again. One refused name refuses\n",
    "the whole run.\n",
    "\n",
    "**`DEGRADED`: your command ran without the secret.** The store or the daemon\n",
    "could not answer, so the child runs with an untouched environment and a\n",
    "missing credential arrives as your program's own 401, at your program's own\n",
    "exit code. The exit code cannot tell you the credential arrived, so read\n",
    "stderr for `DEGRADED`. The name is not the problem; retrying later may work.\n",
    "\n",
    "**`--require` turns every DEGRADED into REFUSED.**\n",
    "\n",
    "```\n",
    "keyless run --require -s GH_TOKEN -- gh api user\n",
    "```\n",
    "\n",
    "Pass it when the command, run without its secret, would act as another\n",
    "account or on another target instead of failing: `gh`, `aws`, `railway`,\n",
    "`psql` and their kind fall back to a login, profile or host of their own. It\n",
    "covers every `-s` in the run: if any name does not arrive, the command never\n",
    "starts, and stderr has one `` `NAME`: required, and <why> `` line per name.\n",
    "Leave it off for a command that fails cleanly by itself without the value.\n",
    "A required refusal is `REFUSED`, exit 64, never `DEGRADED`, so alerting that\n",
    "watches for `DEGRADED` does not see it. No env var or config key sets it:\n",
    "pass it on each run that needs it.\n",
    "\n",
    "## Quoting\n",
    "\n",
    "The variable is set in the CHILD, so only the child's own shell can expand it:\n",
    "\n",
    "```\n",
    "keyless run -s TOKEN=ACME_HOSTING__API_TOKEN -- sh -c 'printf \"%s\" \"$TOKEN\" | acme login --token-stdin'\n",
    "```\n",
    "\n",
    "Single-quote the body. Double quotes let YOUR shell expand `$TOKEN` first,\n",
    "where it is unset, and an empty credential is sent instead of a missing one.\n",
    "\n",
    "## Keep the value out of argv\n",
    "\n",
    "`run` keeps the value out of the command you typed. It cannot keep it out of\n",
    "what the child does next. A child shell that expands `$TOKEN` into a program's\n",
    "arguments puts the value in that program's argv, which every process on the\n",
    "machine can list with `ps`, which `set -x` echoes, and which a failing tool may\n",
    "quote back in its own error. Output masking covers the child's output, never\n",
    "another process's argument list.\n",
    "\n",
    "So the value stays in the environment until the program that uses it reads it:\n",
    "\n",
    "- A program that reads its own variable (`GH_TOKEN`, `PGPASSWORD`,\n",
    "  `AWS_SECRET_ACCESS_KEY`): bind the address to that name and pass nothing.\n",
    "  For Postgres, bind the password field to `PGPASSWORD` and give the host,\n",
    "  user and database as flags, never a URL that carries the password.\n",
    "- `curl` 8.3 or later reads the variable itself:\n",
    "  `curl --variable %TOKEN --expand-header 'Authorization: Bearer {{TOKEN}}' URL`,\n",
    "  no shell needed. An unset variable is curl exit 2, and no request is sent.\n",
    "- A program with a stdin flag: pipe it from `printf`, as above. `printf` is a\n",
    "  shell builtin, so its arguments are no process's argv.\n",
    "\n",
    "While a secret is in play, list processes without their arguments:\n",
    "`ps -o pid,stat,etime,comm` and `pgrep -l`, never `ps aux`, `ps -ef` or\n",
    "`pgrep -fl`. Another run's child may carry a value in its argv, and on macOS\n",
    "even a bare `ps -p PID` prints the whole command line.\n",
    "\n",
    "## Where a name points\n",
    "\n",
    "A name's declaration says which store, vault, item and field it reads. To add\n",
    "or change one, use the verb: a shell write to the config file is refused.\n",
    "\n",
    "```\n",
    "keyless declare DEMO_KEY --store proton --vault Personal --item Router --field password\n",
    "keyless declare DEMO_KEY ... --retarget     move a name already declared\n",
    "keyless undeclare DEMO_KEY\n",
    "```\n",
    "\n",
    "It writes only once that address returns a non-empty value, and prints the old\n",
    "and the new pointer. Pass `--retarget` only when moving the name is the task:\n",
    "everyone who uses that name gets the new credential.\n",
    "\n",
    "## There is no way to see the value\n",
    "\n",
    "No verb prints one, no flag prints one, and none is coming. If a command\n",
    "needs the credential, run that command under `keyless run`.\n",
    "\n",
    "*Installed by `keyless setup`. `keyless uninstall` removes it.*\n"
);

#[cfg(test)]
mod tests {
    use super::SKILL;

    #[test]
    fn the_skill_declares_the_two_fields_a_harness_needs() {
        assert!(SKILL.starts_with("---\nname: keyless\n"), "{SKILL}");
        assert!(SKILL.contains("\ndescription:"), "{SKILL}");
        assert!(SKILL.matches("---\n").count() >= 2, "{SKILL}");
    }

    #[test]
    fn the_skill_teaches_items_then_fields_then_one_address() {
        let items = SKILL
            .find("keyless items")
            .expect("the skill names `items`");
        let fields = SKILL
            .find("keyless fields")
            .expect("the skill names `fields`");
        let run = SKILL
            .find("keyless run -s TOKEN=")
            .expect("the skill binds one address");
        assert!(items < fields && fields < run, "{SKILL}");
        assert!(
            !SKILL.contains("keyless ls"),
            "the skill still teaches a retired verb"
        );
    }

    #[test]
    fn the_agent_instructions_carry_no_value_and_no_off_switch() {
        // Two properties at once. The guards' off switch must not appear in
        // text an AGENT loads, because an agent that is being blocked will
        // reach for it — and neither may the words somebody would try in order
        // to print a value, because naming them is teaching them.
        for forbidden in ["disable", "--reveal", "KEYLESS_HOOKS_DISABLE"] {
            assert!(
                !SKILL.contains(forbidden),
                "the skill hands an agent `{forbidden}`"
            );
        }
    }

    #[test]
    fn the_skill_teaches_require_as_a_refusal_for_identity_bearing_commands() {
        // ADR-0004: a degraded run of `gh` acts as whatever login gh holds,
        // and nothing at run time can tell the caller that their command is
        // one of those. The skill is the only place an agent learns the flag,
        // and the only place it learns that the refusal is not a DEGRADED one.
        assert!(
            SKILL.contains("keyless run --require -s "),
            "the skill shows no `--require` run"
        );
        let require = SKILL
            .find("**`--require` turns every DEGRADED into REFUSED.**")
            .expect("the skill says what `--require` turns DEGRADED into");
        let section = &SKILL[require..];
        for taught in [
            "another\naccount or on another target",
            "fails cleanly by itself",
            "`REFUSED`, exit 64, never `DEGRADED`",
        ] {
            assert!(
                section.contains(taught),
                "the `--require` paragraph lacks {taught:?}"
            );
        }
    }
    #[test]
    fn the_skill_never_expands_a_value_into_an_argument() {
        // A child shell that expands `$TOKEN` into a program's arguments puts
        // the value in that program's argv, where `ps` lists it for every
        // process on the machine. The only expansion the skill may SHOW is into
        // `printf`, a shell builtin whose arguments are no process's argv.
        let expansion = "\"$TOKEN\"";
        let mut rest = SKILL;
        let mut shown = 0;
        while let Some(at) = rest.find(expansion) {
            assert!(
                rest[..at].ends_with("printf \"%s\" "),
                "the skill expands a value into an argument: {:?}",
                &rest[rest[..at].rfind('\n').map_or(0, |line| line + 1)..at + expansion.len()]
            );
            shown += 1;
            rest = &rest[at + expansion.len()..];
        }
        assert!(shown > 0, "the skill shows no stdin form at all");
        assert!(
            !SKILL.contains("Bearer $TOKEN"),
            "the skill puts a bearer token in argv"
        );
    }

    #[test]
    fn the_skill_teaches_the_forms_that_keep_the_value_in_the_environment() {
        let section = &SKILL[SKILL
            .find("## Keep the value out of argv")
            .expect("the skill has no argv section")..];
        for taught in [
            "--variable %TOKEN --expand-header",
            "{{TOKEN}}",
            "bind the password field to `PGPASSWORD`",
            "shell builtin",
        ] {
            assert!(
                section.contains(taught),
                "the argv section lacks {taught:?}"
            );
        }
    }

    #[test]
    fn the_skill_lists_processes_without_their_arguments() {
        // Another run's child may carry a value in its argv, so the listing an
        // agent reaches for to debug a stuck command must not print argv.
        let section = &SKILL[SKILL
            .find("## Keep the value out of argv")
            .expect("the skill has no argv section")..];
        for taught in [
            "`ps -o pid,stat,etime,comm`",
            "`pgrep -l`",
            "never `ps aux`",
            "`pgrep -fl`",
        ] {
            assert!(
                section.contains(taught),
                "the listing rule lacks {taught:?}"
            );
        }
    }
}
