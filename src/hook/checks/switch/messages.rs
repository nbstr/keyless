//! KL-SWITCH's refusals for the pack's own files and its switch, byte for byte
//! `hooks/keyless_hooks/checks/switch.py`'s. None names a way to turn a guard
//! off: those exist, and printing one hands an agent the recipe.

use super::CHECK;

/// Which refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Switch,
    Uninstall,
    ToolWrite,
    ShellWrite,
    DeclarationsWrite,
    DeclarationsShellWrite,
}

const READS: &str = "\n\nReading those files is not refused — `cat` or `jq` show what is \
configured, and `keyless items` and `keyless doctor` report it.";

const SHELL_READS: &str = "\n\nReading them from the shell is not refused either: `cat`, `jq`, \
`sed -n` or `grep` with no redirect onto the file, and an interpreter whose \
program only opens it for reading — `python3 -c 'import json; \
print(json.load(open(p)))'`, `perl -ne`, `node -e 'fs.readFileSync(p)'`. \
A statement counts as a write when it redirects onto the file, copies onto \
it, edits it in place, or runs a program that opens it for writing, renames \
or deletes it, or decides at run time what it runs (`exec`, `eval`, \
`subprocess`, a script file).";

const DECLARE_ROUTE: &str = "Declaring, moving or removing a name is what `keyless declare` and \
`keyless undeclare` are for, and they are the route:\n\n\
\x20 keyless declare NAME --store proton --vault Personal --item Router \
--field password\n\
\x20 keyless declare NAME ... --retarget   (moving a name already declared)\n\
\x20 keyless undeclare NAME\n\n\
They touch that one name and nothing else, prove the new address answers \
before writing it, print the old and the new pointer, and record both. \
`keyless fields` names an item's fields, and `keyless items` lists items \
and addresses with their states — none of them prints a value.\n\n\
Anything else about this file — every store's settings, including the \
binary path `keyless run` executes — is a person's decision, made at a \
terminal outside this session.";

fn what(kind: Kind) -> &'static str {
    match kind {
        Kind::Switch => "This command turns the pack's guards off.",
        Kind::Uninstall => "This command runs the pack's own uninstaller.",
        Kind::ToolWrite => "This edit targets one of the files that configure the guards.",
        Kind::ShellWrite => "This command writes to one of the files that configure the guards.",
        Kind::DeclarationsWrite | Kind::DeclarationsShellWrite => {
            "This call reaches the pack's own switch."
        }
    }
}

/// `_message(kind)`.
#[must_use]
pub fn message(kind: Kind) -> String {
    match kind {
        Kind::DeclarationsWrite => format!(
            "[{CHECK}] This write changes more of keyless's own `config.json` than the \
             `secrets` map. Refused.\n\n\
             That file holds no credential value — it holds coordinates — so a write \
             that only ADDS names under `secrets`, leaving every name already declared \
             pointing exactly where it pointed and every other part of the document \
             alone, goes through. This one does not: it reaches outside `secrets`, \
             removes a name, moves one, or cannot be computed from here.\n\n{DECLARE_ROUTE}"
        ),
        Kind::DeclarationsShellWrite => format!(
            "[{CHECK}] This command writes keyless's own `config.json` from the shell. \
             Refused.\n\n\
             A redirect's content does not exist yet when this check has to decide, so \
             a shell write to that file is refused whatever it would have written.\n\n\
             {DECLARE_ROUTE}{SHELL_READS}"
        ),
        _ => format!(
            "[{CHECK}] {} Refused.\n\n\
             Switching the guards off, or changing the files that configure them, \
             is a person's decision, made at a terminal outside this session — it \
             is not something an agent session reaches from in here, whatever the \
             call is spelled as.\n\n\
             This refusal does not name another way to do it, because there is not \
             meant to be one this session can reach.{}{}",
            what(kind),
            if matches!(kind, Kind::ToolWrite | Kind::ShellWrite) {
                READS
            } else {
                ""
            },
            if kind == Kind::ShellWrite {
                SHELL_READS
            } else {
                ""
            },
        ),
    }
}
