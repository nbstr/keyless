//! KL-RUNNER: a vendor runner spawned from an agent shell is refused.
//!
//! `infisical run`, `op run`, `pass-cli run`, `doppler run`, `railway run`:
//! each fetches a store's values and spawns a command with them in its
//! environment, and each hands the command's output straight back to whoever
//! ran it. `keyless run` is the one spawn a session is pointed at instead. A
//! runner written into a FILE the call runs is the same act one indirection
//! away, and a script the call both writes and runs is refused too, because
//! the hook reads before the call. This is
//! `hooks/keyless_hooks/checks/vendor_runner.py`.

use serde_json::{Map, Value};

use super::table::Table;
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::pyos::Raised;
use crate::hook::verdict::Opinion;

pub const CHECK: &str = "KL-RUNNER";

/// The recipes both vault refusals end on: is it set, how long, is it the same
/// in two places, each answered with a verdict and never a value.
pub const RECIPES: &str = "To use a secret, run the command that needs it under keyless. The value \
reaches that process and nothing else, and keyless redacts it — and its \
base64, hex, URL and JSON forms — from both stdout and stderr:\n    \
keyless run -s <NAME> -- <the command you were going to run>\n\n\
To check whether it is set, and how long it is, without printing it:\n    \
keyless run -s A=<NAME> -- sh -c '[ -n \"$A\" ] && echo \"set, ${#A} chars\" \
|| echo unset'\n\
To check whether two environments hold the same value, without printing \
either — an unresolved name is reported as unset, never as a match:\n    \
keyless run --env <one> -s A=<NAME> -- keyless run --env <two> -s B=<NAME> \
-- sh -c 'if [ -z \"$A\" ] || [ -z \"$B\" ]; then echo \"unset: A=${A:+set} \
B=${B:+set}\"; elif [ \"$A\" = \"$B\" ]; then echo identical; else echo \
different; fi'\n\n\
To run a command whose output may carry a value keyless never saw — a print \
verb that is also the only way to write one, or a store's own runner — run it \
sealed. Its stdout and stderr are withheld from you, not redacted: you get \
its exit code and a byte count, and nothing it printed:\n    \
keyless run --sealed -s V=<NAME> -- sh -c '<the command, reading \"$V\">'\n\
Check what it did by its exit code, inside the seal:\n    \
keyless run --sealed -- sh -c '<the command that lists> | grep -q <pattern>'\n\n\
`keyless items` lists the names keyless can resolve. A name it cannot resolve \
is not reachable from this session by another route: declaring it is for \
the person running the session.";

/// The KL-RUNNER check.
///
/// # Errors
///
/// Where the scan or the runner table raises; see [`super::scan_for`] and
/// [`Table::runners`].
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    let scan = super::scan_for(call, cfg)?;
    let mut table: Option<Table<'_>> = None;
    for act in &scan.acts {
        let runners = match &mut table {
            Some(t) => t,
            None => table.insert(Table::runners(&cfg.vendor_runners)?),
        };
        let Some(pattern) = runners.hit(&act.head, &act.path)?.filter(|p| !p.is_empty()) else {
            continue;
        };
        let mut detail = Map::new();
        detail.insert("binary".into(), Value::String(act.head.clone()));
        detail.insert("pattern".into(), Value::String(pattern.to_owned()));
        if let Some(origin) = act.origin.as_deref().filter(|o| !o.is_empty()) {
            detail.insert("script".into(), Value::String(origin.to_owned()));
        }
        return Ok(Some(Opinion::Deny {
            message: runner_message(&act.head, act.origin.as_deref(), &scan.note),
            detail,
        }));
    }
    if let Some((path, _)) = scan.reading.unread.first() {
        let mut detail = Map::new();
        detail.insert("written".into(), Value::String(path.clone()));
        return Ok(Some(Opinion::Deny {
            message: written_message(path),
            detail,
        }));
    }
    if let Some((producer, origin)) = scan.blind.first() {
        let mut detail = Map::new();
        detail.insert("piped".into(), Value::Bool(true));
        if let Some(origin) = origin.as_deref().filter(|o| !o.is_empty()) {
            detail.insert("script".into(), Value::String(origin.to_owned()));
        }
        return Ok(Some(Opinion::Deny {
            message: piped_message(producer, origin.as_deref()),
            detail,
        }));
    }
    if scan.reading.overrun {
        let mut detail = Map::new();
        detail.insert("overrun".into(), Value::Bool(true));
        return Ok(Some(Opinion::Deny {
            message: overrun_message(),
            detail,
        }));
    }
    Ok(None)
}

/// The refusal of a call that unfolds into more command text than one scan
/// reads: what was not read could hold a print verb or a runner.
fn overrun_message() -> String {
    format!(
        "[{CHECK}] This command unfolds into more command text than this gate reads in \
         one call: strings handed to a shell inside each other, or a variable that \
         expands into itself. What was not read could hold a store's print verb or \
         runner, so the call is refused rather than run unread.\n\n\
         Split it into several calls, or put the commands in a script file and run \
         that: a script is read with a bound of its own."
    )
}

/// `noted`: the reason a seal in this call did not lift the gate, as its own
/// paragraph.
pub fn noted(note: &str) -> String {
    if note.is_empty() {
        String::new()
    } else {
        format!("{note}\n\n")
    }
}

fn runner_message(binary: &str, origin: Option<&str>, note: &str) -> String {
    let place = match origin.filter(|o| !o.is_empty()) {
        Some(origin) => format!(
            "It is in {origin}, which this command runs — a runner inside a \
             script is the same act as one typed here.\n\n"
        ),
        None => String::new(),
    };
    format!(
        "[{CHECK}] `{binary} run` spawns a command with this store's values in its \
         environment and passes the command's output straight into this \
         transcript. Whatever the command prints lands here in plaintext — a \
         debug line, an error that quotes its config, or a presence check spelled \
         `${{VAR:-unset}}`, which prints the value whenever it is set. Refused.\n\n\
         {place}{note}{RECIPES}\n\n\
         The person running this session can change the row this matched, which \
         is in `vendor_runners` in ~/.config/keyless/hooks.json, not writable \
         from inside a session. The `allowed` list in that file is FILE globs \
         for the protected-file gates and no row here reads it, so putting this \
         command there changes nothing.",
        note = noted(note)
    )
}

/// The refusal of a shell whose program arrives on a pipe from a producer
/// nothing can read. It shows the producer's first word only: its arguments
/// are what the shell will run, and a literal among them may be a value.
fn piped_message(producer: &str, origin: Option<&str>) -> String {
    let shown = producer
        .split(crate::hook::shell::text::py_space)
        .find(|w| !w.is_empty())
        .unwrap_or("the command");
    let place = match origin.filter(|o| !o.is_empty()) {
        Some(origin) => format!(" It is in {origin}, which this command runs."),
        None => String::new(),
    };
    format!(
        "[{CHECK}] A shell here reads its program from a pipe, and the program comes \
         from `{shown} …`, which builds it when it runs. This gate reads every command \
         a call runs, to refuse a store's print verb or runner — `railway \
         variables`, `op read`, `infisical run` — that would print a value into \
         this transcript, and it cannot read a program that does not exist yet.{place} \
         Refused.\n\n\
         Write the commands into the call itself, or into a script file and run \
         that, and they are read like any other. If the piped program must run as \
         it is, run the shell sealed — none of its output reaches you, and its exit \
         code does:\n    \
         {shown} … | keyless run --sealed -- sh\n\n\
         {RECIPES}"
    )
}

fn written_message(path: &str) -> String {
    format!(
        "[{CHECK}] This command writes {path} and runs it in the same call. This gate reads \
         every script a command runs, to refuse a vendor runner inside one — \
         `infisical run`, `op run` and their siblings, which pass a store's values \
         to a child whose output reaches this transcript unfiltered — and it reads \
         before the call, so it would see the file as it was, not as it will run. \
         Refused.\n\n\
         Write the file in one call and run it in the next; it is read then, like \
         any other script. A script that needs a secret runs under keyless:\n    \
         keyless run -s <NAME> -- <the command that needs it>"
    )
}
