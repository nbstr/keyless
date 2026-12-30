//! `declare` and `undeclare`: the edit, and the row that records it.

use std::io;

use keyless::audit::AuditLog;
use keyless::cmd::declare::{DeclareRequest, Outcome, declare, undeclare};
use keyless::config::Config;
use keyless::paths::Paths;
use keyless::shown::for_row;
use keyless::store::{self, Invocation};
use keyless::{NAME, State};

use crate::args::{DeclareArgs, UndeclareArgs};

/// Run `declare` and record it.
pub(crate) fn run_declare(args: &DeclareArgs, paths: &Paths) -> i32 {
    let coordinates = args.coordinates();
    let labels = args.labels();
    // The lookup `keyless run` makes, so "verified" means the next run
    // resolves. Its reason names this verb, never an argument value.
    let lookup = |config: &Config| store::build(config, &Invocation::for_verb("declare")).registry;
    let request = DeclareRequest {
        config: &paths.config,
        name: &args.name,
        store: &args.store,
        coordinates: &coordinates,
        labels: &labels,
        retarget: args.retarget,
        lookup: &lookup,
    };
    let outcome = declare(&request, &mut io::stdout(), &mut io::stderr());
    finish("declare", &args.name, outcome, paths)
}

/// Run `undeclare` and record it.
pub(crate) fn run_undeclare(args: &UndeclareArgs, paths: &Paths) -> i32 {
    let outcome = undeclare(
        &paths.config,
        &args.name,
        &mut io::stdout(),
        &mut io::stderr(),
    );
    finish("undeclare", &args.name, outcome, paths)
}

/// Record the outcome — refused or done — and return its exit code.
///
/// Always recorded, whatever `--no-audit` says, for the reason the switch
/// verbs are: "since when has this name pointed there, and what did it point
/// at before?" is answerable only from this row, and a flag that suppressed it
/// would make that unanswerable for every later caller of the name. The row
/// carries both pointers in `reason`; neither holds a value.
fn finish(verb: &str, name: &str, outcome: io::Result<Outcome>, paths: &Paths) -> i32 {
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("{NAME}: {error}");
            return 1;
        }
    };
    let state = if outcome.exit_code == 0 {
        State::Injected
    } else {
        State::Degraded
    };
    let reason = format!(
        "was {} now {}",
        outcome.was.as_deref().unwrap_or("-"),
        outcome.now.as_deref().unwrap_or("-")
    );
    // Declared before or after, it is a name whatever it looks like.
    let known = outcome.exit_code == 0 || outcome.was.is_some();
    let (recorded, masker) = for_row(name, known);
    let event = keyless::audit::Event::new(
        verb,
        state,
        vec![recorded],
        &std::env::args().collect::<Vec<_>>(),
        &masker,
    )
    .with_decision(outcome.decision)
    .with_reason(&reason, &masker)
    .with_exit_code(outcome.exit_code);
    if let Err(error) = AuditLog::new(paths.audit.clone()).append(&event) {
        eprintln!("{NAME}: warning: {error}");
    }
    outcome.exit_code
}
