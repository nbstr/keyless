//! `keyless declare` and `keyless undeclare` — managing where a name points.
//!
//! # What these are for
//!
//! A declaration is a POINTER: `secrets.<NAME>` in the config says which store,
//! vault, item and field a name's value is read from. It holds no value, and
//! there is no field a value fits in. Before these verbs, changing one meant
//! editing the config by hand — and the hook pack refuses a session's shell
//! write to that file whatever it contains, because a redirect's content does
//! not exist yet when the guard has to decide. So a session that found a name
//! pointing at the wrong field had to ask a person to run `jq` for it.
//!
//! These verbs are the sanctioned route instead, and they are narrower than a
//! file write in every direction that matters:
//!
//! - **They touch `secrets.<NAME>` and nothing else.** Not `stores`, where every
//!   backend's binary path lives and which `keyless run` executes; not the guard
//!   configuration, which is a different file entirely; not another name.
//! - **A new pointer is proven before it is written.** The same lookup `keyless
//!   run` would make is made once, against the config as it would be, and the
//!   write happens only when it returns a non-empty value. The value itself
//!   never leaves [`verify`], and neither does its length.
//! - **Moving a name that already points somewhere is never silent.** It needs
//!   `--retarget`, and the old and new pointers are printed and recorded.
//!
//! # Why `--retarget` is a flag and not a confirmation at a terminal
//!
//! `disable` asks at a terminal because turning the guards off is a decision
//! this session must not be able to make for itself. A retarget is not that.
//! **The boundary on which credentials a session can reach is the identity the
//! store is read through** — the reader token's vault scope, the keychain's
//! own prompt, the daemon's uid — **never this file**: a session may declare a
//! NEW name at any item that identity can see, which the hook pack has always
//! allowed. So a retarget grants no read a fresh declaration would not.
//!
//! What a retarget CAN do is change what an existing name means to every other
//! caller of it — a person, a script, another session — with nothing at their
//! call site saying so. The defence against that is that it is never
//! accidental and never invisible: the flag has to be typed, both pointers are
//! printed, the audit row carries both, and the previous file is kept. A
//! terminal confirmation would add nothing to those and would make the verb
//! unusable by the sessions it exists for, which is how a guarded route gets
//! replaced by an unguarded one.
//!
//! Every coordinate counts — a different FIELD of the same item is a different
//! credential as surely as a different item is — so the flag is needed for any
//! move except a change of label.
//!
//! # Under the daemon
//!
//! Refused. Behind `keylessd` the daemon's own config says where a name lives,
//! so a declaration written here would be read by nothing, and it could not be verified, because the lookup
//! would be answered from the daemon's config rather than the one being written.

pub mod change;
pub mod document;
mod name;
mod opened;
pub mod persist;
pub mod shape;
mod undeclare;
pub mod verify;

#[cfg(test)]
mod tests;

use std::io::{self, Write};
use std::path::Path;

use serde_json::Value;

use crate::NAME;
use crate::config::Config;
use crate::shown::{WITHHELD_ADVICE, for_row, reads_like_a_name};
use crate::store::Registry;

use change::{Change, carry_labels, classify, render};
use name::name_problem;
use opened::Opened;
use verify::{Verdict, verify};

pub use undeclare::undeclare;

/// `EX_USAGE`: the flags do not describe a declaration.
pub const EXIT_USAGE: i32 = 64;
/// `EX_DATAERR`: the store holds nothing usable there, or the name is not
/// declared.
pub const EXIT_DATA: i32 = 65;
/// `EX_IOERR`: the file could not be written.
pub const EXIT_IO: i32 = 74;
/// `EX_NOPERM`: a retarget without `--retarget`.
pub const EXIT_RETARGET: i32 = 77;
/// `EX_CONFIG`: the config cannot be edited as it stands.
pub const EXIT_CONFIG: i32 = 78;

/// Everything `declare` needs that is not a terminal.
pub struct DeclareRequest<'a> {
    /// The config file to edit.
    pub config: &'a Path,
    /// The name being declared.
    pub name: &'a str,
    /// `--store`.
    pub store: &'a str,
    /// Every coordinate flag, absent ones included.
    pub coordinates: &'a [(&'static str, Option<&'a str>)],
    /// `--note` and `--var`, absent ones included.
    pub labels: &'a [(&'static str, Option<&'a str>)],
    /// `--retarget`.
    pub retarget: bool,
    /// The registry a config describes. The binary passes `store::build`; a
    /// test passes a fake, which is what lets "never written unless it
    /// resolved" be asserted without a real store.
    pub lookup: &'a dyn Fn(&Config) -> Registry,
}

/// How a `declare` or `undeclare` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Process exit code.
    pub exit_code: i32,
    /// One fixed word for the audit row: what happened, or why nothing did.
    pub decision: &'static str,
    /// The declaration before, as one line of JSON, when there was one.
    pub was: Option<String>,
    /// The declaration asked for, as one line of JSON, when there is one.
    pub now: Option<String>,
}

impl Outcome {
    pub(crate) fn refused(exit_code: i32, decision: &'static str) -> Self {
        Outcome {
            exit_code,
            decision,
            was: None,
            now: None,
        }
    }
}

/// Create or move one declaration.
///
/// # Errors
///
/// Only when `out` or `notes` cannot be written. Every refusal is a sentence on
/// `notes` and an exit code in the [`Outcome`].
pub fn declare(
    request: &DeclareRequest<'_>,
    out: &mut dyn Write,
    notes: &mut dyn Write,
) -> io::Result<Outcome> {
    if let Some(problem) = name_problem(request.name) {
        writeln!(notes, "{NAME}: {problem}")?;
        return Ok(Outcome::refused(EXIT_USAGE, "refused-name"));
    }
    let mut entry = match shape::entry(request.store, request.coordinates, request.labels) {
        Ok(entry) => entry,
        Err(problem) => {
            writeln!(notes, "{NAME}: {problem}")?;
            return Ok(Outcome::refused(EXIT_USAGE, "refused-shape"));
        }
    };

    let opened = match Opened::open(request.config, notes)? {
        Ok(opened) => opened,
        Err(outcome) => return Ok(outcome),
    };
    let mut document = opened.document.clone();

    let old = document.entry(request.name).cloned();
    carry_labels(old.as_ref(), &mut entry);
    let change = classify(old.as_ref(), &entry);
    let was = old.as_ref().map(render);
    let now = Some(render(&Value::Object(entry.clone())));
    let outcome = |exit_code, decision| Outcome {
        exit_code,
        decision,
        was: was.clone(),
        now: now.clone(),
    };

    if change == Change::Unchanged {
        writeln!(
            out,
            "unchanged\t{}\t{}",
            request.name,
            now.as_deref().unwrap_or_default()
        )?;
        return Ok(outcome(0, change.as_str()));
    }
    if change == Change::Retargeted && !request.retarget {
        writeln!(
            notes,
            "{NAME}: `{name}` is declared already, and this moves where its value is read from:\n\
             \x20 was  {was}\n\
             \x20 now  {now}\n\
             Every caller of `{name}` would get the new credential with nothing where they call it \
             saying so. If that is the intent, run the same command again with --retarget.",
            name = request.name,
            was = was.as_deref().unwrap_or_default(),
            now = now.as_deref().unwrap_or_default(),
        )?;
        return Ok(outcome(EXIT_RETARGET, "refused-retarget"));
    }

    document.set(request.name, entry);
    let candidate = match document.config() {
        Ok(candidate) => candidate,
        Err(problem) => {
            writeln!(notes, "{NAME}: {problem}")?;
            return Ok(outcome(EXIT_CONFIG, "refused-config"));
        }
    };

    // A relabel reads from exactly where it read before, so there is nothing
    // new to prove — and proving it anyway would cost a read, and against
    // Proton a permanent off-machine audit entry, for no new fact.
    let verified = if change == Change::Relabelled {
        None
    } else {
        match verify(&(request.lookup)(&candidate), request.name) {
            Verdict::Resolved { store } => Some(store),
            verdict => {
                let (_, masker) = for_row(request.name, old.is_some());
                writeln!(
                    notes,
                    "{NAME}: not written. {}\n\
                     \x20 would have been  {}",
                    // A store quotes the name it was asked for.
                    if old.is_some() || reads_like_a_name(request.name) {
                        refusal(&verdict)
                    } else {
                        format!("No store answered for it. {WITHHELD_ADVICE}")
                    },
                    masker.mask_str(now.as_deref().unwrap_or_default())
                )?;
                let decision = match verdict {
                    Verdict::Unavailable(_) => "unverified",
                    Verdict::Empty => "refused-empty",
                    _ => "refused-absent",
                };
                return Ok(outcome(verdict.exit_code(), decision));
            }
        }
    };

    let backup = match opened.write(&document) {
        Ok(backup) => backup,
        Err(error) => {
            writeln!(
                notes,
                "{NAME}: could not write {}: {error}. The config is unchanged.",
                opened.target.display()
            )?;
            return Ok(outcome(EXIT_IO, "write-failed"));
        }
    };

    writeln!(
        out,
        "{}\t{}\t{}",
        change.as_str(),
        request.name,
        now.as_deref().unwrap_or_default()
    )?;
    if let Some(was) = &was {
        writeln!(out, "was\t{}\t{was}", request.name)?;
    }
    if let Some(store) = verified {
        writeln!(
            out,
            "verified\t{}\t{store} answered with a non-empty value",
            request.name
        )?;
    }
    if let Some(backup) = backup {
        writeln!(out, "backup\t{}", backup.display())?;
    }
    Ok(outcome(0, change.as_str()))
}

/// The sentence for a verdict that stops the write.
fn refusal(verdict: &Verdict) -> String {
    match verdict {
        Verdict::Resolved { .. } => String::new(),
        Verdict::Empty => "The store answered with an EMPTY value at that address — a blank \
                           field, not a credential. Point it at the field that holds one; \
                           `keyless fields` lists the field names an item has."
            .to_owned(),
        Verdict::Absent(reason) => format!(
            "The store holds nothing at that address: {reason}. `keyless items` and `keyless \
             fields` list what it does hold."
        ),
        Verdict::Unavailable(reason) => format!(
            "The store could not answer, so the address could not be checked: {reason}. \
             Nothing was decided about it; try again once the store answers."
        ),
    }
}
