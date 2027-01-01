//! Which statements a Bash call runs, as `(head, arguments, verb path)`.
//!
//! KL-VAULT and KL-RUNNER ask the same question of a command, which vault
//! binary does it invoke with which subcommand, and differ only in the table
//! they look the answer up in. So the answer is computed here, once, from every
//! text the grammar's `command_texts` says the shell will run, plus the child
//! command each `keyless run … --` hands its process, the body of each `alias`
//! the call defines, the call with its own literal variables substituted, and
//! the text of every script FILE it runs ([`crate::hook::scripts`]), followed
//! to a bound. The help exemption and the verb-path rule live here for the same
//! reason: a gate that disagreed with its sibling about what `--help` means
//! would refuse a manual page the other had cleared.
//!
//! Every text is also marked SEALED or not: inside `keyless run --sealed … --`,
//! or reached from a text that is. An act in a sealed text cannot print into
//! the transcript, so it is left out of [`Scan::acts`], unless the call's seals
//! do not count ([`seal::breach`] says when), in which case it is kept and
//! [`Scan::note`] says why the seal did not lift it.
//!
//! This is `hooks/keyless_hooks/vaultscan.py`, held to it by
//! `tests/hook_parity.rs`.

mod functions;
mod kept;
mod piped;
mod seal;
mod texts;
mod verbs;

pub use kept::{Use, kept_scan};
pub use piped::{Piped, piped_programs_at};
pub use seal::{innermost_child, keyless_run_tail};
pub use texts::Blind;
pub use verbs::{is_help, verb_path};

use std::collections::HashSet;

use functions::{calls_function, defined_functions};
use texts::texts;

use super::call::{Call, ToolKind};
use super::config::Config;
use super::event::Event;
use super::kubectl::{self, kubectl_args, kubectl_path, opaque_substitutions};
use super::pyos::{Host, Raised};
use super::scripts::Reading;
use super::shell::text::{py_strip, sub};
use super::shell::{
    head_of, literal_bindings, resolve, rest_after_head, statement_spans, statements, tokens,
};

/// One statement the call runs whose head could be a vault binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    pub head: String,
    /// The arguments as written, flags and quotes kept.
    pub rest: String,
    /// The leading flag-free subcommand path.
    pub path: String,
    /// The script file the act was read from; `None` in the tool call itself.
    pub origin: Option<String>,
}

/// What one Bash call runs, and the script files it could not read as they
/// will run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Scan {
    pub acts: Vec<Act>,
    pub reading: Reading,
    /// Why a sealed act in this call was not lifted, or `""`.
    pub note: String,
    /// Every shell the call runs unsealed whose program arrives on a pipe
    /// from something other than a literal.
    pub blind: Vec<Blind>,
}

/// The acts of every statement in `text`. Help invocations are dropped here,
/// for every binary in both tables.
fn text_acts(text: &str, functions: &HashSet<String>, origin: Option<&str>, out: &mut Vec<Act>) {
    for stmt in statements(text) {
        if !functions.is_empty() && calls_function(stmt, functions) {
            continue;
        }
        let head = head_of(stmt);
        if head.is_empty() || kubectl::HEADS.contains(&head.as_str()) {
            continue;
        }
        let rest = rest_after_head(stmt);
        if is_help(rest) {
            continue;
        }
        out.push(Act {
            path: verb_path(rest),
            rest: rest.to_owned(),
            head,
            origin: origin.map(str::to_owned),
        });
    }
    kubectl_acts(text, origin, out);
}

/// `_kubectl_acts`: the kubectl calls in `text`, each with the path the
/// kubectl module rebuilds, read from a view where every top-level
/// substitution is ONE opaque word.
///
/// A head reads `kubectl` or `porter` only if the text spells it, or joins it
/// across a line continuation, so a text with none of the three is skipped
/// before any view is built.
fn kubectl_acts(text: &str, origin: Option<&str>, out: &mut Vec<Act>) {
    if !(text.contains("kubectl") || text.contains("porter") || text.contains("\\\n")) {
        return;
    }
    let view = opaque_substitutions(text);
    let mut bindings = None;
    for (start, end) in statement_spans(&view) {
        let stmt = sub(&view, start, end);
        let head = head_of(stmt);
        if !kubectl::HEADS.contains(&head.as_str()) {
            continue;
        }
        let mut rest = rest_after_head(stmt).to_owned();
        if is_help(&rest) {
            continue;
        }
        // A variable this same text bound to a literal before this statement
        // IS that literal.
        if rest.contains('$') {
            let bound = bindings.get_or_insert_with(|| literal_bindings(&view));
            rest = resolve(&rest, bound, start);
        }
        let toks = tokens(&rest);
        if let (Some(kpath), Some(args)) = (kubectl_path(&head, &toks), kubectl_args(&head, &toks))
        {
            out.push(Act {
                head: "kubectl".to_owned(),
                rest: args.join(" "),
                path: kpath,
                origin: origin.map(str::to_owned),
            });
        }
        if head != "kubectl" {
            // `porter` keeps its own act, for any row a user writes for it.
            out.push(Act {
                path: verb_path(&rest),
                rest,
                head,
                origin: origin.map(str::to_owned),
            });
        }
    }
}

/// `_scan`: every act of a pre-tool-use Bash call, and what its scripts held.
///
/// # Errors
///
/// Where reading a script raises: see [`crate::hook::scripts::scripts_in`].
pub fn scan(call: &Call, cfg: &Config) -> Result<Scan, Raised> {
    let mut out = Scan::default();
    if call.event != Event::PreToolUse || call.kind != ToolKind::Shell || call.tool != "Bash" {
        return Ok(out);
    }
    let cmd = call.command.as_str();
    if py_strip(cmd).is_empty() {
        return Ok(out);
    }
    let interpreters: Vec<&str> = cfg.interpreters.iter().filter_map(|v| v.as_str()).collect();
    out.reading.call = cmd.to_owned();
    let host = Host::from_process();
    let found = texts(
        cmd,
        &interpreters,
        &call.cwd,
        &mut out.reading,
        &mut out.blind,
        &host,
    )?;
    let functions = defined_functions(found.iter().map(|(t, o, _)| (t.as_str(), o.is_some())));
    let none = HashSet::new();
    let mut sealed_acts = Vec::new();
    for (text, origin, sealed) in &found {
        let skip = if origin.is_some() { &functions } else { &none };
        let into = if *sealed {
            &mut sealed_acts
        } else {
            &mut out.acts
        };
        text_acts(text, skip, origin.as_deref(), into);
    }
    if !sealed_acts.is_empty() {
        out.note = seal::breach(&found);
        if !out.note.is_empty() {
            out.acts.extend(sealed_acts);
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
pub(crate) mod tests;
