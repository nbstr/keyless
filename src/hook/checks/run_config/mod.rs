//! KL-CONFIG: `keyless run` does not take its store programs from its caller.
//!
//! `stores.<store>.binary` names the program `keyless run` executes to read a
//! credential, which holds the value before the masker does. A config the
//! caller names for one call — `--config FILE`, `KEYLESS_CONFIG=FILE`,
//! `XDG_CONFIG_HOME=DIR` — skips the default (nbstr/keyless#62). The refusal is
//! as narrow as the harm: an agent-run `keyless run` whose config sets a
//! store's `binary` or `probe_binary`, cannot be read now, or is written by the
//! same command. This is `hooks/keyless_hooks/checks/run_config.py`, whose
//! docstring carries the ceiling and the debt.

mod message;
mod named;

use message::message;

use std::collections::BTreeSet;

use serde_json::Value;

use super::{detail, prefix, strings};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::cwdwalk::cwds;
use crate::hook::declarations::read_bounded;
use crate::hook::event::Event;
use crate::hook::pyjson::{self, Dups, Json};
use crate::hook::pyos::{self, Host, Raised, isabs, realpath};
use crate::hook::scriptpaths::resolve;
use crate::hook::statement_writes::{statements_of, views};
use crate::hook::verdict::Opinion;

pub const CHECK: &str = "KL-CONFIG";

const CONFIG_FLAG: &str = "--config";
const VARIABLES: &[&str] = &["KEYLESS_CONFIG", "XDG_CONFIG_HOME"];
const PROGRAM_KEYS: &[&str] = &["binary", "probe_binary"];

/// Why a named config is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    SetsProgram,
    Unreadable,
    Written,
}

impl Reason {
    const fn code(self) -> &'static str {
        match self {
            Reason::SetsProgram => "sets-program",
            Reason::Unreadable => "unreadable",
            Reason::Written => "written",
        }
    }
}

/// The KL-CONFIG check.
///
/// # Errors
///
/// Where resolving a path raises.
pub fn run(call: &Call, cfg: &Config) -> Result<Option<Opinion>, Raised> {
    if call.event != Event::PreToolUse || call.tool != "Bash" {
        return Ok(None);
    }
    let cmd = call.command.as_str();
    if cmd.is_empty() {
        return Ok(None);
    }
    let flat = cmd.replace(['\'', '"', '\\'], "");
    if !flat.contains("keyless")
        || !(flat.contains(CONFIG_FLAG) || VARIABLES.iter().any(|v| flat.contains(v)))
    {
        return Ok(None);
    }
    let host = Host::from_process();
    let interpreters = strings(&cfg.interpreters);
    let start = vec![if !call.cwd.is_empty() && isabs(&call.cwd) {
        call.cwd.clone()
    } else {
        host.getcwd()?.to_owned()
    }];
    // Each config once, however many runs name it.
    let mut asked: Vec<(String, Vec<String>)> = Vec::new();
    for (name, at) in named::named_configs(cmd, &start, &interpreters, &host)? {
        let mut places = Vec::new();
        for cwd in &at {
            if let Some(path) = resolve(&name, cwd, &host)?
                && !path.is_empty()
                && !path.contains('\0')
            {
                places.push(path);
            }
        }
        if !asked.iter().any(|(n, p)| *n == name && *p == places) {
            asked.push((name, places));
        }
    }
    if asked.is_empty() {
        return Ok(None);
    }
    let wanted: BTreeSet<String> = asked.iter().flat_map(|(_, p)| p.iter().cloned()).collect();
    let written = written(&wanted, call, &start, &interpreters, &host)?;
    for (name, candidates) in &asked {
        if let Some((reason, shown)) = judge(name, candidates, &written, &host) {
            return Ok(Some(Opinion::Deny {
                message: message(reason, &shown),
                detail: detail(vec![
                    ("reason", Value::String(reason.code().into())),
                    ("config", Value::String(prefix(&shown, 160))),
                ]),
            }));
        }
    }
    Ok(None)
}

/// `_judge`: (reason, path) when this config can choose a store program.
fn judge(
    name: &str,
    candidates: &[String],
    written: &BTreeSet<String>,
    host: &Host,
) -> Option<(Reason, String)> {
    let Some(first) = candidates.first() else {
        return Some((Reason::Unreadable, name.to_owned()));
    };
    let config = crate::paths::resolve::Resolution::discover(None)
        .config
        .path;
    let default = realpath(&pyos::lossy(config.as_os_str()), host);
    if candidates.iter().all(|p| realpath(p, host) == default) {
        return None;
    }
    if candidates.iter().any(|p| written.contains(p)) {
        return Some((Reason::Written, first.clone()));
    }
    let documents: Vec<(&String, Option<Json>)> =
        candidates.iter().map(|p| (p, parsed(p))).collect();
    for (path, document) in &documents {
        if document.as_ref().is_some_and(names_program) {
            return Some((Reason::SetsProgram, (*path).clone()));
        }
    }
    if documents.iter().all(|(_, d)| d.is_none()) {
        return Some((Reason::Unreadable, first.clone()));
    }
    None
}

/// `_parsed`: the document as its pairs, so a repeated key hides nothing.
fn parsed(path: &str) -> Option<Json> {
    match pyjson::parse(&read_bounded(path)?, Dups::Keep, true)? {
        doc @ Json::Object(_) => Some(doc),
        _ => None,
    }
}

fn names_program(document: &Json) -> bool {
    let Json::Object(pairs) = document else {
        return false;
    };
    pairs
        .iter()
        .any(|(key, value)| key == "stores" && holds_program(value))
}

fn holds_program(value: &Json) -> bool {
    let Json::Object(pairs) = value else {
        return false;
    };
    pairs
        .iter()
        .any(|(key, inner)| PROGRAM_KEYS.contains(&key.as_str()) || holds_program(inner))
}

/// `_written`: the paths of `wanted` a statement of this call writes. keyless's
/// own verbs do not count, except through a redirect.
fn written(
    wanted: &BTreeSet<String>,
    call: &Call,
    start: &[String],
    interpreters: &[&str],
    host: &Host,
) -> Result<BTreeSet<String>, Raised> {
    let mut out = BTreeSet::new();
    if wanted.is_empty() {
        return Ok(out);
    }
    let cmd = call.command.as_str();
    let protected = |p: &str| wanted.contains(p);
    for (text, raw) in views(cmd, cmd, interpreters) {
        let walk = cwds(&text, start, host)?;
        for (stmt, at) in statements_of(&text, &raw).iter().zip(walk) {
            if stmt.head == "keyless" {
                for target in &stmt.redirected {
                    for cwd in &at {
                        if let Some(path) = resolve(target, cwd, host)?
                            && wanted.contains(&path)
                        {
                            out.insert(path);
                        }
                    }
                }
                continue;
            }
            for (cand, start) in stmt.operands(&interpreters) {
                for cwd in &at {
                    let Some(path) = resolve(&cand, cwd, host)? else {
                        continue;
                    };
                    if wanted.contains(&path)
                        && !out.contains(&path)
                        && stmt.writes(&cand, start, Some(&path), cwd, &protected, host)?
                    {
                        out.insert(path);
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "tests.rs"]
mod tests;
