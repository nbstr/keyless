//! The script files a Bash call runs, read for a check that judges a call's own
//! statements, and the variables a text assigns once.
//!
//! The vault scan already follows a call into its scripts and records which
//! files it read; that list decides whether there is anything here to do. When
//! a file spells what the caller looks for, the call is followed again with
//! [`scripts_in`], reading every statement. This is the `run_scripts` half of
//! `hooks/keyless_hooks/filetexts.py`, and its `bind_names`; KL-SWITCH is the
//! first Rust caller, so `printed_scripts` stays with KL-FILE's and KL-ENV's
//! script ports (nbstr/keyless#117).

mod binding;

pub use binding::bind_names;

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use super::call::Call;
use super::checks::strings;
use super::checks::vault::scan_for_scripts;
use super::config::Config;
use super::cwdwalk::{starts, walk};
use super::pyos::{Host, Raised, isabs};
use super::scriptpaths::{MAX_SCRIPT_BYTES, read};
use super::scripts::{Reading, scripts_in};
use super::secretpaths::is_protected;
use super::shell::command_texts_in;
use super::shell::expansion;
use super::shell::text::sub;
use super::vaultscan::seal::{innermost_child, keyless_run_tail};

/// `_DEPTH`: how many files deep a call is followed.
const DEPTH: usize = 3;

/// One script file: where it is, the directory it runs in, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub path: String,
    pub cwd: String,
    pub text: String,
}

/// `_MANIFEST`: heads whose script text sits in a manifest.
static MANIFEST: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:make|npm|pnpm|yarn|bun)\b").ok());

/// `run_scripts`: each script the call runs, whatever becomes of its output.
/// `needle` is the caller's test of a script's text.
///
/// # Errors
///
/// Where the scan or reading a script raises.
pub fn run_scripts(
    call: &Call,
    cfg: &Config,
    needle: &dyn Fn(&str) -> bool,
    host: &Host,
) -> Result<Vec<Script>, Raised> {
    let cmd = call.command.as_str();
    let mut wanted = holding(call, cfg, needle)?;
    // Every match holds one of the heads, so a command holding none is
    // answered without building the pattern.
    let manifest = ["make", "npm", "yarn", "bun"]
        .iter()
        .any(|h| cmd.contains(h))
        && MANIFEST.as_ref().is_some_and(|re| re.is_match(cmd));
    if wanted.is_empty() && !manifest {
        return Ok(Vec::new());
    }
    let interpreters = strings(&cfg.interpreters);
    let mut reading = Reading {
        call: cmd.to_owned(),
        ..Reading::default()
    };
    let start = if !call.cwd.is_empty() && isabs(&call.cwd) {
        call.cwd.clone()
    } else {
        host.getcwd()?.to_owned()
    };
    let mut out = Vec::new();
    let mut level: Vec<(String, Vec<String>, Option<String>)> =
        call_texts(cmd, &interpreters, &start, host)?
            .into_iter()
            .map(|(text, cwds)| (text, cwds, None))
            .collect();
    for _ in 0..DEPTH {
        let mut nested = Vec::new();
        for (text, cwds, origin) in &level {
            let found = scripts_in(
                text,
                cwds,
                &mut reading,
                origin.is_none(),
                origin.as_deref(),
                host,
            )?;
            for f in found {
                if !f.origin.is_empty()
                    && is_protected(&f.origin, &f.cwd, &cfg.protected, &cfg.allowed, true, host)?
                        .is_some()
                {
                    continue;
                }
                wanted.remove(&f.origin);
                let script = Script {
                    cwd: if f.cwd.is_empty() {
                        start.clone()
                    } else {
                        f.cwd
                    },
                    path: f.origin,
                    text: f.text,
                };
                let mut walk = |t: &str, d: &Vec<String>| starts(t, d, host);
                for (inner, ran) in command_texts_in(
                    &script.text,
                    &interpreters,
                    vec![script.cwd.clone()],
                    &mut walk,
                )? {
                    nested.push((inner, ran, Some(script.path.clone())));
                }
                out.push(script);
            }
        }
        level = nested;
        if wanted.is_empty() && !manifest {
            break;
        }
    }
    Ok(out)
}

/// `_holding`: the files this call runs whose text spells what the caller
/// looks for.
fn holding(
    call: &Call,
    cfg: &Config,
    needle: &dyn Fn(&str) -> bool,
) -> Result<BTreeSet<String>, Raised> {
    let scan = scan_for_scripts(call, cfg)?;
    let mut paths: Vec<&String> = scan.reading.seen.iter().collect();
    paths.sort();
    Ok(paths
        .into_iter()
        .filter(|path| {
            read(path, MAX_SCRIPT_BYTES)
                .is_some_and(|blob| !blob.is_empty() && needle(&String::from_utf8_lossy(&blob)))
        })
        .cloned()
        .collect())
}

/// `_call_texts`: the call's own command lines and the child of each
/// `keyless run`, each with the directories it runs in.
fn call_texts(
    cmd: &str,
    interpreters: &[&str],
    start: &str,
    host: &Host,
) -> Result<Vec<(String, Vec<String>)>, Raised> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut pending = vec![(cmd.to_owned(), vec![start.to_owned()])];
    let mut walk_places = |t: &str, d: &Vec<String>| starts(t, d, host);
    while let Some((top, place)) = pending.pop() {
        for (text, cwds) in command_texts_in(&top, &interpreters, place, &mut walk_places)? {
            for view in [Some(text.clone()), expansion(&text)].into_iter().flatten() {
                if !seen.insert((view.clone(), cwds.clone())) {
                    continue;
                }
                let (spans, ran) = walk(&view, &cwds, host)?;
                for (&(a, b), at) in spans.iter().zip(ran) {
                    let (tail, seals) = keyless_run_tail(sub(&view, a, b));
                    let (child, _sealed) = innermost_child(tail, seals);
                    if !child.is_empty() {
                        pending.push((child, at));
                    }
                }
                out.push((view, cwds.clone()));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
#[path = "tests.rs"]
mod tests;
