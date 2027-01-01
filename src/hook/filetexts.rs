//! The script files a Bash call runs, read for the checks that judge a call's
//! own statements: KL-FILE and KL-ENV through [`printed_scripts`], KL-SWITCH
//! through [`run_scripts`].
//!
//! The vault scan already follows a call into its scripts, and its reading
//! says which files it read. That list decides whether there is anything here
//! to do: when no file spells what the caller is looking for, nothing is parsed
//! a second time, so an ordinary script costs one bounded read.
//!
//! When one does, the call is followed again with `scripts_in`, keeping only
//! the statements whose output reaches the transcript, and only the scripts
//! those statements run ([`crate::hook::printed`]). A credential file is itself
//! read as a script by `source .env`. Its text is never returned: a refusal
//! quotes the statement it refuses. [`run_scripts`] reads every statement
//! instead, for an act that needs no output. This is
//! `hooks/keyless_hooks/filetexts.py`.
//!
//! debt: [`DEPTH`] files deep, the vault scan's bound, and what `scriptpaths`
//!       leaves unread is unread here. A `make` target or an npm script is
//!       followed without the cheap test, since its text is not one of the
//!       files read. Quote splicing and globs are not undone for the test:
//!       `cat .e*` in a script is not seen.
//!       Upgrade trigger: a replayed session prints a credential file through one.

mod binding;

use std::cell::OnceCell;
use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

pub use binding::{Binder, bind_names};

use super::call::Call;
use super::config::Config;
use super::cwdwalk::Dirs;
use super::cwdwalk::Walk;
use super::cwdwalk::starts;
use super::localtexts::Text;
use super::printed::printed_texts;
use super::pyos::{Host, Raised};
use super::scriptpaths::{MAX_SCRIPT_BYTES, read};
use super::scripts::{Reading, scripts_in};
use super::secretpaths::is_protected;
use super::shell::text::{from, py_space, sub};
use super::shell::{Names, command_texts_in, expansion};
use super::vaultscan::{
    Piped, Use, innermost_child, kept_scan, keyless_run_tail, piped_programs_at,
};

/// How many files deep a call is followed.
const DEPTH: usize = 3;

/// The words [`MANIFEST`] matches, each a substring of any text it matches.
const MANIFEST_HEADS: &[&str] = &["make", "npm", "pnpm", "yarn", "bun"];

/// Heads whose script text sits in a manifest, which the vault scan's reading
/// cannot list.
static MANIFEST: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:make|npm|pnpm|yarn|bun)\b").ok());

/// One script file: where it is, the directory it runs in, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub path: String,
    pub cwd: String,
    pub text: String,
}

/// `printed_scripts`: each script whose output reaches the transcript, with
/// the texts of it that print. A run inside a seal prints nothing. `how` is
/// how the caller shares the call's scan ([`kept_scan`]). `needle` builds what
/// a text the caller looks for must hold, and is called only when some file is
/// there to test: most calls run no script, and building it is most of the cost
/// of one that runs none.
///
/// # Errors
///
/// Where reading a script or walking its directories raises.
pub fn printed_scripts(
    call: &Call,
    cfg: &Config,
    needle: &dyn Fn() -> Option<Regex>,
    start: &Dirs,
    how: Use,
    host: &Host,
) -> Result<Vec<(Script, Vec<Text>)>, Raised> {
    let cmd = call.command.as_str();
    let built: OnceCell<Option<Regex>> = OnceCell::new();
    let spells = |text: &str| {
        built
            .get_or_init(needle)
            .as_ref()
            .is_some_and(|r| r.is_match(text))
    };
    let mut wanted = holding(call, cfg, &spells, how)?;
    let manifest = MANIFEST_HEADS.iter().any(|h| cmd.contains(h))
        && MANIFEST.as_ref().is_some_and(|r| r.is_match(cmd));
    if wanted.is_empty() && !manifest {
        return Ok(Vec::new());
    }
    let mut reading = Reading {
        call: cmd.to_owned(),
        ..Reading::default()
    };
    let first = start.first().cloned().unwrap_or_default();
    let mut out = Vec::new();
    let mut level: Vec<(String, Dirs, Option<String>)> = call_texts(cmd, &first, host)?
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
                        first.clone()
                    } else {
                        f.cwd
                    },
                    path: f.origin,
                    text: f.text,
                };
                let texts = if !wanted.is_empty() || manifest || spells(&script.text) {
                    printed_texts(&script.text, &vec![script.cwd.clone()], host)?
                } else {
                    Vec::new()
                };
                for inner in &texts {
                    nested.push((
                        inner.text.clone(),
                        inner.cwds.clone(),
                        Some(script.path.clone()),
                    ));
                }
                out.push((script, texts));
            }
        }
        level = nested;
        if wanted.is_empty() && !manifest {
            // Every file that spells it has been reached.
            break;
        }
    }
    Ok(out)
}

/// `vaultscan.script_paths`: the path of every script file the vault scan read
/// for this call, nested ones included.
fn script_paths(call: &Call, cfg: &Config, how: Use) -> Result<Vec<String>, Raised> {
    let mut paths: Vec<String> = kept_scan(call, cfg, how)?
        .reading
        .seen
        .iter()
        .cloned()
        .collect();
    paths.sort();
    Ok(paths)
}

/// `_holding`: the files this call runs whose text spells what the caller
/// looks for.
fn holding(
    call: &Call,
    cfg: &Config,
    spells: &dyn Fn(&str) -> bool,
    how: Use,
) -> Result<HashSet<String>, Raised> {
    let mut out = HashSet::new();
    for path in script_paths(call, cfg, how)? {
        if let Some(blob) = read(&path, MAX_SCRIPT_BYTES)
            && !blob.is_empty()
            && spells(&String::from_utf8_lossy(&blob))
        {
            out.insert(path);
        }
    }
    Ok(out)
}

/// The program each literal printer hands a shell in `view`: `echo 'bash x.sh'
/// | sh`, `eval "$(echo 'bash x.sh')"` (`piped`). A sealed one prints nothing,
/// so it counts only where output does not matter.
fn push_piped(view: &str, walk: &Walk, printed: bool, pending: &mut Vec<(String, Dirs)>) {
    for (offset, piped, sealed) in piped_programs_at(view) {
        if let Piped::Literal(program) = piped
            && !(sealed && printed)
        {
            pending.push((program, walk.at(offset).clone()));
        }
    }
}

/// `_call_texts`: the call's own command lines that print, the child of each
/// unsealed `keyless run` and the program each literal printer pipes into a
/// shell, each with the directories it runs in.
fn call_texts(cmd: &str, start: &str, host: &Host) -> Result<Vec<(String, Dirs)>, Raised> {
    let mut out: Vec<(String, Dirs)> = Vec::new();
    let mut known: HashSet<(String, Dirs)> = HashSet::new();
    let mut pending: Vec<(String, Dirs)> = vec![(cmd.to_owned(), vec![start.to_owned()])];
    while let Some((top, place)) = pending.pop() {
        let shown = printed_texts(&top, &place, host)?;
        // A producer piped into a shell is no printing statement, so the
        // printing view has blanked it: read the pipes off the call itself,
        // where the shell that runs the program prints.
        let first = shown.first().map_or("", |t| t.text.as_str());
        let top_walk = Walk::new(&top, &place, host)?;
        for (offset, piped, sealed) in piped_programs_at(&top) {
            if let Piped::Literal(program) = piped
                && !sealed
                && from(first, offset)
                    .chars()
                    .next()
                    .is_some_and(|c| !py_space(c))
            {
                pending.push((program, top_walk.at(offset).clone()));
            }
        }
        for text in shown {
            let expanded = expansion(&text.text);
            for view in std::iter::once(Some(text.text.clone())).chain(std::iter::once(expanded)) {
                let Some(view) = view else {
                    continue;
                };
                if !known.insert((view.clone(), text.cwds.clone())) {
                    continue;
                }
                let walk = Walk::new(&view, &text.cwds, host)?;
                for (&(a, b), ran) in walk.spans.iter().zip(&walk.cwds) {
                    let (tail, seals) = keyless_run_tail(sub(&view, a, b));
                    let (child, sealed) = innermost_child(tail, seals);
                    if !child.is_empty() && !sealed {
                        pending.push((child, ran.clone()));
                    }
                }
                push_piped(&view, &walk, true, &mut pending);
                out.push((view, text.cwds.clone()));
            }
        }
    }
    Ok(out)
}

/// `run_scripts`: each script the call runs, whatever becomes of its output.
/// `needle` is the caller's test of a script's text; `how` is how the caller
/// shares the call's scan ([`kept_scan`]).
///
/// # Errors
///
/// Where reading a script or walking its directories raises.
pub fn run_scripts(
    call: &Call,
    cfg: &Config,
    interpreters: &dyn Names,
    needle: &dyn Fn(&str) -> bool,
    start: &str,
    how: Use,
    host: &Host,
) -> Result<Vec<Script>, Raised> {
    let cmd = call.command.as_str();
    let mut wanted = holding(call, cfg, needle, how)?;
    let manifest = MANIFEST_HEADS.iter().any(|h| cmd.contains(h))
        && MANIFEST.as_ref().is_some_and(|r| r.is_match(cmd));
    if wanted.is_empty() && !manifest {
        return Ok(Vec::new());
    }
    let mut reading = Reading {
        call: cmd.to_owned(),
        ..Reading::default()
    };
    let mut walk_places = |t: &str, d: &Dirs| starts(t, d, host);
    let mut out = Vec::new();
    let mut level: Vec<(String, Dirs, Option<String>)> =
        run_call_texts(cmd, interpreters, start, host)?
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
                        start.to_owned()
                    } else {
                        f.cwd
                    },
                    path: f.origin,
                    text: f.text,
                };
                let inner = command_texts_in(
                    &script.text,
                    interpreters,
                    vec![script.cwd.clone()],
                    &mut walk_places,
                )?;
                for (text, ran) in inner {
                    nested.push((text, ran, Some(script.path.clone())));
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

/// `_call_texts` for [`run_scripts`]: every command line of the call, and the
/// child of each `keyless run`, sealed or not, each with the directories it
/// runs in.
fn run_call_texts(
    cmd: &str,
    interpreters: &dyn Names,
    start: &str,
    host: &Host,
) -> Result<Vec<(String, Dirs)>, Raised> {
    let mut out: Vec<(String, Dirs)> = Vec::new();
    let mut known: HashSet<(String, Dirs)> = HashSet::new();
    let mut pending: Vec<(String, Dirs)> = vec![(cmd.to_owned(), vec![start.to_owned()])];
    let mut walk_places = |t: &str, d: &Dirs| starts(t, d, host);
    while let Some((top, place)) = pending.pop() {
        for (text, cwds) in command_texts_in(&top, interpreters, place, &mut walk_places)? {
            let expanded = expansion(&text);
            for view in [Some(text), expanded].into_iter().flatten() {
                if !known.insert((view.clone(), cwds.clone())) {
                    continue;
                }
                let walk = Walk::new(&view, &cwds, host)?;
                for (&(a, b), ran) in walk.spans.iter().zip(&walk.cwds) {
                    let (tail, seals) = keyless_run_tail(sub(&view, a, b));
                    let (child, _sealed) = innermost_child(tail, seals);
                    if !child.is_empty() {
                        pending.push((child, ran.clone()));
                    }
                }
                push_piped(&view, &walk, false, &mut pending);
                out.push((view, cwds.clone()));
            }
        }
    }
    Ok(out)
}
