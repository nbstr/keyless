//! Which config each `keyless run` of a call is handed, by the binary's own
//! order: `--config`, then `KEYLESS_CONFIG`, then an absolute
//! `XDG_CONFIG_HOME`, set on the statement or exported before it. Runs nested
//! in runs are followed [`RUN_DEPTH`] deep. `_named_configs` and its helpers of
//! `hooks/keyless_hooks/checks/run_config.py`.

use std::collections::{BTreeSet, HashMap};

use super::{CONFIG_FLAG, VARIABLES};
use crate::hook::cwdwalk::{Dirs, cwds};
use crate::hook::filetexts::bind_names;
use crate::hook::pyos::{Host, Raised};
use crate::hook::shell::expansion;
use crate::hook::shell::languages::is_foreign;
use crate::hook::shell::text::sub;
use crate::hook::shell::{
    assignment_split, command_texts, head_of, is_wrapper, rest_after_head, statement_spans, tokens,
    unquote, words,
};
use crate::hook::vaultscan::seal::keyless_run_tail;

const EXPORTERS: &[&str] = &["export", "declare", "typeset"];
/// `keyless` options that take the next word.
const VALUED: &[&str] = &["-s", "--secret", CONFIG_FLAG, "--audit", "--env"];
/// Runs nested in runs are followed this deep, and one deeper is refused
/// unread.
const RUN_DEPTH: usize = 8;

/// `_named_configs`: (config path as spelled, directories) for every
/// `keyless run` in the call whose command picks the config.
pub(super) fn named_configs(
    cmd: &str,
    start: &[String],
    interpreters: &[&str],
    host: &Host,
) -> Result<Vec<(String, Dirs)>, Raised> {
    let mut out = Vec::new();
    let mut ambient: HashMap<String, String> = HashMap::new();
    let shells: Vec<&str> = interpreters
        .iter()
        .copied()
        .filter(|h| !is_foreign(h))
        .collect();
    let bind = bind_names(cmd);
    let mut pending: std::collections::VecDeque<(String, usize)> =
        std::iter::once((cmd.to_owned(), 0)).collect();
    let mut seen = BTreeSet::new();
    while let Some((top, depth)) = pending.pop_front() {
        for text in command_texts(&top, &shells) {
            for view in [Some(text.clone()), expansion(&text)].into_iter().flatten() {
                if !seen.insert(view.clone()) {
                    continue;
                }
                let spans = statement_spans(&view);
                let walk = cwds(&view, start, host)?;
                for (&(a, b), at) in spans.iter().zip(walk) {
                    let stmt = bind(sub(&view, a, b));
                    let (child, _sealed) = keyless_run_tail(&stmt);
                    if !child.is_empty() && depth < RUN_DEPTH {
                        pending.push_back((child, depth + 1));
                    } else if child.starts_with("keyless") {
                        return Ok(vec![(
                            format!("a config named ${RUN_DEPTH} runs deep"),
                            start.to_vec(),
                        )]);
                    }
                    let given = assigned(&stmt);
                    let head = head_of(&stmt);
                    if head == "keyless" && verb(&stmt) == "run" {
                        let mut variables = ambient.clone();
                        variables.extend(given);
                        let name = config_of(&stmt, &variables);
                        if !name.is_empty() {
                            out.push((name, at));
                        }
                    } else if head.is_empty() || EXPORTERS.contains(&head.as_str()) {
                        ambient.extend(given);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// `_assigned`: the two variables, where the statement assigns them ahead of
/// its command, or is an `export` of them.
fn assigned(stmt: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut argument = false;
    for (a, b) in words(stmt) {
        let tok = sub(stmt, a, b);
        if let Some((name, value)) = assignment_split(tok, argument) {
            if VARIABLES.contains(&name.as_str()) {
                out.insert(name, unquote(value).to_owned());
            }
            continue;
        }
        let name = unquote(tok).rsplit('/').next().unwrap_or_default();
        if is_wrapper(name) || EXPORTERS.contains(&name) {
            argument = true;
        } else if name == "keyless" {
            break;
        }
    }
    out
}

/// `_run_words`: the words keyless itself reads, before the child command.
fn run_words(stmt: &str) -> Vec<&str> {
    tokens(rest_after_head(stmt))
        .into_iter()
        .take_while(|t| *t != "--")
        .collect()
}

/// `_verb`.
fn verb(stmt: &str) -> String {
    let mut skip = false;
    for tok in run_words(stmt) {
        if skip {
            skip = false;
        } else if tok.starts_with('-') {
            skip = VALUED.contains(&tok);
        } else {
            return tok.to_owned();
        }
    }
    String::new()
}

/// `_config_of`: the config this run reads, or `""` for the default one.
fn config_of(stmt: &str, variables: &HashMap<String, String>) -> String {
    let toks = run_words(stmt);
    let mut in_run = false;
    for (k, tok) in toks.iter().enumerate() {
        if let Some(value) = tok.strip_prefix("--config=") {
            return unquote(value).to_owned();
        }
        if *tok == CONFIG_FLAG {
            return toks
                .get(k + 1)
                .map_or_else(String::new, |t| (*t).to_owned());
        }
        let after_valued = k > 0 && toks.get(k - 1).is_some_and(|p| VALUED.contains(p));
        if VALUED.contains(tok) || after_valued {
            continue;
        }
        if !tok.starts_with('-') {
            if in_run {
                break;
            }
            in_run = true;
        }
    }
    if let Some(config) = variables.get("KEYLESS_CONFIG").filter(|c| !c.is_empty()) {
        return config.clone();
    }
    let home = variables.get("XDG_CONFIG_HOME").map_or("", String::as_str);
    if home.starts_with(['/', '~', '$']) {
        return format!("{}/keyless/config.json", home.trim_end_matches('/'));
    }
    String::new()
}
