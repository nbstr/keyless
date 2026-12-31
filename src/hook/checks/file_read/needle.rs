//! What a text naming any protected file must contain: the longest literal
//! run of each pattern's basename. It only ever skips work.

use std::cell::RefCell;
use std::collections::BTreeSet;

use regex::Regex;

use super::super::strings;
use crate::hook::config::Config;

thread_local! {
    /// The needle of the protected list last asked about.
    static KEPT: RefCell<Option<(Vec<String>, Regex)>> = const { RefCell::new(None) };
}

/// `_needle`: one alternation of the longest literal run of each protected
/// pattern's basename. An empty run matches everything, as Python's does.
pub fn needle(cfg: &Config) -> Option<Regex> {
    let protected: Vec<String> = strings(&cfg.protected)
        .into_iter()
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    let kept = KEPT.with(|k| {
        k.borrow()
            .as_ref()
            .filter(|(list, _)| *list == protected)
            .map(|(_, re)| re.clone())
    });
    if kept.is_some() {
        return kept;
    }
    let runs: BTreeSet<String> = protected
        .iter()
        .map(|p| regex::escape(longest_run(basename(p))))
        .collect();
    let re = Regex::new(&runs.into_iter().collect::<Vec<_>>().join("|")).ok()?;
    KEPT.with(|k| *k.borrow_mut() = Some((protected, re.clone())));
    Some(re)
}

/// `p.rsplit("/", 1)[-1]`.
fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `max(re.split(r"[*?\[\]]", name), key=len)`: the first longest piece.
fn longest_run(name: &str) -> &str {
    name.split(['*', '?', '[', ']']).fold("", |best, piece| {
        if piece.chars().count() > best.chars().count() {
            piece
        } else {
            best
        }
    })
}
