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
        .map(|p| regex::escape(needle_run(p)))
        .collect();
    let re = Regex::new(&runs.into_iter().collect::<Vec<_>>().join("|")).ok()?;
    KEPT.with(|k| *k.borrow_mut() = Some((protected, re.clone())));
    Some(re)
}

/// `_needle_run`: the longest literal run of the pattern's basename, or, for a
/// basename that is all glob, of the whole pattern. An empty run would put an
/// empty alternative in the needle, which matches every text.
fn needle_run(p: &str) -> &str {
    let run = longest_run(basename(p));
    if run.is_empty() {
        longest_piece(p, &['*', '?', '[', ']', '/', '~'])
    } else {
        run
    }
}

/// `p.rsplit("/", 1)[-1]`.
fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `max(re.split(r"[*?\[\]]", name), key=len)`: the first longest piece.
fn longest_run(name: &str) -> &str {
    longest_piece(name, &['*', '?', '[', ']'])
}

/// The first longest piece of `text` split at any of `at`, as Python's `max`
/// over `re.split` picks it.
fn longest_piece<'a>(text: &'a str, at: &[char]) -> &'a str {
    text.split(at).fold("", |best, piece| {
        if piece.chars().count() > best.chars().count() {
            piece
        } else {
            best
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{needle, needle_run};
    use crate::hook::config::Config;

    #[test]
    fn an_all_glob_basename_needs_its_directory_name() {
        assert_eq!(needle_run("~/.copilot/mcp-secrets/*"), "mcp-secrets");
        assert_eq!(needle_run("~/.ssh/id_*"), "id_");
    }

    #[test]
    fn the_default_needle_does_not_match_every_text() {
        let re = needle(&Config::default()).unwrap();
        assert!(!re.is_match("echo hello"));
        assert!(re.is_match("cat ~/.copilot/mcp-secrets/index.json"));
        assert!(re.is_match("cat .env"));
    }
}
