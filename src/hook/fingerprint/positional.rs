//! Credentials proven by the grammar AROUND them: `fingerprint.py`'s
//! `_URL_AUTH`, `_BEARER` and `_FLAG`, each yielding every match's start and
//! its value's byte span, in `finditer` order. The caller filters and counts.
//!
//! `_BEARER` and `_FLAG` are compiled, with `re.IGNORECASE` spelled out per
//! letter by Python's own folding ([`super::chars::ci_pattern`]), because
//! `regex` is built without its Unicode case tables. `_URL_AUTH` is walked by
//! hand: its two counted runs are negated Unicode classes, which `regex` would
//! build into an automaton of a hundred-odd copies of every non-space code
//! point on each fresh process, and the walk below is exact without one.

use std::sync::LazyLock;

use regex::Regex;

use super::chars::{CI_EXTRA, ci_pattern};
use crate::hook::shell::text::{from, py_space};

/// One match: where it starts, and the value group's span.
pub struct Hit {
    pub start: usize,
    pub value: (usize, usize),
}

/// `[^\S\n]`, for a `regex` class.
const HSPACE: &str = r"[\s\x1C-\x1F&&[^\n]]";

fn value_class() -> String {
    format!(r"[A-Za-z0-9._~+/=\-{CI_EXTRA}]")
}

static BEARER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let kinds = ["bearer", "token", "basic"].map(ci_pattern).join("|");
    Regex::new(&format!(
        r"{auth}{HSPACE}*:{HSPACE}*(?:{kinds}){HSPACE}+({v}{{16,}})",
        auth = ci_pattern("authorization"),
        v = value_class(),
    ))
    .ok()
});

static FLAG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let sep = r"[_\-]?";
    let kw = [
        ci_pattern("token"),
        format!("{}{sep}{}", ci_pattern("api"), ci_pattern("key")),
        ci_pattern("apikey"),
        ci_pattern("password"),
        ci_pattern("secret"),
        format!("{}{sep}{}", ci_pattern("auth"), ci_pattern("token")),
    ]
    .join("|");
    Regex::new(&format!(
        r"--?(?:{kw})(?:[= ]|{HSPACE}+)({v}{{16,}})",
        v = value_class()
    ))
    .ok()
});

fn compiled(re: &'static LazyLock<Option<Regex>>, text: &str) -> Vec<Hit> {
    let Some(re) = re.as_ref() else {
        return Vec::new();
    };
    re.captures_iter(text)
        .filter_map(|c| {
            let whole = c.get(0)?;
            let value = c.get(1)?;
            Some(Hit {
                start: whole.start(),
                value: (value.start(), value.end()),
            })
        })
        .collect()
}

/// `_BEARER.finditer(text)`. Every match holds a `:` after the word.
pub fn bearer(text: &str) -> Vec<Hit> {
    if !text.contains(':') {
        return Vec::new();
    }
    compiled(&BEARER, text)
}

/// `_FLAG.finditer(text)`. Every match opens with a `-`.
pub fn flag(text: &str) -> Vec<Hit> {
    if !text.contains('-') {
        return Vec::new();
    }
    compiled(&FLAG, text)
}

fn scheme_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"+.-".contains(&c)
}

/// The end of a run of `ok` characters from byte `at`, if it holds at least
/// `min` and at most `max` of them; the run is maximal either way.
fn run(text: &str, at: usize, ok: impl Fn(char) -> bool, min: usize, max: usize) -> Option<usize> {
    let mut n = 0;
    let mut end = at;
    for c in from(text, at).chars() {
        if !ok(c) {
            break;
        }
        n += 1;
        if n > max {
            return None;
        }
        end += c.len_utf8();
    }
    (n >= min).then_some(end)
}

/// The userinfo and password after a scheme's `://` at byte `slashes`: the
/// password's span and the match's end, or `None`.
///
/// `[^\s/:@]{1,64}:` — the class excludes `:`, so the run must be maximal and
/// end on one. `([^\s/@"']{8,128})@` — the class excludes `@`, so the same.
/// A run past its bound leaves a class character where the delimiter must be,
/// whatever is given back, so it fails.
fn userinfo(text: &str, slashes: usize) -> Option<((usize, usize), usize)> {
    let user_end = run(
        text,
        slashes + 3,
        |c| !py_space(c) && !"/:@".contains(c),
        1,
        64,
    )?;
    if text.as_bytes().get(user_end) != Some(&b':') {
        return None;
    }
    let pass_start = user_end + 1;
    let pass_end = run(
        text,
        pass_start,
        |c| !py_space(c) && !"/@\"'".contains(c),
        8,
        128,
    )?;
    if text.as_bytes().get(pass_end) != Some(&b'@') {
        return None;
    }
    Some(((pass_start, pass_end), pass_end + 1))
}

/// `_URL_AUTH.finditer(text)`:
/// `[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s/:@]{1,64}:([^\s/@"']{8,128})@`.
///
/// A start `s` matches only through the `://` its maximal scheme run reaches,
/// so each `://` is tried from the leftmost start that reaches it; a start
/// that fails there fails for every start reaching the same `://`, because
/// what follows is the same text.
pub fn url_auth(text: &str) -> Vec<Hit> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0;
    let mut search = 0;
    while let Some(found) = from(text, search).find("://") {
        let slashes = search + found;
        search = slashes + 1;
        // The scheme run: 1..=15 scheme characters right before `://`, after
        // one letter, all at or past where the last match ended.
        let mut first = slashes;
        while first > 0
            && slashes - first < 15
            && b.get(first - 1).copied().is_some_and(scheme_char)
        {
            first -= 1;
        }
        let start = (first.saturating_sub(1)..slashes.saturating_sub(1)).find(|&s| {
            s >= pos
                && b.get(s).is_some_and(u8::is_ascii_alphabetic)
                && (s + 1..slashes).all(|k| b.get(k).copied().is_some_and(scheme_char))
        });
        let Some(start) = start else { continue };
        if let Some((value, end)) = userinfo(text, slashes) {
            out.push(Hit { start, value });
            pos = end;
            search = end;
        }
    }
    out
}
