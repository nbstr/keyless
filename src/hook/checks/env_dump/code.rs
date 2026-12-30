//! The interpreter code KL-ENV reads, as Python's `env_dump` reads it: its
//! `;`/newline chunks, its names, its sinks and its bindings. Byte scans over
//! ASCII classes, because every class here is ASCII.

use super::expression::skip_space;
use crate::hook::shell::text::{from, sub};

/// `(start, end)` of each `;`/newline-delimited chunk of an interpreter
/// payload. Crude on purpose: a payload is not parsed here, and a window that
/// is too wide only ever makes this gate deny more.
pub(super) fn segments(code: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 0;
    for (at, _) in code.match_indices([';', '\n']) {
        out.push((pos, at));
        pos = at + 1;
    }
    out.push((pos, code.len()));
    out
}

/// Words that put their argument somewhere a human or another program can read
/// it.
///
/// The list is the OPEN side, and that is deliberate: the default in
/// [`super::whole_env`] is still to deny, so a sink nobody enumerated is denied
/// anyway. Only the narrow, provably inert shape (assignment, with the name
/// never reaching a sink) is exempt.
const SINK_WORDS: [&str; 36] = [
    "print",
    "pprint",
    "puts",
    "pp",
    "echo",
    "warn",
    "die",
    "raise",
    "log",
    "table",
    "dump",
    "dumps",
    "stringify",
    "inspect",
    "format",
    "write",
    "writelines",
    "str",
    "repr",
    "send",
    "post",
    "put",
    "output",
    "stdout",
    "stderr",
    "console",
    "json",
    "util",
    "marshal",
    "pickle",
    "printf",
    "sprintf",
    "var_dump",
    "print_r",
    "json_encode",
    "var_export",
];

/// Sinks that are a printer in ONE language and an ordinary variable name in
/// every other, so they are scoped to the interpreter that makes them an act.
///
/// Ruby's `p` is the case that forced this: a full printer, and also the most
/// ordinary variable name there is. Listed globally it would refuse
/// `e = dict(os.environ); p = subprocess.run(c, env=e)`, an inert Python line.
fn language_sinks(lang: &str) -> &'static [&'static str] {
    match lang {
        "ruby" | "irb" => &["p"],
        "perl" => &["say"],
        _ => &[],
    }
}

/// `[A-Za-z0-9_$]`: the characters of a name in the interpreters' code.
fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// `[A-Za-z_$]`: the characters a name may start with.
fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

/// True when a name in `text`, lower-cased, is a sink word for `lang`.
pub(super) fn has_sink(text: &str, lang: &str) -> bool {
    let extra = language_sinks(lang);
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if !bytes.get(at).copied().is_some_and(is_name_start) {
            at += 1;
            continue;
        }
        let start = at;
        while bytes.get(at).copied().is_some_and(is_name_byte) {
            at += 1;
        }
        let word = sub(text, start, at).to_ascii_lowercase();
        if SINK_WORDS.contains(&word.as_str()) || extra.contains(&word.as_str()) {
            return true;
        }
    }
    false
}

/// The name a `NAME = ` or `NAME: ` binds, in the text that ENDS at the
/// expression, or `None` when it is no binding.
///
/// Python's `_COPY_LHS.search`:
///
/// ```text
/// (?<![A-Za-z0-9_$])(?:const|let|var|my|our)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[=:]\s*(?![=~:])[^;&\n]*$
/// ```
///
/// `:` is in there because the JavaScript idiom binds the copy to an option
/// KEY (`spawn(cmd, { env: { ...process.env } })`); it is safe because the sink
/// test has already run on the same prefix. `(?![=~:])` keeps `==`, `=~` and
/// `::` out.
///
/// The search is replayed start by start. At each start only the optional
/// keyword branches: the name is the longest run (a shorter one is followed by
/// a name character, which neither `\s` nor `[=:]` accepts), each `\s*` takes
/// its whole run (a whitespace character is neither a name start nor `[=:]`),
/// and the tail after `[=:]` matches when its first character is not one of
/// `=~:` and nothing after it is `;`, `&` or a newline. So `myenv = ...` binds
/// `env`, exactly as Python's greedy keyword does.
pub(super) fn copy_name(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    for start in 0..=text.len() {
        if !text.is_char_boundary(start) {
            continue;
        }
        if start > 0 && bytes.get(start - 1).copied().is_some_and(is_name_byte) {
            continue;
        }
        let rest = from(text, start);
        for keyword in ["const", "let", "var", "my", "our"] {
            if rest.starts_with(keyword) {
                if let Some(name) = binding_at(text, start + keyword.len()) {
                    return Some(name);
                }
                break;
            }
        }
        if let Some(name) = binding_at(text, start) {
            return Some(name);
        }
    }
    None
}

/// `\s*NAME\s*[=:]` then the tail, from `at` to the end of `text`.
fn binding_at(text: &str, at: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let name_start = skip_space(text, at);
    if !bytes.get(name_start).copied().is_some_and(is_name_start) {
        return None;
    }
    let mut name_end = name_start;
    while bytes.get(name_end).copied().is_some_and(is_name_byte) {
        name_end += 1;
    }
    let op = skip_space(text, name_end);
    if !matches!(bytes.get(op), Some(b'=' | b':')) {
        return None;
    }
    let tail = from(text, op + 1);
    if tail.starts_with(['=', '~', ':']) || tail.contains([';', '&', '\n']) {
        return None;
    }
    Some(sub(text, name_start, name_end))
}

/// True when `name` occurs in `text` with no name character on either side:
/// `(?<![A-Za-z0-9_$])NAME(?![A-Za-z0-9_$])`.
pub(super) fn names(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    text.match_indices(name).any(|(at, _)| {
        let end = at + name.len();
        let before = at > 0 && bytes.get(at - 1).copied().is_some_and(is_name_byte);
        let after = bytes.get(end).copied().is_some_and(is_name_byte);
        !before && !after
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "code_tests.rs"]
mod tests;
