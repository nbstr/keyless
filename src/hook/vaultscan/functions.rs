//! The shell functions a script defines, which a statement headed by their
//! name runs instead of any binary of that name.
//!
//! keyless's own `verify.sh` defines `pass()` and calls `pass "suite size …"`,
//! which read as the `pass` vault verb the moment scripts were scanned.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::hook::shell::tokens;

/// `_FUNCTION_DEF`: `name()` or `function name`, at the start of a line.
static FUNCTION_DEF: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:function[ \t]+([A-Za-z_][\w.:-]*)|([A-Za-z_][\w.:-]*)[ \t]*\(\))")
        .ok()
});

#[cfg(test)]
pub(super) fn pattern() -> &'static LazyLock<Option<Regex>> {
    &FUNCTION_DEF
}

/// `_defined_functions`: every function name the texts read out of script
/// files define. A text in the tool call itself defines none here.
///
/// Every definition holds `function` or `(`, so a text with neither never
/// builds the pattern.
pub fn defined_functions<'a>(texts: impl Iterator<Item = (&'a str, bool)>) -> HashSet<String> {
    let mut out = HashSet::new();
    for (text, from_file) in texts {
        if !from_file || !(text.contains("function") || text.contains('(')) {
            continue;
        }
        let Some(re) = FUNCTION_DEF.as_ref() else {
            continue;
        };
        for caps in re.captures_iter(text) {
            if let Some(name) = caps.get(1).or_else(|| caps.get(2)) {
                out.insert(name.as_str().to_owned());
            }
        }
    }
    out
}

/// `_calls_function`: true when this statement's FIRST word is a function the
/// scripts define. The first word, never the absorbed head: `command pass …`,
/// `builtin`, `exec`, `env`, a path or a leading backslash all bypass a
/// function and reach the binary.
pub fn calls_function(stmt: &str, functions: &HashSet<String>) -> bool {
    tokens(stmt)
        .first()
        .is_some_and(|first| functions.contains(*first))
}
