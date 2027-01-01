//! `executed.flatten_run_substitutions`: the text with the delimiters of every
//! substitution the shell RUNS blanked, length preserved, so `cat $(echo .env)`
//! reads as one statement headed `cat`. `$( … )` in single quotes keeps its
//! delimiters: no shell runs it.
//!
//! debt: a copy of a grammar function of `hooks/keyless_hooks/executed.py`,
//!       which the shell lane ports into `src/hook/shell/`. Upgrade trigger:
//!       that port lands; `views` then calls it and this file goes.

use crate::hook::shell::text::sub;
use crate::hook::shell::{executed_view, flatten_substitutions, substitution_spans};

const FLATTEN_DEPTH: usize = 8;

/// `flatten_run_substitutions(text, depth)`.
#[must_use]
pub fn flatten_run_substitutions(text: &str, depth: usize) -> String {
    if !text.contains("$(") && !text.contains('`') {
        return text.to_owned();
    }
    if depth >= FLATTEN_DEPTH {
        return flatten_substitutions(text);
    }
    // Every delimiter is ASCII and every inner text keeps its byte length, so
    // byte offsets into the view are byte offsets into the output.
    let mut out: Vec<u8> = text.as_bytes().to_vec();
    for (a, b, backquoted) in substitution_spans(&executed_view(text)) {
        let open = if backquoted { 1 } else { 2 };
        for k in a.saturating_sub(open)..a {
            if let Some(byte) = out.get_mut(k) {
                *byte = b' ';
            }
        }
        let inner = flatten_run_substitutions(sub(text, a, b), depth + 1);
        if let Some(slot) = out.get_mut(a..b)
            && slot.len() == inner.len()
        {
            slot.copy_from_slice(inner.as_bytes());
        }
        if let Some(byte) = out.get_mut(b) {
            *byte = b' ';
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}
