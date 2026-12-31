//! `cat $(echo .env)` read as one statement headed `cat`.
//!
//! debt: Python's `executed.flatten_run_substitutions`, a grammar function
//!       written here because `src/hook/shell/` is the grammar lane's and has
//!       no port of it. It reads only public grammar functions, and moves
//!       there unchanged.
//!       Upgrade trigger: the grammar gains `flatten_run_substitutions`; this
//!       file then goes.

use crate::hook::shell::text::sub;
use crate::hook::shell::{executed_view, flatten_substitutions, substitution_spans};

/// How deep the delimiters of a substitution the shell runs are told from
/// prose. Deeper than anybody writes, every delimiter is blanked.
const FLATTEN_DEPTH: usize = 8;

/// `text` with the delimiters of every substitution the shell RUNS blanked,
/// length preserved. `$( … )` in single quotes keeps its delimiters: no shell
/// runs it, and inlining it would hand its words to the program that receives
/// the text.
pub fn flatten_run_substitutions(text: &str) -> String {
    flatten_at(text, 0)
}

fn flatten_at(text: &str, depth: usize) -> String {
    if !text.contains("$(") && !text.contains('`') {
        return text.to_owned();
    }
    if depth >= FLATTEN_DEPTH {
        // Blanking every delimiter, quoted or not, can only add an operand.
        return flatten_substitutions(text);
    }
    let mut out = text.as_bytes().to_vec();
    for (a, b, backquoted) in substitution_spans(&executed_view(text)) {
        let open = a.saturating_sub(if backquoted { 1 } else { 2 });
        for byte in out.iter_mut().take(a).skip(open) {
            *byte = b' ';
        }
        let inner = flatten_at(sub(text, a, b), depth + 1);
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

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "flatten_tests.rs"]
mod tests;
