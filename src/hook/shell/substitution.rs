//! Command substitutions: `$( … )` and back-quoted spans, which are commands
//! wherever they stand, inside double quotes included.

use super::arithmetic::arithmetic_end;
use super::text::{py_strip, sub};

/// The command with substitution delimiters blanked, byte length preserved.
///
/// `cat $(echo .env)` puts the path in a statement whose head is `echo`, which
/// cannot read a file, so the per-statement rule clears it while the path still
/// reaches `cat`. Blanking the delimiters inlines the inner words into the
/// enclosing statement, where the head is the program that gets the result.
/// Quotes are NOT touched: removing them would inline every commit message.
pub fn flatten_substitutions(cmd: &str) -> String {
    if !cmd.contains("$(") && !cmd.contains('`') {
        return cmd.to_owned();
    }
    let mut out = String::with_capacity(cmd.len());
    let mut blank_next = false;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '`' || c == ')' || blank_next {
            blank_next = false;
            out.push(' ');
        } else if c == '$' && chars.peek() == Some(&'(') {
            blank_next = true;
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

/// The inner text of every `$( … )` and back-quoted span, nested `$( … )`
/// followed to `depth` levels.
///
/// A command substitution is a COMMAND, inside double quotes too, where the
/// quote-stripping view blanks it out of existence: `echo "$(cat .env)"` is a
/// read of `.env` performed by `cat`.
pub fn substitution_payloads(cmd: &str, depth: usize) -> Vec<&str> {
    let mut out = Vec::new();
    if cmd.is_empty() || depth == 0 {
        return out;
    }
    for (start, end, backquoted) in substitution_spans(cmd) {
        let inner = sub(cmd, start, end);
        out.push(inner);
        if !backquoted {
            out.extend(substitution_payloads(inner, depth - 1));
        }
    }
    out
}

/// `(start, end, backquoted)` byte spans of each OUTERMOST substitution body.
///
/// Offsets index `text`, so a caller that finds the spans on a blanked view can
/// slice the body out of the raw string: a body sliced from the blanked view
/// loses every quoted argument inside it, `$(sh -c 'op read x')` included.
///
/// Every delimiter is ASCII, so this walks bytes.
pub fn substitution_spans(text: &str) -> Vec<(usize, usize, bool)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        let arith_end = arithmetic_end(text, i);
        if arith_end > 0 {
            // `$(( … ))` is ARITHMETIC: `$((pass + 1))` runs no program. But
            // `$(( $(cmd) + 1 ))` runs `cmd`, so the substitutions NESTED in it
            // are still returned.
            let body = i + if bytes.get(i) == Some(&b'$') { 3 } else { 2 };
            out.extend(
                substitution_spans(sub(text, body, arith_end - 2))
                    .into_iter()
                    .map(|(a, b, bq)| (body + a, body + b, bq)),
            );
            i = arith_end;
            continue;
        }
        if bytes.get(i) == Some(&b'$') && bytes.get(i + 1) == Some(&b'(') {
            let mut depth = 1usize;
            let mut j = i + 2;
            while j < n && depth > 0 {
                match bytes.get(j) {
                    Some(b'(') => depth += 1,
                    Some(b')') => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            let end = if depth == 0 { j - 1 } else { n };
            if !py_strip(sub(text, i + 2, end)).is_empty() {
                out.push((i + 2, end, false));
            }
            i = j;
            continue;
        }
        if bytes.get(i) == Some(&b'`') {
            let close = text
                .get(i + 1..)
                .and_then(|rest| rest.find('`'))
                .map(|k| i + 1 + k);
            let end = close.unwrap_or(n);
            if !py_strip(sub(text, i + 1, end)).is_empty() {
                out.push((i + 1, end, true));
            }
            i = close.map_or(n, |k| k + 1);
            continue;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "substitution_tests.rs"]
mod tests;
