//! Arithmetic, which looks like a command and never is one.
//!
//! `$(( … ))` and `(( … ))` hold variables and operators. Read as shell they
//! become statements headed `pass` or here-documents opened by a `<<` shift, so
//! the statement walk, the substitution scan and the here-document lexer all
//! step over them with this one rule.

/// The byte offset just past a `$(( … ))` expansion or a `(( … ))` arithmetic
/// command starting at byte `i`, or 0. Neither contains a command.
///
/// Bash reads `$((` as arithmetic when the parenthesis it opens at `((` closes
/// as a `))` pair. When it does not (`$((cmd) arg)`, a subshell inside a
/// command substitution) bash falls back to a command substitution, and so does
/// this: only a genuine `))` close is skipped, so `$((op read x) )` stays a
/// command. An unterminated `$((` is left to the substitution scan too, the
/// direction that reads MORE as a command, never less.
///
/// Every character it tests is ASCII, so it walks bytes: a byte inside a
/// multi-byte character is never `$`, `(` or `)`.
pub fn arithmetic_end(text: &str, i: usize) -> usize {
    let bytes = text.as_bytes();
    let rest = bytes.get(i..).unwrap_or(&[]);
    let mut j = if rest.starts_with(b"$((") {
        i + 3
    } else if rest.starts_with(b"((") {
        i + 2
    } else {
        return 0;
    };
    let mut depth = 2usize;
    while let Some(&c) = bytes.get(j) {
        if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth -= 1;
            if depth == 1 {
                // The inner `(` of `$((` just closed. Arithmetic only if the
                // outer one closes immediately after it.
                return if bytes.get(j + 1) == Some(&b')') {
                    j + 2
                } else {
                    0
                };
            }
        }
        j += 1;
    }
    0
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "arithmetic_tests.rs"]
mod tests;
