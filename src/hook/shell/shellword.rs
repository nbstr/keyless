//! How a shell word reaches the program it is handed.
//!
//! Two jobs, both about the text an interpreter will actually receive: removing
//! the shell's quoting from one word, and recovering what an `echo` or `printf`
//! writes into a pipe that feeds an interpreter its program.

use super::dollar_quotes::quoted_text;
use super::head::rest_after_head;
use super::patterns::is_redirect;
use super::quoting::words;
use super::text::{Chars, from, sub};

/// Python's `\$'(?:[^'\\]|\\.)*'\Z`, matched at the start: the whole word is one
/// `$'…'` string, a backslash escaping the character after it.
fn is_one_ansi_c_string(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix("$'") else {
        return false;
    };
    let mut chars = rest.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                if chars.next().is_none() {
                    return false;
                }
            }
            '\'' => return at + 1 == rest.len(),
            _ => {}
        }
    }
    false
}

/// The string the shell passes for one word, or `None` when it cannot be
/// decoded here. Quoting is removed as the shell removes it; a parameter or a
/// substitution is left as written, which a program analysis reads as a value
/// it cannot know. A word that is one `$'…'` string is decoded, and `$"…"` is a
/// double-quoted one; `$'…'` beside other text returns `None`.
pub fn shell_value(tok: &str) -> Option<String> {
    if is_one_ansi_c_string(tok) {
        return quoted_text(tok);
    }
    let tok = if tok.starts_with("$\"") {
        from(tok, 1)
    } else {
        tok
    };
    let t = Chars::new(tok);
    let n = t.len();
    let mut out = String::new();
    let mut i = 0;
    while let Some(c) = t.at(i) {
        if c == '$' && (t.is(i + 1, '\'') || t.is(i + 1, '"')) {
            return None;
        }
        if c == '\'' {
            let j = (i + 1..n).find(|&k| t.is(k, '\''))?;
            out.push_str(t.slice(i + 1, j));
            i = j + 1;
        } else if c == '"' {
            i += 1;
            while let Some(d) = t.at(i).filter(|&d| d != '"') {
                if d == '\\'
                    && let Some(e) = t.at(i + 1).filter(|e| "\\\"$`\n".contains(*e))
                {
                    if e != '\n' {
                        out.push(e);
                    }
                    i += 2;
                    continue;
                }
                out.push(d);
                i += 1;
            }
            if i >= n {
                return None;
            }
            i += 1;
        } else if c == '\\' {
            let e = t.at(i + 1)?;
            if e != '\n' {
                out.push(e);
            }
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    Some(out)
}

const ECHO_FLAGS: &[&str] = &["-n", "-e", "-E", "-ne", "-en", "-nE", "-En"];
const ESCAPES: &[(&str, &str)] = &[("\\n", "\n"), ("\\t", "\t"), ("\\\\", "\\")];

/// The text an `echo` or `printf` statement writes to its stdout, decoded, for
/// the interpreter a pipe feeds it to, or `None` when the statement is anything
/// else, whose output cannot be known here.
pub fn produced_program(stmt: &str, head: &str) -> Option<String> {
    if head != "echo" && head != "printf" {
        return None;
    }
    let rest = rest_after_head(stmt);
    let mut parts: Vec<String> = Vec::new();
    for (a, b) in words(rest) {
        let tok = sub(rest, a, b);
        if is_redirect(tok) {
            return None;
        }
        if head == "echo" && parts.is_empty() && ECHO_FLAGS.contains(&tok) {
            continue;
        }
        parts.push(shell_value(tok)?);
    }
    let mut text = parts.join(" ");
    for (escape, char) in ESCAPES {
        text = text.replace(escape, char);
    }
    Some(text)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "shellword_tests.rs"]
mod tests;
