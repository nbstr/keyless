//! Where a sealed command sends output other than the seal's own streams: a
//! redirect onto a file, and a `tee` operand. That is the way out of a seal,
//! `> out.txt` and a read of it in the next call, so a seal does not count
//! while its command does either.

use super::{redirect_ops, unquote, words};
use crate::hook::shell::arithmetic::arithmetic_end;
use crate::hook::shell::stripped;
use crate::hook::shell::text::{from, py_space, sub};

/// Where a sealed command's output may go and stay sealed.
const SEAL_STREAMS: &[&str] = &[
    "/dev/null",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/fd/1",
    "/dev/fd/2",
];

/// What ends an unquoted shell word as well as whitespace does.
const WORD_END: &str = ";&|()<>";

/// `_arithmetic_mask` applied: `view` with every byte inside `$(( … ))` or
/// `(( … ))` blanked, delimiters included.
fn mask_arithmetic(view: &str) -> String {
    let bytes = view.as_bytes();
    let mut blank = vec![false; bytes.len()];
    let mut any = false;
    let mut i = 0;
    while i < bytes.len() {
        let end = arithmetic_end(view, i);
        if end > 0 {
            for b in blank.iter_mut().take(end).skip(i) {
                *b = true;
            }
            any = true;
            i = end;
        } else {
            i += 1;
        }
    }
    if !any {
        return view.to_owned();
    }
    view.char_indices()
        .map(|(k, c)| {
            if blank.get(k).copied().unwrap_or(false) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// `_DESCRIPTOR.fullmatch`, `\d+-?|-`: a `>&` operand naming a descriptor.
fn descriptor(target: &str) -> bool {
    if target == "-" {
        return true;
    }
    let digits = target.strip_suffix('-').unwrap_or(target);
    !digits.is_empty() && digits.chars().all(is_nd)
}

/// Unicode `Nd`, Python's `\d`, beyond ASCII: a character with a decimal
/// digit value. `char::is_numeric` is wider (it counts `No` and `Nl`), so a
/// digit is told from those by `regex`'s own `\d`, built only for a target that
/// holds a non-ASCII character.
fn is_nd(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    static ND: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^\d$").ok());
    let mut buf = [0u8; 4];
    ND.as_ref()
        .is_some_and(|re| re.is_match(c.encode_utf8(&mut buf)))
}

/// `_operand`: the redirect target starting at or after byte `at`, quotes
/// removed, or `None` when the line ends first. The word ends where the SHELL
/// ends it: at unquoted whitespace or an unquoted metacharacter.
fn operand(text: &str, at: usize) -> Option<String> {
    let rest = from(text, at);
    let rest = rest.trim_start_matches([' ', '\t']);
    let mut chars = rest.chars().peekable();
    match chars.peek() {
        None | Some('\n') => return None,
        Some(_) => {}
    }
    let mut out = String::new();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' && chars.peek().is_some() {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c == '\\' && chars.peek().is_some() {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else if py_space(c) || WORD_END.contains(c) {
            break;
        } else {
            out.push(c);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// `_tee_targets`: every file operand of a `tee` in the text.
fn tee_targets(text: &str, view: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from_at = 0;
    while let Some(k) = view
        .get(from_at..)
        .and_then(|v| v.find("tee"))
        .map(|k| k + from_at)
    {
        from_at = k + 1;
        let before_ok = k == 0
            || view
                .get(..k)
                .and_then(|b| b.chars().next_back())
                .is_some_and(|c| py_space(c) || ";&|(/".contains(c));
        let end = k + 3;
        let after_ok = view
            .get(end..)
            .and_then(|a| a.chars().next())
            .is_some_and(py_space);
        if !(before_ok && after_ok) {
            continue;
        }
        let stmt_end = [';', '|', '&', '\n', ')']
            .iter()
            .filter_map(|sep| view.get(end..).and_then(|v| v.find(*sep)).map(|i| i + end))
            .min()
            .unwrap_or(view.len());
        let rest = sub(text, end, stmt_end);
        for (a, b) in words(rest) {
            let tok = unquote(sub(rest, a, b));
            if tok.starts_with('-') || tok.starts_with(">(") || SEAL_STREAMS.contains(&tok) {
                continue;
            }
            out.push(tok.to_owned());
        }
    }
    out
}

/// `escapes`: every place `text` sends output to that is not the seal's own
/// streams, read on the view with quoted strings, here-document bodies and
/// arithmetic blanked, so `echo "a > b"` and `(( n > 3 ))` are not redirects.
pub fn escapes(text: &str) -> Vec<String> {
    if text.is_empty() || (!text.contains('>') && !text.contains("tee")) {
        return Vec::new();
    }
    let view = mask_arithmetic(&stripped(text));
    let mut out = Vec::new();
    for (start, end) in redirect_ops(&view) {
        if start > 0
            && view
                .get(start - 1..start)
                .is_some_and(|c| "<>&|".contains(c))
        {
            continue;
        }
        if view.get(end..end + 1) == Some("(") {
            // `>(…)`, a process substitution, read as a statement of its own.
            continue;
        }
        let Some(target) = operand(text, end) else {
            continue;
        };
        let op = sub(&view, start, end);
        if op.ends_with(">&") && descriptor(&target) {
            continue;
        }
        if target.starts_with(">(") || SEAL_STREAMS.contains(&target.as_str()) {
            continue;
        }
        out.push(target);
    }
    out.extend(tee_targets(text, &view));
    out
}
