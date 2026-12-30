//! Which word of a statement names the FILE the shell is handed to run, read
//! the way `scripts.py` reads it.

use crate::hook::shell::patterns::is_redirect;
use crate::hook::shell::text::sub;
use crate::hook::shell::{head_of, raw_words, rest_after_head, unquote, walk_head, words};

/// `bash` / `zsh` long options that consume the next word.
const VALUED_LONG: &[&str] = &["--rcfile", "--init-file"];

/// The characters `tok.strip("<>&|0123456789")` removes.
const REDIRECT_CHARS: &str = "<>&|0123456789";

/// `_REDIRECT.match(tok)`, `^\d*[<>]`: a word that opens with a redirect onto or
/// from a file descriptor, `&>` excluded.
///
/// The grammar's own redirect pattern is `^\d*` followed by an operator, and
/// every operator but `&>` and `&>>` opens with `<` or `>`. A leading digit run
/// holds none of `<>&`, so the first of those three in the word is where the
/// operator starts, and the two patterns agree exactly when it is not `&`.
pub(super) fn opens_redirect(tok: &str) -> bool {
    is_redirect(tok)
        && tok
            .find(['<', '>', '&'])
            .is_some_and(|i| tok.get(i..i + 1) != Some("&"))
}

/// True when a redirect word carries no target of its own: `>` and `2>` take
/// the next word, `>out` does not.
pub(super) fn bare_operator(tok: &str) -> bool {
    tok.trim_matches(|c: char| REDIRECT_CHARS.contains(c))
        .is_empty()
}

/// Python's `(.*)$` on what follows an operator: everything, less one trailing
/// newline, and nothing when a newline sits anywhere else.
fn to_end(rest: &str) -> Option<&str> {
    let body = rest.strip_suffix('\n').unwrap_or(rest);
    (!body.contains('\n')).then_some(body)
}

/// `_WRITE_REDIRECT`, `^(?:\d*|&)(?:>>|>\||>)(.*)$`: the target written onto
/// the word itself, `""` for a bare operator, or `None` when the word is not
/// a write redirect.
pub(super) fn write_redirect(tok: &str) -> Option<&str> {
    let at = tok.find('>')?;
    let prefix = tok.get(..at)?;
    // A non-empty prefix other than `&` must be a digit run, which the
    // grammar's redirect pattern settles: its `\d*` reaches the first of `<>&`,
    // and a prefix holding none of those ends at this `>`.
    let digits =
        prefix.is_empty() || prefix == "&" || (!prefix.contains(['<', '&']) && is_redirect(tok));
    if !digits {
        return None;
    }
    let after = tok.get(at..)?;
    let rest = if let Some(r) = after.strip_prefix(">>") {
        r
    } else if let Some(r) = after.strip_prefix(">|") {
        r
    } else {
        after.get(1..)?
    };
    to_end(rest)
}

/// `_STDIN_REDIRECT`, `^0?<(?![<&>(])(.*)$`: the file a `< FILE` word reads,
/// `""` for a bare `<`, or `None`.
fn stdin_redirect(tok: &str) -> Option<&str> {
    let after = tok
        .strip_prefix('0')
        .filter(|r| r.starts_with('<'))
        .unwrap_or(tok);
    let rest = after.strip_prefix('<')?;
    if rest.starts_with(['<', '&', '>', '(']) {
        return None;
    }
    to_end(rest)
}

/// What a shell statement runs, and from where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellOperand<'a> {
    /// The script operand.
    File(&'a str),
    /// The script arrives on stdin: `-s`, or no operand at all.
    Stdin,
    /// `-c W` with `W` an UNQUOTED word: `bash -c ./x.sh` runs `./x.sh` as a
    /// command. A quoted `-c` string is the interpreter payload the grammar
    /// already scans, and is `None` here.
    Inline(&'a str),
    /// `-n` parses and runs nothing.
    None,
}

/// `_shell_operand`.
pub fn shell_operand(stmt: &str) -> ShellOperand<'_> {
    let toks = raw_words(rest_after_head(stmt));
    let mut skip = false;
    let mut stdin = false;
    let mut i = 0;
    while let Some(&tok) = toks.get(i) {
        i += 1;
        if skip {
            skip = false;
            continue;
        }
        if tok == "--" {
            return match toks.get(i) {
                Some(next) if !stdin => ShellOperand::File(next),
                _ => ShellOperand::Stdin,
            };
        }
        if tok.starts_with("--") {
            skip = VALUED_LONG.contains(&tok);
            continue;
        }
        if opens_redirect(tok) {
            if bare_operator(tok) {
                skip = true;
            }
            continue;
        }
        if tok.chars().count() > 1 && tok.starts_with(['-', '+']) {
            let letters = tok.get(1..).unwrap_or("");
            if letters.contains('c') {
                let inline = toks.get(i).copied().unwrap_or("");
                if !inline.is_empty() && !inline.starts_with(['\'', '"']) {
                    return ShellOperand::Inline(inline);
                }
                return ShellOperand::None;
            }
            if tok.starts_with('-') && letters.contains('n') {
                return ShellOperand::None;
            }
            if letters.contains('s') {
                stdin = true;
            }
            skip = letters.ends_with(['o', 'O']);
            continue;
        }
        return if stdin {
            ShellOperand::Stdin
        } else {
            ShellOperand::File(tok)
        };
    }
    ShellOperand::Stdin
}

/// `_stdin_file`: the FILE in a `< FILE` redirect on this statement.
pub(super) fn stdin_file(stmt: &str) -> Option<&str> {
    let toks = raw_words(stmt);
    for (k, tok) in toks.iter().enumerate() {
        let Some(target) = stdin_redirect(tok) else {
            continue;
        };
        if !target.is_empty() {
            return Some(target);
        }
        if let Some(next) = toks.get(k + 1) {
            return Some(next);
        }
    }
    None
}

/// `_positionals`: the statement's words after its head that are neither a
/// flag nor a redirect, raw.
pub(super) fn positionals(stmt: &str) -> Vec<&str> {
    let rest = rest_after_head(stmt);
    let mut out = Vec::new();
    let mut skip = false;
    for (a, b) in words(rest) {
        let tok = sub(rest, a, b);
        if skip {
            skip = false;
            continue;
        }
        if opens_redirect(tok) {
            skip = bare_operator(tok);
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        out.push(tok);
    }
    out
}

/// `_raw_head`: the head word as WRITTEN, so a path run directly keeps its
/// directory.
pub(super) fn raw_head(stmt: &str) -> &str {
    let Some(head) = walk_head(stmt).head else {
        return "";
    };
    words(stmt)
        .into_iter()
        .find(|&(_, b)| b == head.end)
        .map_or("", |(a, b)| unquote(sub(stmt, a, b)))
}

/// `_piped_from_cat`: the files `cat F… |` pipes into the statement at `idx`.
pub(super) fn piped_from_cat<'a>(
    text: &'a str,
    view: &str,
    spans: &[(usize, usize)],
    before: &[Option<usize>],
    idx: usize,
) -> Vec<&'a str> {
    let Some(k) = before.get(idx).copied().flatten() else {
        return Vec::new();
    };
    let (Some(&(prev_start, prev_end)), Some(&(start, _))) = (spans.get(k), spans.get(k + 1))
    else {
        return Vec::new();
    };
    let between = sub(view, prev_end, start);
    if between.matches('|').count() != 1 || between.contains("||") {
        return Vec::new();
    }
    let prev = sub(text, prev_start, prev_end);
    if head_of(prev) != "cat" {
        return Vec::new();
    }
    positionals(prev)
}

/// `shellview.statements_before`: for each of `spans`, the index of the last
/// statement written before the one it belongs to. Other readings of a
/// statement lie inside it, so the one before a pipe is not always the one
/// before in the list.
pub fn statements_before(spans: &[(usize, usize)]) -> Vec<Option<usize>> {
    let mut out = Vec::with_capacity(spans.len());
    let mut outer = 0usize;
    let mut past: Option<usize> = None;
    for (k, &(start, end)) in spans.iter().enumerate() {
        if past.is_none_or(|p| start >= p) {
            outer = k;
            past = Some(end);
        }
        out.push(outer.checked_sub(1));
    }
    out
}
