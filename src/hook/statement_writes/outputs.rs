//! Readers that write only the file an OUTPUT operand names: `sort -o`,
//! `python -m json.tool IN OUT`, and `plutil` beyond `-p`/`-lint`.
//!
//! This is `hooks/keyless_hooks/output_operands.py`.

use crate::hook::pyos::Raised;
use crate::hook::shell::patterns::is_redirect;
use crate::hook::shell::text::sub;
use crate::hook::shell::{unquote, words};

/// The characters `tok.strip("<>&|0123456789")` removes.
pub(super) const REDIRECT_CHARS: &str = "<>&|0123456789";

/// True when a redirect word carries no target of its own.
pub(super) fn bare_operator(tok: &str) -> bool {
    tok.trim_matches(|c: char| REDIRECT_CHARS.contains(c))
        .is_empty()
}

/// `writes`: `Some` for `sort`, a Python `-m json.tool` and `plutil`, `None`
/// for every other program. `same(operand)` says whether a word of the
/// statement IS the operand being judged.
pub(super) fn writes(
    stmt: &str,
    head: &str,
    same: &dyn Fn(&str) -> Result<bool, Raised>,
) -> Result<Option<bool>, Raised> {
    match head {
        "sort" => sort_writes(stmt, same).map(Some),
        "python" | "python2" | "python3" => json_tool_writes(stmt, same),
        "plutil" => Ok(Some(plutil_writes(stmt))),
        _ => Ok(None),
    }
}

/// `_words`: the statement's words after its first, redirects and their
/// operands dropped.
fn rest_words(stmt: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip = false;
    for (a, b) in words(stmt).into_iter().skip(1) {
        let tok = sub(stmt, a, b);
        if skip {
            skip = false;
            continue;
        }
        if is_redirect(tok) {
            skip = bare_operator(tok);
            continue;
        }
        out.push(tok);
    }
    out
}

fn sort_writes(stmt: &str, same: &dyn Fn(&str) -> Result<bool, Raised>) -> Result<bool, Raised> {
    let toks = rest_words(stmt);
    let mut i = 0;
    while let Some(&tok) = toks.get(i) {
        i += 1;
        if tok == "--" {
            break;
        }
        if tok.starts_with("--output") {
            let (word, value) = match tok.split_once('=') {
                Some((w, v)) => (w, Some(v)),
                None => (tok, None),
            };
            if word != "--output" {
                continue;
            }
            let value = match value {
                Some(v) => v,
                None => {
                    let Some(&next) = toks.get(i) else {
                        return Ok(true);
                    };
                    i += 1;
                    next
                }
            };
            if same(value)? {
                return Ok(true);
            }
            continue;
        }
        if tok.starts_with('-') && !tok.starts_with("--") {
            let Some(o) = tok.get(1..).and_then(|t| t.find('o')) else {
                continue;
            };
            let mut tail = tok.get(o + 2..).unwrap_or_default();
            if tail.is_empty() {
                let Some(&next) = toks.get(i) else {
                    return Ok(true);
                };
                i += 1;
                tail = next;
            }
            if same(tail)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn json_tool_writes(
    stmt: &str,
    same: &dyn Fn(&str) -> Result<bool, Raised>,
) -> Result<Option<bool>, Raised> {
    let toks = rest_words(stmt);
    let mut module_at = None;
    for (index, &tok) in toks.iter().enumerate() {
        if tok == "-m"
            && toks
                .get(index + 1)
                .is_some_and(|t| unquote(t) == "json.tool")
        {
            module_at = Some(index + 2);
            break;
        }
        if unquote(tok) == "-mjson.tool" {
            module_at = Some(index + 1);
            break;
        }
    }
    let Some(mut i) = module_at else {
        return Ok(None);
    };
    let mut positionals: Vec<&str> = Vec::new();
    while let Some(&tok) = toks.get(i) {
        i += 1;
        if tok.starts_with('-') && tok != "-" {
            if tok == "--indent" {
                i += 1;
            }
            continue;
        }
        positionals.push(tok);
    }
    if positionals.len() > 2 {
        return Ok(Some(true));
    }
    if let (2, Some(second)) = (positionals.len(), positionals.get(1))
        && same(second)?
    {
        return Ok(Some(true));
    }
    for tok in positionals.iter().take(1) {
        if same(tok)? {
            return Ok(Some(false));
        }
    }
    Ok(Some(true))
}

fn plutil_writes(stmt: &str) -> bool {
    let flags: Vec<&str> = rest_words(stmt)
        .into_iter()
        .map(unquote)
        .filter(|t| t.starts_with('-'))
        .collect();
    let reads = |f: &&str| *f == "-p" || *f == "-lint";
    if !flags.iter().any(reads) {
        return true;
    }
    !flags.iter().all(|f| reads(f) || *f == "-s")
}
