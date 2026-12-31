//! How `scripted` reads an `open` call: its top-level arguments, and whether
//! its mode is a literal read mode. `hooks/keyless_hooks/programs/scripted.py`'s
//! `_call_args`, `_open_reads` and `_literal`.

use crate::hook::shell::program_source::Language;
use crate::hook::shell::text::{from, py_strip};

/// `_LITERAL`: the inside of one plain quoted string, or `None`.
fn literal(arg: &str) -> Option<&str> {
    let t = py_strip(arg);
    let q = t.chars().next().filter(|c| *c == '\'' || *c == '"')?;
    let inner = t.strip_prefix(q)?.strip_suffix(q)?;
    (!inner.contains(q) && !inner.contains('\\')).then_some(inner)
}

pub(super) fn open_reads(language: Language, args: &[String]) -> bool {
    let arg = |k: usize| args.get(k).map(String::as_str);
    if language == Language::Perl {
        if args.len() >= 3 {
            let mode = arg(1).and_then(literal);
            return mode.is_some_and(|m| py_strip(m).starts_with('<') && !m.contains('+'));
        }
        if args.len() == 2 {
            let Some(spec) = arg(1).and_then(literal) else {
                return false;
            };
            let spec = py_strip(spec);
            return !(spec.starts_with(['>', '+', '|', '-']) || spec.ends_with('|'));
        }
        return false;
    }
    if language == Language::Ruby
        && let Some(first_arg) = arg(0)
    {
        let first = literal(first_arg);
        if first.is_none() && py_strip(first_arg).starts_with('|') {
            return false;
        }
        if first.is_some_and(|f| f.starts_with('|')) {
            return false;
        }
    }
    if args.len() < 2 {
        return true;
    }
    let Some(mode) = arg(1).and_then(literal) else {
        return false;
    };
    !mode.chars().any(|c| "wax+c".contains(c))
}

/// `_call_args`: the top-level arguments of the call whose name ends at
/// `start`, inside the parentheses when there are any, else up to the end of
/// the statement.
pub(super) fn call_args(text: &str, start: usize) -> Vec<String> {
    let rest: Vec<char> = from(text, start).chars().collect();
    let n = rest.len();
    let at = |k: usize| rest.get(k).copied();
    let starts = |k: usize, s: &str| s.chars().enumerate().all(|(j, c)| at(k + j) == Some(c));
    let mut i = 0;
    while matches!(at(i), Some(' ' | '\t')) {
        i += 1;
    }
    let paren = at(i) == Some('(');
    if paren {
        i += 1;
    }
    let mut args: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    while i < n {
        let Some(c) = at(i) else { break };
        if let Some(q) = quote {
            current.push(c);
            if c == '\\' && i + 1 < n {
                current.extend(at(i + 1));
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            quote = Some(c);
            current.push(c);
        } else if "([{".contains(c) {
            depth += 1;
            current.push(c);
        } else if ")]}".contains(c) {
            if depth == 0 {
                break;
            }
            depth -= 1;
            current.push(c);
        } else if c == ',' && depth == 0 {
            args.push(std::mem::take(&mut current));
        } else if !paren
            && depth == 0
            && (c == ';' || c == '\n' || starts(i, " or ") || starts(i, "||"))
        {
            break;
        } else {
            current.push(c);
        }
        i += 1;
    }
    if !py_strip(&current).is_empty() {
        args.push(current);
    }
    args.iter().map(|a| py_strip(a).to_owned()).collect()
}
