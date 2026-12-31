//! A property read in inline JavaScript or Python is not a file.
//!
//! `node -e 'for (const s of job.steps) use(s.env)'` reads a property named
//! `env`. The operand walk carves `s.env` out of the code, and it matches
//! `*.env`, the glob that protects `prod.env`. In both languages a path is a
//! STRING: outside every string literal a dot is member access, a number or a
//! module path, and no file is spelled there. So the dots outside strings are
//! blanked before operands are carved, and `readFileSync("prod.env")` keeps its
//! own.
//!
//! Reading the code takes two passes over the word: what the shell hands the
//! program ([`received`]), and which of those characters sit in a string, a
//! comment or a JavaScript regex ([`dots::code_dots`]). Losing count of one
//! quote turns every later string inside out, so any doubt returns the word
//! unchanged, which leaves every operand to be judged. A second net stands
//! under the first: a dot in a run of path characters that TOUCHES a quote is
//! never blanked. This is `hooks/keyless_hooks/memberreads.py`, where each
//! source of doubt is listed.
//!
//! debt: only JavaScript and Python. Perl, Ruby and PHP spell paths in
//!       barewords and quoting operators (`%w[prod.env]`), so their code is
//!       judged whole.
//!       Upgrade trigger: a recorded refusal of a property read in one of them.

mod dots;

use std::collections::HashSet;

use crate::hook::shell::text::sub;
use crate::hook::shell::{head_or_wrapper, words};
use dots::code_dots;

/// The language of a head's inline code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Js,
    Python,
}

fn lang_of(head: &str) -> Option<Lang> {
    match head {
        "node" | "bun" | "deno" => Some(Lang::Js),
        "python" | "python2" | "python3" => Some(Lang::Python),
        _ => None,
    }
}

/// The options before the code that take a value.
fn valued(lang: Lang, tok: &str) -> bool {
    match lang {
        Lang::Js => ["-r", "--require", "--import", "-C", "--conditions"].contains(&tok),
        Lang::Python => ["-W", "-X"].contains(&tok),
    }
}

/// `_CODE_FLAG[lang].match(tok)`: the end of the option that hands over code,
/// or `None`. JavaScript's is `-(?:e|p|pe)$|--(?:eval|print)(?:=|$)`, Python's
/// `-[bBdEiIOPqsSuvx]*c`; a `$` also matches before a newline that ends the
/// token, and the match then ends before it.
fn code_flag(lang: Lang, tok: &str) -> Option<usize> {
    match lang {
        Lang::Js => {
            let ends = |at: usize| match tok.get(at..) {
                Some("") => Some(at),
                Some("\n") => Some(at),
                _ => None,
            };
            for short in ["-e", "-p", "-pe"] {
                if tok.starts_with(short)
                    && let Some(end) = ends(short.len())
                {
                    return Some(end);
                }
            }
            for long in ["--eval", "--print"] {
                if let Some(rest) = tok.strip_prefix(long) {
                    if rest.starts_with('=') {
                        return Some(long.len() + 1);
                    }
                    if let Some(end) = ends(long.len()) {
                        return Some(end);
                    }
                }
            }
            None
        }
        Lang::Python => {
            let rest = tok.strip_prefix('-')?;
            let letters = rest.find(|c: char| !"bBdEiIOPqsSuvx".contains(c))?;
            rest.get(letters..)?
                .starts_with('c')
                .then_some(1 + letters + 1)
        }
    }
}

/// `blank_member_reads`: `stmt` with the dots outside every string of its
/// inline code blanked, length preserved, or `stmt` itself when there is no
/// such code.
pub fn blank_member_reads(stmt: &str, head: &str) -> String {
    let Some(lang) = lang_of(head) else {
        return stmt.to_owned();
    };
    if !stmt.contains('.') {
        return stmt.to_owned();
    }
    let Some((start, end)) = code_word(stmt, head, lang) else {
        return stmt.to_owned();
    };
    let chars = received(stmt, start, end).unwrap_or_default();
    let code: Vec<char> = chars.iter().map(|&(c, _)| c).collect();
    let Some(dots) = code_dots(&code, lang).filter(|d| !d.is_empty()) else {
        return stmt.to_owned();
    };
    let quoted = beside_a_quote(&code);
    let mut out = stmt.as_bytes().to_vec();
    for k in dots {
        if quoted.contains(&k) {
            continue;
        }
        if let Some(&(_, at)) = chars.get(k)
            && let Some(byte) = out.get_mut(at)
        {
            *byte = b' ';
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| stmt.to_owned())
}

/// `_beside_a_quote`: offsets of every run of path characters with a quote at
/// either end.
fn beside_a_quote(code: &[char]) -> HashSet<usize> {
    let quote = |k: Option<usize>| {
        k.and_then(|k| code.get(k))
            .is_some_and(|c| "'\"`".contains(*c))
    };
    let path = |c: char| c.is_alphanumeric() || "_.~/@$*?[]-".contains(c);
    let mut out = HashSet::new();
    let mut i = 0;
    while i < code.len() {
        if !code.get(i).is_some_and(|&c| path(c)) {
            i += 1;
            continue;
        }
        let start = i;
        while code.get(i).is_some_and(|&c| path(c)) {
            i += 1;
        }
        if quote(start.checked_sub(1)) || quote(Some(i)) {
            out.extend(start..i);
        }
    }
    out
}

/// `_code_word`: the span of the word holding the code, or `None`.
fn code_word(stmt: &str, head: &str, lang: Lang) -> Option<(usize, usize)> {
    let found = head_or_wrapper(stmt)?;
    if found.name != head {
        return None;
    }
    let ahead: Vec<(usize, usize)> = words(stmt)
        .into_iter()
        .filter(|&(a, _)| a >= found.end)
        .collect();
    let mut skip = false;
    for (index, &(a, b)) in ahead.iter().enumerate() {
        let tok = sub(stmt, a, b);
        if skip {
            skip = false;
            continue;
        }
        let flag = code_flag(lang, tok);
        if flag.is_some() || (head == "deno" && tok == "eval") {
            let glued = flag.is_some_and(|end| end < tok.len() || tok.ends_with('='));
            if glued {
                return Some((a, b));
            }
            return ahead.get(index + 1).copied();
        }
        if !tok.starts_with('-') {
            return None;
        }
        skip = valued(lang, tok);
    }
    None
}

/// `_received`: each character the program receives for this word, with its
/// byte offset in `stmt`, or `None` when part of it is not spelled in the
/// command: a substitution, a `$'…'` or a shell variable.
fn received(stmt: &str, start: usize, end: usize) -> Option<Vec<(char, usize)>> {
    let at = |i: usize| stmt.get(i..).and_then(|r| r.chars().next());
    let mut out = Vec::new();
    let mut i = start;
    let mut quote: Option<char> = None;
    while i < end {
        let c = at(i)?;
        let width = c.len_utf8();
        if quote == Some('\'') {
            if c == '\'' {
                quote = None;
            } else {
                out.push((c, i));
            }
        } else if c == '`'
            || (c == '$'
                && at(i + 1).is_some_and(|n| n.is_alphanumeric() || "_({@*#?!$-".contains(n)))
            || (quote.is_none() && stmt.get(i..).is_some_and(|r| r.starts_with("$'")))
        {
            return None;
        } else if c == '\\' && i + width < end {
            let following = at(i + 1)?;
            if quote.is_some() && !"$`\"\\\n".contains(following) {
                out.push((c, i));
            }
            i += 1;
            if following != '\n' {
                out.push((following, i));
            }
            i += following.len_utf8();
            continue;
        } else if c == '"' {
            quote = if quote.is_some() { None } else { Some('"') };
        } else if c == '\'' && quote.is_none() {
            quote = Some('\'');
        } else {
            out.push((c, i));
        }
        i += width;
    }
    if quote.is_some() { None } else { Some(out) }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
