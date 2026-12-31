//! `fnmatch.fnmatch` on POSIX, where `normcase` changes nothing.
//!
//! Python compiles a pattern to a regular expression (`fnmatch.translate`) and
//! runs it whole. This compiles it the same way — every quirk of `translate`
//! kept: an unclosed `[` is a literal, `[!]` alone is not a class, `]` first in
//! a class is a member, a range written backwards matches nothing, and an empty
//! class matches nothing — into tokens that each consume exactly one character
//! or, for `*`, any run. A pattern of such tokens is matched by the linear
//! wildcard algorithm, which accepts exactly the strings the regular
//! expression does. `?`, `*` and a class all match `/` and a newline, as the
//! `(?s:…)` Python wraps the expression in makes them.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// One member of a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Member {
    One(char),
    Range(char, char),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Star,
    Any,
    Literal(char),
    Class {
        negated: bool,
        members: Vec<Member>,
    },
    /// `(?!)`: the empty class, which no character satisfies.
    Never,
}

/// One character of a class body as `translate` writes it out: `escaped` when
/// it reaches the regular expression behind a backslash, which makes it a
/// literal even where it would otherwise be syntax.
#[derive(Debug, Clone, Copy)]
struct Atom {
    c: char,
    escaped: bool,
}

fn atoms(chars: &[char]) -> Vec<Atom> {
    chars
        .iter()
        .map(|&c| Atom {
            c,
            escaped: c == '\\' || c == '-',
        })
        .collect()
}

/// The body `translate` builds for `pat[i..j]` (the text between `[` and `]`),
/// with Python's chunking of ranges.
fn class_body(pat: &[char], i: usize, j: usize) -> Vec<Atom> {
    let stuff = pat.get(i..j).unwrap_or(&[]);
    if !stuff.contains(&'-') {
        return atoms(stuff);
    }
    let mut chunks: Vec<Vec<char>> = Vec::new();
    let mut start = i;
    let mut k = if pat.get(i) == Some(&'!') {
        i + 2
    } else {
        i + 1
    };
    loop {
        let found = (k..j).find(|&at| pat.get(at) == Some(&'-'));
        let Some(at) = found else { break };
        chunks.push(pat.get(start..at).unwrap_or(&[]).to_vec());
        start = at + 1;
        k = at + 3;
    }
    let last = pat.get(start..j).unwrap_or(&[]).to_vec();
    if last.is_empty() {
        if let Some(prev) = chunks.last_mut() {
            prev.push('-');
        }
    } else {
        chunks.push(last);
    }
    // `translate` also merges away a range whose end sorts before its start,
    // because Python's regular-expression parser refuses one. Kept here, such a
    // range matches no character, and the two answer alike on every input, so
    // no merge is done: a merge here would be a rule no test could tell apart.
    let mut out = Vec::new();
    for (n, chunk) in chunks.iter().enumerate() {
        if n > 0 {
            out.push(Atom {
                c: '-',
                escaped: false,
            });
        }
        out.extend(atoms(chunk));
    }
    out
}

/// What Python's regular-expression parser makes of `[<body>]`.
fn class(body: &[Atom]) -> Token {
    if body.is_empty() {
        return Token::Never;
    }
    if body.len() == 1 && body.first().is_some_and(|a| a.c == '!' && !a.escaped) {
        return Token::Any;
    }
    let (negated, body) = match body.split_first() {
        Some((first, rest)) if first.c == '!' && !first.escaped => (true, rest),
        _ => (false, body),
    };
    let mut members = Vec::new();
    let mut n = 0;
    while let Some(atom) = body.get(n) {
        let dash = body.get(n + 1).is_some_and(|a| a.c == '-' && !a.escaped);
        match (dash, body.get(n + 2)) {
            (true, Some(hi)) => {
                members.push(Member::Range(atom.c, hi.c));
                n += 3;
            }
            _ => {
                members.push(Member::One(atom.c));
                n += 1;
            }
        }
    }
    Token::Class { negated, members }
}

fn compile(pattern: &str) -> Vec<Token> {
    let pat: Vec<char> = pattern.chars().collect();
    let n = pat.len();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = pat.get(i) {
        i += 1;
        match c {
            '*' => {
                out.push(Token::Star);
                while pat.get(i) == Some(&'*') {
                    i += 1;
                }
            }
            '?' => out.push(Token::Any),
            '[' => {
                let mut j = i;
                if pat.get(j) == Some(&'!') {
                    j += 1;
                }
                if pat.get(j) == Some(&']') {
                    j += 1;
                }
                while j < n && pat.get(j) != Some(&']') {
                    j += 1;
                }
                if j >= n {
                    out.push(Token::Literal('['));
                } else {
                    out.push(class(&class_body(&pat, i, j)));
                    i = j + 1;
                }
            }
            other => out.push(Token::Literal(other)),
        }
    }
    out
}

fn one(token: &Token, c: char) -> bool {
    match token {
        Token::Any => true,
        Token::Literal(l) => *l == c,
        Token::Class { negated, members } => {
            let hit = members.iter().any(|m| match m {
                Member::One(x) => *x == c,
                Member::Range(lo, hi) => (*lo..=*hi).contains(&c),
            });
            hit != *negated
        }
        Token::Never | Token::Star => false,
    }
}

fn matches(tokens: &[Token], name: &[char]) -> bool {
    let (mut t, mut s) = (0, 0);
    let mut resume: Option<(usize, usize)> = None;
    loop {
        match tokens.get(t) {
            Some(Token::Star) => {
                t += 1;
                resume = Some((t, s));
                continue;
            }
            Some(token) => {
                if let Some(&c) = name.get(s)
                    && one(token, c)
                {
                    t += 1;
                    s += 1;
                    continue;
                }
            }
            None if s == name.len() => return true,
            None => {}
        }
        match resume {
            Some((rt, rs)) if rs < name.len() => {
                resume = Some((rt, rs + 1));
                t = rt;
                s = rs + 1;
            }
            _ => return false,
        }
    }
}

/// How many compiled patterns [`compiled`] keeps before it starts again.
/// Python's `fnmatch` keeps 32,768; the engine matches against the protected
/// and allowed lists, a few dozen patterns, so this is never reached by a
/// config and bounds a process that is handed patterns without end.
const KEPT: usize = 1024;

thread_local! {
    static COMPILED: RefCell<HashMap<String, Rc<[Token]>>> = RefCell::new(HashMap::new());
}

/// `pattern`'s tokens, compiled once per process as Python's `fnmatch`
/// caches its translation: the engine asks the same few dozen patterns of
/// every form of every candidate, and compiling each time was the larger part
/// of a long command's cost (#185). The tokens depend on the pattern alone,
/// so the pattern is the whole key.
fn compiled(pattern: &str) -> Rc<[Token]> {
    COMPILED.with(|cell| {
        let mut kept = cell.borrow_mut();
        if let Some(tokens) = kept.get(pattern) {
            return Rc::clone(tokens);
        }
        if kept.len() >= KEPT {
            kept.clear();
        }
        let tokens: Rc<[Token]> = compile(pattern).into();
        kept.insert(pattern.to_owned(), Rc::clone(&tokens));
        tokens
    })
}

/// `fnmatch.fnmatch(name, pattern)`.
#[must_use]
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    matches(&compiled(pattern), &name)
}

/// `fnmatch.filter(names, pattern)`.
#[must_use]
pub fn filter(names: Vec<String>, pattern: &str) -> Vec<String> {
    let tokens = compiled(pattern);
    names
        .into_iter()
        .filter(|name| matches(&tokens, &name.chars().collect::<Vec<_>>()))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "fnmatch_tests.rs"]
mod tests;
