//! An interpreter one-liner that runs its OWN arguments as a command.
//!
//! `perl -e 'alarm 90; exec @ARGV' <cmd>` is how a machine with no `timeout`
//! binary spells one, and `python3 -c 'os.execvp(sys.argv[1], sys.argv[1:])'
//! <cmd>` is the same act: the words after the script are a command line. The
//! Python pack's `argv_exec`, ported as written. Only the idiom counts: a
//! process call whose FIRST argument is the script's argv. A script may take
//! arguments of its own first, and every start up to the command's is reported,
//! because a wrong extra candidate costs a refusal and a missing one a bypass.
//!
//! The Python patterns hold lookbehinds, which the `regex` crate has not; each
//! is a match tested by hand on the character before it, retried one character
//! on when it fails, which is how a search with a lookbehind proceeds.
//!
//! debt: a pattern over the script text, for a script on the command line. Not
//!       seen: a script fed through a here-document or read from a file, an
//!       argv walked in a loop or copied through more than one name, and a
//!       program that joins its argv with anything but a space before running it.
//!       Upgrade trigger: a replayed session or an adversarial row reaches a
//!       print verb through one of those.

use regex::Regex;

use super::argv_patterns::{
    ALIASED, JS_ARGV, JS_CALL, JS_SKIP, LANGUAGE, LONG_CODE, Lang, MAX_SKIP, PERL_CALL, PERL_SHIFT,
    PERL_SHIFT_ARRAY, PHP_CALL, PHP_SKIP, PY_ARGV, PY_CALL, PY_SKIP, RUBY_CALL, RUBY_SKIP, SPACES,
    TARGETS, VALUED, WORD_CHAR,
};
use super::languages::FOREIGN;
use super::patterns::{Pattern, py_int};
use super::text::{Chars, from, py_space, sub};

/// Python's `\w` for one character.
pub(super) fn is_word(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    WORD_CHAR
        .as_ref()
        .is_some_and(|r| r.is_match(c.encode_utf8(&mut [0u8; 4])))
}

/// True when the character before byte `at` is a word character or one of
/// `refused`: the lookbehind `(?<![\w…])` failing.
fn refused_before(text: &str, at: usize, refused: &str) -> bool {
    text.get(..at)
        .and_then(|before| before.chars().next_back())
        .is_some_and(|c| is_word(c) || refused.contains(c))
}

/// Every match of `rx` in `text` whose start passes `ok`, searched as Python's
/// `finditer` searches a pattern that begins with that lookbehind.
fn matches<'t>(rx: &Regex, text: &'t str, ok: impl Fn(usize) -> bool) -> Vec<regex::Captures<'t>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(c) = rx.captures_at(text, pos) {
        let Some(m) = c.get(0) else { break };
        if ok(m.start()) {
            pos = if m.end() > m.start() {
                m.end()
            } else {
                m.end() + char_len(text, m.end())
            };
            out.push(c);
        } else {
            pos = m.start() + char_len(text, m.start());
        }
        if pos > text.len() {
            break;
        }
    }
    out
}

fn char_len(s: &str, at: usize) -> usize {
    from(s, at).chars().next().map_or(1, char::len_utf8)
}

/// Indexes into `words` where a command the script runs may start: `words` are
/// the statement's words after `head`, raw. Empty for a statement that does not
/// run its own arguments, which is nearly every one.
pub fn command_starts(head: &str, words: &[&str]) -> Vec<usize> {
    let Some(&(_, lang)) = LANGUAGE.iter().find(|(h, _)| *h == head) else {
        return Vec::new();
    };
    let (code, first) = script(head, words);
    if code.is_empty() || first >= words.len() {
        return Vec::new();
    }
    let Some(skipped) = skipped(lang, &code) else {
        return Vec::new();
    };
    let last = (first + skipped).min(first + MAX_SKIP);
    (first..=last).filter(|&k| k < words.len()).collect()
}

/// The inline code, and the index of the first word after it.
fn script(head: &str, words: &[&str]) -> (String, usize) {
    let letters = FOREIGN
        .iter()
        .find(|(h, _)| *h == head)
        .map_or("", |(_, l)| *l);
    let mut code: Vec<String> = Vec::new();
    let mut first = 0;
    let mut i = 0;
    while let Some(&tok) = words.get(i) {
        i += 1;
        if tok == "--" && !code.is_empty() {
            return (code.join("\n"), i);
        }
        if LONG_CODE.contains(&tok) || is_code_flag(head, tok, letters) {
            if let Some(&next) = words.get(i) {
                code.push(plain(next));
                i += 1;
                first = i;
            }
            continue;
        }
        let attached = attached(tok, letters);
        if !attached.is_empty() {
            code.push(plain(attached));
            first = i;
            continue;
        }
        if !code.is_empty() && !tok.starts_with('-') {
            break;
        }
    }
    (code.join("\n"), first)
}

/// Python's `str.isalnum()` over a whole string, empty being false.
fn py_isalnum(s: &str) -> bool {
    !s.is_empty() && s.chars().all(char::is_alphanumeric)
}

fn is_code_flag(head: &str, tok: &str, letters: &str) -> bool {
    let mut chars = tok.chars();
    let (Some('-'), Some(second)) = (chars.next(), chars.next()) else {
        return false;
    };
    let valued = VALUED
        .iter()
        .find(|(h, _)| *h == head)
        .map_or("", |(_, v)| *v);
    second != '-'
        && tok.chars().last().is_some_and(|c| letters.contains(c))
        && !valued.contains(second)
        && py_isalnum(from(tok, 1))
}

/// The code in `-e'…'`, or "". Python's `-\w*([A-Za-z])(?=['"])`: the word
/// characters after the dash run to the first other character, which must be
/// a quote, and the letter before it must be a code letter.
fn attached<'t>(tok: &'t str, letters: &str) -> &'t str {
    let Some(rest) = tok.strip_prefix('-') else {
        return "";
    };
    let run = rest.find(|c: char| !is_word(c)).unwrap_or(rest.len());
    if !from(rest, run).starts_with(['\'', '"']) {
        return "";
    }
    let head = sub(rest, 0, run);
    match head.chars().next_back() {
        Some(c) if c.is_ascii_alphabetic() && letters.contains(c) => from(tok, 1 + run),
        _ => "",
    }
}

/// The script as the interpreter gets it, near enough to search.
fn plain(tok: &str) -> String {
    let b = tok.as_bytes();
    let inner = match (b.first(), b.last()) {
        (Some(&a), Some(&z)) if b.len() >= 2 && a == z && (a == b'\'' || a == b'"') => {
            sub(tok, 1, tok.len() - 1)
        }
        _ => tok,
    };
    inner.replace('\\', "")
}

/// `code` with each run of white space made one character, a newline when the
/// run holds one: it still ends a statement.
fn tidy(code: &str) -> String {
    match SPACES.as_ref() {
        Some(r) => r
            .replace_all(code, |c: &regex::Captures<'_>| {
                if c.get(0).is_some_and(|m| m.as_str().contains('\n')) {
                    "\n"
                } else {
                    " "
                }
            })
            .into_owned(),
        None => code.to_owned(),
    }
}

/// How many `shift`s a Perl script takes of its own arguments.
fn perl_shifts(code: &str) -> usize {
    let Some(r) = PERL_SHIFT.as_ref() else {
        return 0;
    };
    matches(r, code, |at| !refused_before(code, at, "$@%&>{-"))
        .into_iter()
        .filter(|c| {
            let end = c.get(0).map_or(0, |m| m.end());
            let after = from(code, end);
            // `(?!\s*\(?\s*@(?!ARGV))`: not a shift of another array.
            match PERL_SHIFT_ARRAY.as_ref().and_then(|r| r.find(after)) {
                Some(m) => from(after, m.end()).starts_with("ARGV"),
                None => true,
            }
        })
        .count()
}

/// How many arguments the script takes before the command, or `None` when it
/// does not run its arguments.
fn skipped(lang: Lang, code: &str) -> Option<usize> {
    if !code.contains("ARGV") && !code.contains("argv") {
        return None;
    }
    let mut code = tidy(code);
    let count =
        |p: &'static Pattern, code: &str| p.as_ref().map_or(0, |r| r.find_iter(code).count());
    let skips = match lang {
        Lang::Perl => perl_shifts(&code),
        Lang::Ruby => count(&RUBY_SKIP, &code),
        Lang::Js => count(&JS_SKIP, &code),
        Lang::Python => count(&PY_SKIP, &code),
        Lang::Php => count(&PHP_SKIP, &code),
    };
    let rename = match lang {
        Lang::Python => Some(&PY_ARGV),
        Lang::Js => Some(&JS_ARGV),
        _ => None,
    };
    if let Some(r) = rename.and_then(|p| p.as_ref()) {
        code = r.replace_all(&code, "ARGV").into_owned();
    }
    let mut found = indexes(lang, &code);
    for (name, at) in aliases(&code) {
        let named = rename_word(&code, &name);
        found.extend(indexes(lang, &named).into_iter().map(|i| at + i));
    }
    let most = found.into_iter().max()?;
    Some(most.saturating_sub(lang.first()) + skips)
}

/// `code` with every `name` that stands alone and follows no `.` renamed
/// `ARGV`: Python's `(?<![\w.])NAME\b`.
fn rename_word(code: &str, name: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut at = 0;
    let mut from_at = 0;
    while let Some(found) = code.get(from_at..).and_then(|rest| rest.find(name)) {
        let start = from_at + found;
        let end = start + name.len();
        let after_ok = !from(code, end).chars().next().is_some_and(is_word);
        if after_ok && !refused_before(code, start, ".") {
            out.push_str(sub(code, at, start));
            out.push_str("ARGV");
            at = end;
            from_at = end;
        } else {
            from_at = start + char_len(code, start);
        }
    }
    out.push_str(from(code, at));
    out
}

/// The names a script binds to its argv or a word of it, with the argv index
/// each starts at.
fn aliases(code: &str) -> Vec<(String, usize)> {
    let Some(r) = ALIASED.as_ref() else {
        return Vec::new();
    };
    let t = Chars::new(code);
    let mut out = Vec::new();
    // `(?<![=!<>])`: no word class here, so an `=` after a name is a start.
    let comparison = |at: usize| {
        code.get(..at)
            .and_then(|before| before.chars().next_back())
            .is_some_and(|c| "=!<>".contains(c))
    };
    for c in matches(r, code, |at| !comparison(at)) {
        let Some(m) = c.get(0) else { continue };
        let k = t.index(m.start());
        let window = t.slice(k.saturating_sub(TARGETS), k);
        let targets = window.rsplit([';', '{', '}', '\n']).next().unwrap_or("");
        let start = [c.get(1), c.get(2)]
            .into_iter()
            .flatten()
            .find(|g| !g.as_str().is_empty())
            .map_or(0, |g| py_int(g.as_str()));
        let targets = targets.trim_matches(py_space).trim_end_matches([')', ']']);
        for (k, target) in targets.split(',').enumerate() {
            if let Some(name) = last_name(target) {
                out.push((name.to_owned(), start + k));
            }
        }
    }
    out.truncate(MAX_SKIP);
    out
}

/// Python's `re.search(r"([A-Za-z_]\w*)\s*\Z", target)`: the identifier that
/// ends the target, past trailing white space.
fn last_name(target: &str) -> Option<&str> {
    let body = target.trim_end_matches(py_space);
    let run = body
        .char_indices()
        .rev()
        .take_while(|&(_, c)| is_word(c))
        .last()
        .map_or(body.len(), |(i, _)| i);
    let tail = from(body, run);
    let start = tail.find(|c: char| c.is_ascii_alphabetic() || c == '_')?;
    Some(from(tail, start))
}

/// The argv index each process call of `code` starts at.
fn indexes(lang: Lang, code: &str) -> Vec<usize> {
    let pattern = match lang {
        Lang::Perl => &PERL_CALL,
        Lang::Ruby => &RUBY_CALL,
        Lang::Js => &JS_CALL,
        Lang::Python => &PY_CALL,
        Lang::Php => &PHP_CALL,
    };
    let Some(r) = pattern.as_ref() else {
        return Vec::new();
    };
    matches(r, code, |at| !refused_before(code, at, lang.call_refuses()))
        .into_iter()
        .map(|c| {
            c.iter()
                .skip(1)
                .flatten()
                .filter(|g| !g.as_str().is_empty())
                .map(|g| py_int(g.as_str()))
                .sum()
        })
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "argv_exec_tests.rs"]
mod tests;
