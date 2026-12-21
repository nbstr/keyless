//! What the shell will EXECUTE, as opposed to what a command merely mentions.
//!
//! A substitution the shell runs, a string handed to an interpreter, and a
//! here-document body fed to one are each a command line; the same characters
//! in single quotes, a quoted heredoc, or behind a backslash are prose. One
//! answer, shared, is what makes the gates agree.

use std::collections::HashSet;

use super::Names;
use super::head::head_of;
use super::heredoc::{Heredoc, heredocs};
use super::languages::{BACKTICK_RUNS_SHELL, is_foreign};
use super::payloads::interpreter_payloads;
use super::quoting::tokens;
use super::statement::{statement_spans, statements};
use super::substitution::substitution_spans;
use super::text::{Chars, py_strip, sub};

/// The command with every span the shell will NOT execute blanked: single-
/// quoted strings, backslash-escaped characters, and the bodies of
/// here-documents opened with a quoted delimiter. Byte length is preserved.
///
/// Only this view is searched for `$( … )` and backticks. Prose written into a
/// file spells a verb as markdown code, `` `op read` ``, and inside single
/// quotes, a quoted heredoc, or as `` \` `` inside double quotes those
/// backticks are characters. Inside double quotes and an unquoted heredoc body
/// the same backticks DO run, so those stay visible; quote characters inside an
/// unquoted body are literal text, so no quote tracking happens there.
pub fn executed_view(cmd: &str) -> String {
    executed_view_with(cmd, &heredocs(cmd))
}

/// [`executed_view`], given the command's here-documents already found.
pub fn executed_view_with(cmd: &str, docs: &[Heredoc]) -> String {
    let t = Chars::new(cmd);
    let n = t.len();
    let mut literal_body = vec![false; n];
    let mut in_body = vec![false; n];
    for doc in docs {
        for &(start, end) in &doc.spans {
            for k in t.index(start)..t.index(end) {
                if let Some(b) = in_body.get_mut(k) {
                    *b = true;
                }
                if doc.quoted
                    && let Some(b) = literal_body.get_mut(k)
                {
                    *b = true;
                }
            }
        }
    }
    let mut blank = literal_body;
    let mut i = 0;
    let mut in_double = false;
    while i < n {
        if in_body.get(i).copied().unwrap_or(false) {
            i += 1;
            continue;
        }
        if t.is(i, '\\') {
            // An escaped character is literal: `git commit -m "the \`op read\`
            // verb"` is not a substitution.
            for k in i..(i + 2).min(n) {
                if let Some(b) = blank.get_mut(k) {
                    *b = true;
                }
            }
            i += 2;
            continue;
        }
        if t.is(i, '"') {
            in_double = !in_double;
        } else if t.is(i, '\'') && !in_double {
            let close = (i + 1..n).find(|&k| t.is(k, '\'')).unwrap_or(n);
            for k in i..(close + 1).min(n) {
                if let Some(b) = blank.get_mut(k) {
                    *b = true;
                }
            }
            i = close + 1;
            continue;
        }
        i += 1;
    }
    t.render(&blank)
}

/// The command lines inside here-document bodies handed to a program that
/// runs them as code.
///
/// For a SHELL (`bash <<EOF`, `ssh host <<EOF`) that is the whole body, quoted
/// delimiter or not, because quoting stops EXPANSION, never execution. For a
/// language of its own (`python3 - <<'PY'`) no line is a shell command; the
/// only shell such a body holds is a back-quoted span in a language where
/// backticks run one (Perl, Ruby, PHP), and only those spans are returned.
pub fn fed_bodies(docs: &[Heredoc], interpreters: &dyn Names) -> Vec<String> {
    let mut out = Vec::new();
    for doc in docs {
        let heads: Vec<String> = statements(&doc.opener)
            .into_iter()
            .map(head_of)
            .filter(|h| interpreters.has(h))
            .collect();
        if heads.is_empty() {
            continue;
        }
        if !heads.iter().all(|h| is_foreign(h)) {
            out.push(doc.body.clone());
            continue;
        }
        if heads
            .iter()
            .any(|h| BACKTICK_RUNS_SHELL.contains(&h.as_str()))
        {
            let view = executed_view(&doc.body);
            out.extend(
                substitution_spans(&view)
                    .into_iter()
                    .filter(|&(_, _, backquoted)| backquoted)
                    .map(|(a, b, _)| sub(&doc.body, a, b).to_owned()),
            );
        }
    }
    out
}

/// Programs whose OUTPUT is their arguments, so the text a shell reads from
/// them is known before anything runs: `echo '<verb>' | sh` runs `<verb>`
/// exactly as `sh -c '<verb>'` does.
const PRINTERS: [&str; 2] = ["echo", "printf"];

/// Programs that pass what they read through unchanged, so `echo … | cat | sh`
/// feeds `sh` what `echo` printed.
const PASS_THROUGH: [&str; 2] = ["cat", "tee"];

/// `\n`, `\t`, `\r` and `\\` as `printf` and `echo -e` print them, so a
/// printed program of two lines is read as two statements.
fn decode_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.peek() {
                Some('n' | 'r') => {
                    out.push('\n');
                    it.next();
                    continue;
                }
                Some('t') => {
                    out.push('\t');
                    it.next();
                    continue;
                }
                Some('\\') => {
                    out.push('\\');
                    it.next();
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

/// Where the `printf` directive starting at byte `i` (a `%`) ends, when it is
/// one that consumes an argument: `%[-+ #0]*\d*(\.\d+)?[sbdiqcuxXoeEfgG]`.
fn directive_end(fmt: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while fmt.get(j).is_some_and(|c| b"-+ #0".contains(c)) {
        j += 1;
    }
    while fmt.get(j).is_some_and(u8::is_ascii_digit) {
        j += 1;
    }
    if fmt.get(j) == Some(&b'.') && fmt.get(j + 1).is_some_and(u8::is_ascii_digit) {
        j += 1;
        while fmt.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
    }
    fmt.get(j)
        .filter(|c| b"sbdiqcuxXoeEfgG".contains(c))
        .map(|_| j + 1)
}

/// `fmt` with each directive replaced by the next of `rest`; None when `fmt`
/// holds no directive at all.
fn apply_format(fmt: &str, rest: &mut std::collections::VecDeque<&str>) -> Option<String> {
    let b = fmt.as_bytes();
    let mut out = String::new();
    let (mut i, mut last, mut any) = (0, 0, false);
    while i < b.len() {
        if b.get(i) == Some(&b'%')
            && let Some(end) = directive_end(b, i)
        {
            out.push_str(sub(fmt, last, i));
            out.push_str(rest.pop_front().unwrap_or(""));
            any = true;
            i = end;
            last = end;
            continue;
        }
        i += 1;
    }
    out.push_str(sub(fmt, last, b.len()));
    any.then_some(out)
}

/// What a printer statement writes to stdout, or None when `stmt` is not one.
/// Quoting is removed and backslash escapes are decoded; a `printf` format is
/// applied to its arguments, re-used while arguments remain.
fn printed(stmt: &str) -> Option<String> {
    let head = head_of(stmt);
    if !PRINTERS.contains(&head.as_str()) {
        return None;
    }
    let toks = tokens(stmt);
    let at = toks.iter().position(|t| *t == head)?;
    let mut args: Vec<&str> = toks.get(at + 1..).unwrap_or_default().to_vec();
    if head == "echo" {
        let flag = |t: &str| {
            t.len() > 1 && t.starts_with('-') && t.chars().skip(1).all(|c| "neE".contains(c))
        };
        while args.first().is_some_and(|t| flag(t)) {
            args.remove(0);
        }
        return Some(decode_escapes(&args.join(" ")));
    }
    if args.first() == Some(&"--") {
        args.remove(0);
    }
    let Some((fmt, rest)) = args.split_first() else {
        return Some(String::new());
    };
    let mut rest: std::collections::VecDeque<&str> = rest.iter().copied().collect();
    if apply_format(fmt, &mut std::collections::VecDeque::new()).is_none() {
        let mut joined = (*fmt).to_owned();
        for a in &rest {
            joined.push(' ');
            joined.push_str(a);
        }
        return Some(decode_escapes(&joined));
    }
    let mut out = String::new();
    loop {
        out.push_str(&apply_format(fmt, &mut rest).unwrap_or_default());
        if rest.is_empty() {
            break;
        }
    }
    Some(decode_escapes(&out))
}

/// A SHELL that takes code on stdin: an interpreter that is not a language of
/// its own, and not `eval`, which reads only its arguments.
fn shell_reader(stmt: &str, interpreters: &dyn Names) -> bool {
    let head = head_of(stmt);
    interpreters.has(&head) && head != "eval" && !is_foreign(&head)
}

/// Each pipeline in `text` as its stages, left to right: statements joined
/// when ONLY `|` or `|&` stands between them.
fn pipelines(text: &str) -> Vec<Vec<&str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut last_end: Option<usize> = None;
    for (start, end) in statement_spans(text) {
        if last_end.is_some_and(|e| start < e) {
            continue;
        }
        let between = last_end.map_or("", |e| py_strip(sub(text, e, start)));
        if !current.is_empty() && between != "|" && between != "|&" {
            out.push(std::mem::take(&mut current));
        }
        current.push(sub(text, start, end));
        last_end = Some(end);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// (start, end) of each `<( … )` body, over an executed view.
fn process_substitutions(view: &str) -> Vec<(usize, usize)> {
    let b = view.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(k) = view.get(from..).and_then(|r| r.find("<(")) {
        let start = from + k + 2;
        let (mut depth, mut j) = (1usize, start);
        while j < b.len() && depth > 0 {
            match b.get(j) {
                Some(b'(') => depth += 1,
                Some(b')') => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        out.push((start, if depth == 0 { j - 1 } else { b.len() }));
        from = start;
    }
    out
}

/// The first word of the statement a substitution opening at `at` sits in.
fn word_before(view: &str, at: usize) -> (bool, String) {
    let prefix = sub(view, 0, at);
    let seg = prefix.rsplit(|c| ";&|(\n".contains(c)).next().unwrap_or("");
    let before = py_strip(seg);
    (
        !before.is_empty(),
        before.split_whitespace().next().unwrap_or("").to_owned(),
    )
}

/// The command lines a shell will run that ARRIVE AS A PRINTER'S OUTPUT: a
/// pipe into a shell (through any `cat`/`tee`), a substitution in command
/// position or handed to a shell as its code, and a process substitution a
/// shell or `source` reads. A shell fed by any other program — `curl … | sh`
/// — runs text nothing here can see before it runs.
pub fn printed_programs(text: &str, interpreters: &dyn Names, docs: &[Heredoc]) -> Vec<String> {
    let mut out = Vec::new();
    let mut keep = |p: Option<String>| {
        if let Some(p) = p.filter(|p| !py_strip(p).is_empty()) {
            out.push(p);
        }
    };
    for stages in pipelines(text) {
        for i in 1..stages.len() {
            if !stages.get(i).is_some_and(|s| shell_reader(s, interpreters)) {
                continue;
            }
            let mut j = i - 1;
            while j > 0
                && stages
                    .get(j)
                    .is_some_and(|s| PASS_THROUGH.contains(&head_of(s).as_str()))
            {
                j -= 1;
            }
            keep(stages.get(j).and_then(|s| printed(s)));
        }
    }
    let view = executed_view_with(text, docs);
    for (a, b, backquoted) in substitution_spans(&view) {
        let opener = a.saturating_sub(if backquoted { 1 } else { 2 });
        let (some, first) = word_before(&view, opener);
        if some && !(interpreters.has(&first) && !is_foreign(&first)) {
            continue;
        }
        keep(printed(py_strip(sub(text, a, b))));
    }
    for (a, b) in process_substitutions(&view) {
        let (_, first) = word_before(&view, a.saturating_sub(2));
        if !(first == "source" || first == "." || (interpreters.has(&first) && !is_foreign(&first)))
        {
            continue;
        }
        keep(printed(py_strip(sub(text, a, b))));
    }
    out
}

/// How many levels of nesting [`command_texts`] follows.
///
/// debt: `command_texts` follows at most `TEXT_DEPTH` levels of nesting and
///       returns at most `TEXT_LIMIT` texts, so a verb nested four interpreters
///       or substitutions deep, or buried past sixty-four other payloads, is
///       read as its outer layers only. The deepest real spelling in the
///       checks' adversarial corpus is three levels.
///       Upgrade trigger: an adversarial case or a replayed session reaches a
///       verb at depth four, or a decision logs a call whose text count hit
///       the limit.
pub const TEXT_DEPTH: usize = 3;

/// How many texts [`command_texts`] returns at most.
pub const TEXT_LIMIT: usize = 64;

/// Every text the shell will RUN as a command line, starting from `cmd`.
///
/// Four extractors, applied to each other's output until nothing new
/// appears: a substitution the shell executes, a string handed to an
/// interpreter, a here-document body fed to one, and a printer's output a
/// shell reads ([`printed_programs`]). Once each was not enough:
/// in `echo "$(sh -c 'op read x')"` the verb is inside the payload of the
/// substitution's body, and in `sh -c 'echo "$(op read x)"'` inside the
/// substitution of the payload.
pub fn command_texts(cmd: &str, interpreters: &dyn Names) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut frontier: Vec<String> = vec![cmd.to_owned()];
    for level in 0..=TEXT_DEPTH {
        let mut next: Vec<String> = Vec::new();
        for text in frontier {
            if py_strip(&text).is_empty() || seen.contains(&text) || out.len() >= TEXT_LIMIT {
                continue;
            }
            seen.insert(text.clone());
            out.push(text.clone());
            if level == TEXT_DEPTH {
                continue;
            }
            let docs = heredocs(&text);
            next.extend(
                substitution_spans(&executed_view_with(&text, &docs))
                    .into_iter()
                    .map(|(a, b, _)| sub(&text, a, b).to_owned()),
            );
            next.extend(
                interpreter_payloads(&text, interpreters, 1)
                    .into_iter()
                    .map(str::to_owned),
            );
            next.extend(fed_bodies(&docs, interpreters));
            next.extend(printed_programs(&text, interpreters, &docs));
        }
        frontier = next;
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
#[path = "executed_tests.rs"]
mod tests;
