//! The commands a program in a language of its own hands to a process API.
//!
//! `python3 -c "import os; os.system('<cmd>')"` runs `<cmd>` as surely as
//! `sh -c '<cmd>'` does. The program is not shell, and reading it as shell
//! refuses Python's `pass` statement, so it is never read as command lines.
//! What is read is one position: the argument of a call that starts a process
//! (`os.system`, `subprocess.*`, `child_process.*`, Perl's and Ruby's `system`,
//! `exec` and `qx`, PHP's `shell_exec`, AppleScript's `do shell script`). A
//! string anywhere else is text, and so is a call spelled inside a string or a
//! comment.
//!
//! A string argument is one command; a list (`run(["op", "read", x])`) is the
//! words of one, joined as a shell would spell them, with `_` for a word that
//! is no literal. A name the same program binds to a literal is followed one
//! step: `cmd = "…"; os.system(cmd)`.
//!
//! debt: a token scan and not a parser. Not seen: a command held in an
//!       attribute, a dict or a function's return value, or reached through an
//!       index (`cmd[0]`); one run through a third-party wrapper (`sh`, `execa`,
//!       `zx`) or `util.promisify(exec)`; a program that runs from a FILE
//!       (`python3 x.py`), which no gate reads; and a call after a quote this
//!       scan pairs wrongly, such as one inside a JavaScript or Perl regex
//!       literal.
//!       Upgrade trigger: a replayed session or an adversarial row reaches a
//!       print verb through one of those.

use super::argv_exec::is_word;
use super::call_arguments::Program;
use super::call_piece::Part;
use super::patterns::re;
use super::process_call_sites::calls;
use super::process_patterns::{
    QUOTED_JS, QUOTED_PERL, QUOTED_RUBY, REPEATS_ARGV0, before, behind, skip_spaces,
};
use super::program_source::Language;
use super::text::{from, py_split_count, py_strip, sub};

/// The words whose presence `_HINT` asks about, besides `\bopen` and
/// `do\s+shell`, which need a test of their own.
const HINTS: &[&str] = &[
    "system",
    "exec",
    "popen",
    "Popen",
    "subprocess",
    "check_",
    "getoutput",
    "getstatusoutput",
    "spawn",
    "capture",
    "passthru",
    "qx",
    "%x",
    "readpipe",
    "Deno.",
    "Bun.",
    "$`",
];

/// False when no program inside `text` can hold a call this module reads. A
/// cheap test in front of the scan: most programs start no process.
pub fn may_start_a_process(text: &str) -> bool {
    HINTS.iter().any(|h| text.contains(h))
        || text
            .match_indices("open")
            .any(|(at, _)| !before(text, at).is_some_and(is_word))
        || text.match_indices("do").any(|(at, _)| {
            let after = at + 2;
            let gap = skip_spaces(text, after);
            gap > after && from(text, gap).starts_with("shell")
        })
}

/// Every command line `code`, written in `language`, hands a process API.
pub fn shell_commands(language: Language, code: &str) -> Vec<String> {
    if code.is_empty() || !may_start_a_process(code) {
        return Vec::new();
    }
    let mut program = Program::new(language, code);
    let mut out = Vec::new();
    for (at, name) in calls(&program) {
        out.extend(commands(&mut program, at, &name));
    }
    // A command in quoting of its own: `qx{…}`, `%x(…)`, Bun's `` $`…` ``.
    let quoted = match language {
        Language::Perl => Some((&QUOTED_PERL, Some("$@%&>{-"))),
        Language::Ruby => Some((&QUOTED_RUBY, None)),
        Language::Js => Some((&QUOTED_JS, Some("$"))),
        Language::Python | Language::Php | Language::Opaque => None,
    };
    if let Some((pattern, refuses)) = quoted
        && let Some(rx) = re(pattern)
    {
        for f in behind(rx, code, refuses, 0, |_, _| true) {
            if program.is_text(program.code_index(f.start)) {
                continue;
            }
            let opener = f.caps.get(1).and_then(|g| g.as_str().chars().next());
            let closer = match opener {
                Some('{') => '}',
                Some('(') => ')',
                Some('[') => ']',
                Some('<') => '>',
                Some(c) => c,
                None => continue,
            };
            let close = from(code, f.end)
                .find(closer)
                .map_or(code.len(), |k| f.end + k);
            out.push(sub(code, f.end, close).to_owned());
        }
    }
    out.retain(|command| !py_strip(command).is_empty());
    out
}

fn commands(program: &mut Program<'_>, at: usize, name: &str) -> Vec<String> {
    let mut parts = program.call(at);
    if let Some(first) = parts.first().and_then(|p| p.1.clone()) {
        let mut bound = program.bound(&first);
        bound.extend(parts.into_iter().skip(1));
        parts = bound;
    }
    if program.language == Language::Perl && name.starts_with("open") {
        parts.retain(|p| !p.0.is_empty());
        return perl_open(name, parts);
    }
    if program.language == Language::Python && re(&REPEATS_ARGV0).is_some_and(|r| r.is_match(name))
    {
        // `os.spawnvp(os.P_WAIT, "op", […])` leads with its mode.
        let lead = parts.iter().take_while(|p| p.0.is_empty()).count();
        parts.drain(..lead);
        // The program's name, then its argv, whose first word repeats it.
        if parts.len() > 1 {
            parts.remove(1);
        }
    }
    spell(&parts)
}

/// Perl's `open` runs a command only where its mode holds a pipe; `open2` and
/// `open3` run one after their handles.
fn perl_open(name: &str, parts: Vec<Part>) -> Vec<String> {
    if name != "open" {
        return spell(&parts);
    }
    let Some(first) = parts.first().filter(|p| p.0.contains('|')) else {
        return Vec::new();
    };
    let command = py_strip(py_strip(&first.0).trim_matches(['|', '-'])).to_owned();
    let mut rest: Vec<Part> = Vec::new();
    if !command.is_empty() {
        rest.push((command, None));
    }
    rest.extend(parts.into_iter().skip(1));
    spell(&rest)
}

/// The command lines a call's arguments run: the first one as written, and all
/// of them as the words of one command.
fn spell(parts: &[Part]) -> Vec<String> {
    let Some(first) = parts.first().map(|p| &p.0).filter(|f| !f.is_empty()) else {
        return Vec::new();
    };
    if parts.len() == 1 || py_split_count(first) > 1 {
        return vec![first.clone()];
    }
    let words: Vec<String> = parts.iter().map(|(text, _)| quote(text)).collect();
    vec![first.clone(), words.join(" ")]
}

fn quote(word: &str) -> String {
    if word.is_empty() {
        return "_".to_owned();
    }
    let plain = word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "process_calls_tests.rs"]
mod tests;
