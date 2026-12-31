//! What the shell will EXECUTE, as opposed to what a command merely mentions.
//!
//! A substitution the shell runs, a string handed to an interpreter, and a
//! here-document body fed to one are each a command line; the same characters
//! in single quotes, a quoted heredoc, or behind a backslash are prose. One
//! answer, shared, is what makes the gates agree.

use std::collections::HashSet;
use std::convert::Infallible;
use std::hash::Hash;

use super::Names;
use super::head::head_of;
use super::heredoc::{Heredoc, heredocs};
use super::languages::{BACKTICK_RUNS_SHELL, is_foreign};
use super::payloads::interpreter_payloads_at;
use super::process_commands::process_commands_at;
use super::statement::statements;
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
        if t.is(i, '$') && !in_double && t.is(i + 1, '\'') {
            // ANSI-C quoting, where a backslash escapes: `$'\''` is one quote
            // character, so the string closes at the NEXT unescaped `'`.
            let mut close = i + 2;
            while close < n && !t.is(close, '\'') {
                close += if t.is(close, '\\') { 2 } else { 1 };
            }
            for k in i..(close + 1).min(n) {
                if let Some(b) = blank.get_mut(k) {
                    *b = true;
                }
            }
            i = close + 1;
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
    fed_bodies_of(docs, interpreters)
        .into_iter()
        .map(|(_, body)| body)
        .collect()
}

/// `[(Heredoc, command line)]`: [`fed_bodies`], each with the document it is
/// in.
fn fed_bodies_of<'d>(docs: &'d [Heredoc], interpreters: &dyn Names) -> Vec<(&'d Heredoc, String)> {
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
            out.push((doc, doc.body.clone()));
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
                    .map(|(a, b, _)| (doc, sub(&doc.body, a, b).to_owned())),
            );
        }
    }
    out
}

/// True when a here-document inside a quoted string sits whole in a payload:
/// the payload is a text of its own, and there the opener's real head decides
/// what the body is. On the enclosing line the head is the shell the string was
/// handed to, `bash -c 'cat <<EOF …'`, which reads data as commands.
fn read_as_payload(doc: &Heredoc, text: &str, payloads: &[String]) -> bool {
    let (Some(start), Some(&(_, end))) = (doc.start, doc.spans.last()) else {
        return false;
    };
    // Only a doc inside a quoted string can sit inside a payload, which is the
    // inside of one; the test spares the search for every other doc.
    if !doc.nested {
        return false;
    }
    let source = sub(text, start, end);
    payloads.iter().any(|payload| payload.contains(source))
}

/// How many levels of nesting [`command_texts`] follows.
///
/// debt: `command_texts` follows at most `TEXT_DEPTH` levels of nesting, so a
///       verb nested four interpreters or substitutions deep is read as its
///       outer layers only. The deepest real spelling in the checks'
///       adversarial corpus is three levels.
///       Upgrade trigger: an adversarial case or a replayed session reaches a
///       verb at depth four.
pub const TEXT_DEPTH: usize = 3;

const WORK_FLOOR: usize = 1 << 18;

/// How many characters of command text one call may unfold into before the
/// scan stops. Never a count of texts: seventy harmless `sh -c` strings used
/// one up and hid the string after them. It grows with the input, so no
/// ordinary call comes near it, and a check REFUSES a call that passes it.
pub fn work_bound(text: &str) -> usize {
    WORK_FLOOR + 8 * text.chars().count()
}

/// Every text the shell will RUN as a command line, starting from `cmd`.
///
/// Four extractors, applied to each other's output until nothing new
/// appears: a substitution the shell executes, a string handed to an
/// interpreter, a here-document body fed to one, and a command a program in
/// another language hands to a process API. Once each was not enough:
/// in `echo "$(sh -c 'op read x')"` the verb is inside the payload of the
/// substitution's body, and in `sh -c 'echo "$(op read x)"'` inside the
/// substitution of the payload. The texts stop once their characters pass
/// [`work_bound`].
pub fn command_texts(cmd: &str, interpreters: &dyn Names) -> Vec<String> {
    let found: Result<Vec<(String, ())>, Infallible> =
        command_texts_in(cmd, interpreters, (), &mut |_, ()| Ok(Vec::new()));
    match found {
        Ok(texts) => texts.into_iter().map(|(text, ())| text).collect(),
        Err(never) => match never {},
    }
}

/// The places each statement of a text runs in, for [`command_texts_in`]: the
/// byte offset each statement starts at, with its places, in order. Empty
/// when every statement runs where the text starts.
pub type Starts<D> = Vec<(usize, D)>;

/// What [`command_texts_in`] asks for each text it opens: where each of the
/// text's statements runs, given where the text starts.
pub type WalkPlaces<'w, D, E> = dyn FnMut(&str, &D) -> Result<Starts<D>, E> + 'w;

/// The places at byte `offset` of a text whose statements start at `starts`:
/// those of the last statement starting at or before it, or `start`, where the
/// text starts, ahead of the first.
pub fn place_at<D: Clone>(starts: &Starts<D>, start: &D, offset: usize) -> D {
    let k = starts.partition_point(|&(s, _)| s <= offset);
    k.checked_sub(1)
        .and_then(|k| starts.get(k))
        .map_or_else(|| start.clone(), |(_, d)| d.clone())
}

/// `[(text, places)]`: [`command_texts`], each text with the places it runs
/// in, `start` those of `cmd`.
///
/// `cd sub && bash -c 'bash ../k.sh'` runs `../k.sh` from `sub`: a text nested
/// in a statement runs where that statement does. `walk` says, for one text and
/// the places it starts in, where each of its statements runs
/// (`crate::hook::cwdwalk::Walk`), and a nested text takes the places of the
/// last statement starting at or before it. One text run from two places is
/// two texts, since a script it names may be two files.
///
/// # Errors
///
/// Whatever `walk` raises.
pub fn command_texts_in<D, E>(
    cmd: &str,
    interpreters: &dyn Names,
    start: D,
    walk: &mut WalkPlaces<'_, D, E>,
) -> Result<Vec<(String, D)>, E>
where
    D: Clone + Eq + Hash,
{
    let mut out: Vec<(String, D)> = Vec::new();
    let mut seen: HashSet<(String, D)> = HashSet::new();
    let mut left = i64::try_from(work_bound(cmd)).unwrap_or(i64::MAX);
    let mut frontier: Vec<(String, D)> = vec![(cmd.to_owned(), start)];
    for level in 0..=TEXT_DEPTH {
        let mut next: Vec<(String, D)> = Vec::new();
        for (text, places) in frontier {
            if left < 0 || py_strip(&text).is_empty() {
                continue;
            }
            let key = (text, places);
            if seen.contains(&key) {
                continue;
            }
            let (text, places) = key;
            left -= i64::try_from(text.chars().count()).unwrap_or(i64::MAX);
            seen.insert((text.clone(), places.clone()));
            out.push((text.clone(), places.clone()));
            if level == TEXT_DEPTH {
                continue;
            }
            let starts = walk(&text, &places)?;
            let at = |offset: Option<usize>| -> D {
                offset.map_or_else(|| places.clone(), |o| place_at(&starts, &places, o))
            };
            let docs = heredocs(&text);
            next.extend(
                substitution_spans(&executed_view_with(&text, &docs))
                    .into_iter()
                    .map(|(a, b, _)| (sub(&text, a, b).to_owned(), at(Some(a)))),
            );
            let payloads = interpreter_payloads_at(&text, interpreters, 1);
            // At the last level a payload is returned and not opened, so there
            // a body inside it is still read from here.
            let opened = level + 1 < TEXT_DEPTH;
            let inside: Vec<String> = payloads.iter().map(|(_, p)| p.clone()).collect();
            let fed: Vec<Heredoc> = docs
                .iter()
                .filter(|doc| !(opened && read_as_payload(doc, &text, &inside)))
                .cloned()
                .collect();
            next.extend(
                payloads
                    .into_iter()
                    .map(|(offset, p)| (p, at(Some(offset)))),
            );
            next.extend(
                fed_bodies_of(&fed, interpreters)
                    .into_iter()
                    .map(|(doc, body)| (body, at(doc.start))),
            );
            next.extend(
                process_commands_at(&text, &docs, interpreters)
                    .into_iter()
                    .map(|(offset, command)| (command, at(Some(offset)))),
            );
        }
        frontier = next;
    }
    Ok(out)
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
