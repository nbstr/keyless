//! Every command line one tool call runs, followed through what hands one
//! command line to another: `keyless run … --`, an `alias` body, a program
//! piped into a shell, the call's own literal variables, and the script files
//! it runs; each marked SEALED when it runs inside `keyless run --sealed`.

use std::collections::{HashSet, VecDeque};

use super::expansion::expansion;
use super::piped::{Piped, piped_programs};
use super::quoted::quoted_text;
use super::seal::{innermost_child, keyless_run_tail};
use crate::hook::pyos::{Host, Raised};
use crate::hook::scripts::{Reading, scripts_in};
use crate::hook::shell::text::{from, py_strip, sub};
use crate::hook::shell::{
    Names, command_texts, head_of, rest_after_head, statements, unquote, words,
};

/// The characters of command text a call may unfold into before the scan
/// stops, beyond eight per character of the call itself.
const WORK_FLOOR: i64 = 1 << 18;

/// `executed.work_bound`: how many characters of command text one call, or
/// one script, may unfold into. Never a count of texts: seventy harmless
/// `sh -c` strings used one up and hid the string after them. It grows with
/// the input, so no ordinary call comes near it, and a call past it is
/// refused, never cut short.
fn work_bound(text: &str) -> i64 {
    WORK_FLOOR + 8 * chars(text)
}

/// Python's `len` of a `str`.
fn chars(text: &str) -> i64 {
    i64::try_from(text.chars().count()).unwrap_or(i64::MAX)
}

/// How many script FILES deep [`texts`] follows: a script the call runs is
/// depth one. `scripts` carries the debt.
const SCRIPT_DEPTH: usize = 3;

/// `_alias_bodies`: the command text each `alias name='…'` in this statement
/// defines, which the shell runs wherever the name is used.
fn alias_bodies(stmt: &str) -> Vec<String> {
    if head_of(stmt) != "alias" {
        return Vec::new();
    }
    let rest = rest_after_head(stmt);
    let mut out = Vec::new();
    for (a, b) in words(rest) {
        let tok = sub(rest, a, b);
        if let Some(eq) = tok.find('=')
            && eq > 0
            && !tok.starts_with('-')
        {
            let word = from(tok, eq + 1);
            let body = quoted_text(word)
                .filter(|b| !b.is_empty())
                .unwrap_or_else(|| unquote(word).to_owned());
            if !py_strip(&body).is_empty() {
                out.push(body);
            }
        }
    }
    out
}

/// One text the call runs, the script file it was read out of (`None` for a
/// text inside the tool call itself), and whether it runs sealed.
pub type Text = (String, Option<String>, bool);

/// A program piped into an unsealed shell that nothing can read before it
/// runs: the producer as written, and the script it sits in.
pub type Blind = (String, Option<String>);

/// One text still to read: the text, its origin, its working directory, and
/// how many script files deep it sits.
type Pending = (String, Option<String>, String, usize);

/// `_texts`: every command line this tool call runs.
///
/// Every unsealed text is read before any sealed one. A text and a script are
/// each read once per call, so the first reading decides how it is marked,
/// and the same text run both inside a seal and outside one must be marked
/// unsealed: `keyless run --sealed -- ./x.sh; bash ./x.sh` runs `x.sh` where
/// its output reaches the transcript.
///
/// # Errors
///
/// Where reading a script raises: see [`scripts_in`].
pub fn texts(
    cmd: &str,
    interpreters: &dyn Names,
    cwd: &str,
    reading: &mut Reading,
    blind: &mut Vec<Blind>,
    host: &Host,
) -> Result<Vec<Text>, Raised> {
    let mut out: Vec<Text> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut opened: HashSet<String> = HashSet::new();
    let mut left = work_bound(cmd);
    let mut open: VecDeque<Pending> = VecDeque::from([(cmd.to_owned(), None, cwd.to_owned(), 0)]);
    let mut shut: VecDeque<Pending> = VecDeque::new();
    loop {
        let sealed = open.is_empty();
        let next = if sealed {
            shut.pop_front()
        } else {
            open.pop_front()
        };
        let Some((top, origin, at, depth)) = next else {
            break;
        };
        let mut push = |into_sealed: bool, item: Pending| {
            if into_sealed {
                shut.push_back(item);
            } else {
                open.push_back(item);
            }
        };
        if !opened.insert(top.clone()) {
            continue;
        }
        let found_texts = command_texts(&top, interpreters);
        let unfolded: i64 = found_texts.iter().map(|t| chars(t)).sum();
        if left < 0 || unfolded > work_bound(&top) {
            reading.overrun = true;
            break;
        }
        for text in found_texts {
            if seen.contains(&text) {
                continue;
            }
            seen.insert(text.clone());
            left -= chars(&text);
            out.push((text.clone(), origin.clone(), sealed));
            for stmt in statements(&text) {
                let (tail, seals) = keyless_run_tail(stmt);
                if !tail.is_empty() {
                    let (tail, seals) = innermost_child(tail, seals);
                    push(sealed || seals, (tail, origin.clone(), at.clone(), depth));
                }
                for body in alias_bodies(stmt) {
                    push(sealed, (body, origin.clone(), at.clone(), depth));
                }
            }
            for (piped, seals) in piped_programs(&text) {
                match piped {
                    Piped::Literal(program) => {
                        push(
                            sealed || seals,
                            (program, origin.clone(), at.clone(), depth),
                        );
                    }
                    Piped::Undecidable(producer) if !(sealed || seals) => {
                        blind.push((producer, origin.clone()));
                    }
                    Piped::Undecidable(_) => {}
                }
            }
            // The call's OWN literal variables only. Substituted into a script,
            // a value carrying a quote unbalances the text and prose lands in
            // command position: `pass the served URL` read as the `pass` verb.
            if origin.is_none() {
                match expansion(&text) {
                    None => reading.overrun = true,
                    Some(expanded) if expanded != text => {
                        push(sealed, (expanded, None, at.clone(), depth));
                    }
                    Some(_) => {}
                }
            }
            if depth < SCRIPT_DEPTH {
                let found = scripts_in(
                    &text,
                    &at,
                    reading,
                    origin.is_none(),
                    origin.as_deref(),
                    host,
                )?;
                for f in found {
                    left += work_bound(&f.text);
                    push(sealed, (f.text, Some(f.origin), f.cwd, depth + 1));
                }
            }
        }
    }
    Ok(out)
}
