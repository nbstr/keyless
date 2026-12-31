//! Every command line one tool call runs, followed through what hands one
//! command line to another: `keyless run … --`, an `alias` body, a program
//! piped into a shell, the call's own literal variables, and the script files
//! it runs; each marked SEALED when it runs inside `keyless run --sealed`.

use std::collections::{HashSet, VecDeque};

use super::expansion::expansion;
use super::piped::{Piped, piped_programs_at};
use super::quoted::quoted_text;
use super::seal::{innermost_child, keyless_run_tail};
use crate::hook::cwdwalk::{Dirs, starts, walk as walk_cwds};
use crate::hook::pyos::{Host, Raised};
use crate::hook::scripts::{Reading, scripts_in};
use crate::hook::shell::text::{from, py_strip, sub};
use crate::hook::shell::{
    Names, Starts, command_texts_in, head_of, place_at, rest_after_head, unquote, words,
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

/// One text still to read: the text, its origin, the directories it runs in,
/// and how many script files deep it sits.
type Pending = (String, Option<String>, Dirs, usize);

/// `_texts`: every command line this tool call runs.
///
/// Every unsealed text is read before any sealed one. A text and a script are
/// each read once per call, so the first reading decides how it is marked,
/// and the same text run both inside a seal and outside one must be marked
/// unsealed: `keyless run --sealed -- ./x.sh; bash ./x.sh` runs `x.sh` where
/// its output reaches the transcript.
///
/// Each text is read in the directories it runs in: `cd sub && bash -c 'bash
/// ../k.sh'` runs `../k.sh` from `sub`, not from where the call starts, and so
/// do a substitution, a `keyless run` child, a piped program and an alias body
/// after a `cd`. One text run from two places is read in both, and listed once.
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
    let mut listed: HashSet<String> = HashSet::new();
    let mut seen: HashSet<(String, Dirs)> = HashSet::new();
    let mut opened: HashSet<(String, Dirs)> = HashSet::new();
    let mut left = work_bound(cmd);
    let mut open: VecDeque<Pending> =
        VecDeque::from([(cmd.to_owned(), None, vec![cwd.to_owned()], 0)]);
    let mut shut: VecDeque<Pending> = VecDeque::new();
    let mut walk = |text: &str, start: &Dirs| starts(text, start, host);
    loop {
        let sealed = open.is_empty();
        let next = if sealed {
            shut.pop_front()
        } else {
            open.pop_front()
        };
        let Some((top, origin, place, depth)) = next else {
            break;
        };
        let mut push = |into_sealed: bool, item: Pending| {
            if into_sealed {
                shut.push_back(item);
            } else {
                open.push_back(item);
            }
        };
        if !opened.insert((top.clone(), place.clone())) {
            continue;
        }
        let found_texts = command_texts_in(&top, interpreters, place, &mut walk)?;
        let unfolded: i64 = found_texts.iter().map(|(t, _)| chars(t)).sum();
        if left < 0 || unfolded > work_bound(&top) {
            reading.overrun = true;
            break;
        }
        for (text, at) in found_texts {
            if !seen.insert((text.clone(), at.clone())) {
                continue;
            }
            left -= chars(&text);
            if listed.insert(text.clone()) {
                out.push((text.clone(), origin.clone(), sealed));
            }
            let (spans, ran) = walk_cwds(&text, &at, host)?;
            for (&(a, b), ran) in spans.iter().zip(&ran) {
                let stmt = sub(&text, a, b);
                let (tail, seals) = keyless_run_tail(stmt);
                if !tail.is_empty() {
                    let (tail, seals) = innermost_child(tail, seals);
                    push(sealed || seals, (tail, origin.clone(), ran.clone(), depth));
                }
                for body in alias_bodies(stmt) {
                    push(sealed, (body, origin.clone(), ran.clone(), depth));
                }
            }
            let piped_in = piped_programs_at(&text);
            let places: Starts<Dirs> = if piped_in.is_empty() {
                Vec::new()
            } else {
                spans.iter().map(|&(a, _)| a).zip(ran).collect()
            };
            for (offset, piped, seals) in piped_in {
                match piped {
                    Piped::Literal(program) => {
                        push(
                            sealed || seals,
                            (
                                program,
                                origin.clone(),
                                place_at(&places, &at, offset),
                                depth,
                            ),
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
                    push(sealed, (f.text, Some(f.origin), vec![f.cwd], depth + 1));
                }
            }
        }
    }
    Ok(out)
}
