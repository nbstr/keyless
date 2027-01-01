//! Which statements of a shell text put what they READ on the transcript.
//!
//! A typed command and a script are judged by one standard, does a credential
//! reach the transcript, and a script needs the question asked of each
//! statement, because most of a script's reads go somewhere else:
//!
//! ```text
//! source .env                          loaded into the process
//! TOKEN=$(grep '^TOKEN=' .env)         captured in a variable
//! grep -q '^TOKEN=' .env               an exit code
//! env > "$out"                         a file
//! cat .env | docker login -u x …       another program's stdin
//! cat .env                             the transcript
//! ```
//!
//! [`printed_texts`] returns the text with every statement of the other kinds
//! blanked, so a caller scans it as it scans a command and sees only what
//! prints. A statement prints when its output is not redirected, every later
//! stage of its pipeline passes its input through, no enclosing block is
//! redirected or piped away, and it runs at all: a function's body prints only
//! where the function is called by a statement that prints ([`blocks`]).
//! `echo "$(cat .env)"` prints what the substitution read, so the bodies inside
//! a printing `echo` are texts of their own, and so is the code a printing
//! `bash -c` runs.
//!
//! Silence is the answer wherever this cannot tell, because an ordinary script
//! that loads a dotenv file runs all day and a refusal of it costs every one of
//! those. This is `hooks/keyless_hooks/printed.py`.
//!
//! debt: what stays open is output this does not follow: a loop reading the
//!       file (`while read … done < .env`), a variable captured and echoed
//!       later, a command traced by `set -x`, a here-document body holding a
//!       substitution, a reader in a language of its own (`python3 dump.py`),
//!       and a pipeline stage missing from [`PASSES`].
//!       Upgrade trigger: a transcript shows a credential one of those printed.

mod blocks;
mod redirects;
mod scan;
mod views;

use super::cwdwalk::{Dirs, MOVERS, Walk};
use super::localtexts::{Kind, Text, feeds_a_shell};
use super::pyos::{Host, Raised};
use super::shell::text::{py_space, py_strip, sub};
use super::shell::{
    Heredoc, LOCAL_SHELLS, delegated_heads, head_of, heredocs, local_shell_payloads, stripped,
    tokens, wrapper_command_strings,
};
use blocks::{blocks, called};
use redirects::{drops_values, quiet, redirected};
use views::{opaque, outermost, whole_redirects, without_heredocs};

/// Programs that write their input's content to their output. A pipeline
/// stage missing from here ends the trail: `docker login --password-stdin`
/// reads the value and prints none of it.
pub const PASSES: &[&str] = &[
    "cat", "less", "more", "head", "tail", "bat", "grep", "egrep", "fgrep", "rg", "sed", "awk",
    "gawk", "sort", "uniq", "cut", "tr", "tee", "nl", "tac", "rev", "fold", "column", "paste",
    "strings", "xxd", "od", "hexdump", "base64", "jq", "yq",
];

/// Readers that take their files as operands and are no pipeline filter.
const READERS_BEYOND: &[&str] = &["diff", "comm", "zcat"];

const ECHOES: &[&str] = &["echo", "printf", "print"];

/// How many levels of printed text are followed.
const DEPTH: usize = 3;

/// `printed_texts`: `text` with every statement that prints nothing blanked,
/// then each text whose output a printing statement prints. Directory moves
/// stay, so a walk over a view finds the directories the original had.
///
/// # Errors
///
/// Where walking a text's directories raises.
pub fn printed_texts(text: &str, cwds: &Dirs, host: &Host) -> Result<Vec<Text>, Raised> {
    printed_at(text, cwds, 0, host)
}

fn printed_at(text: &str, cwds: &Dirs, depth: usize, host: &Host) -> Result<Vec<Text>, Raised> {
    let (base, bodies) = opaque(&whole_redirects(&without_heredocs(text)));
    let walk = Walk::new(&base, cwds, host)?;
    let spans = outermost(&walk.spans);
    let prints = printing(&base, &spans);
    let mut view = base.clone().into_bytes();
    let mut out = Vec::new();
    let mut docs: Option<Vec<Heredoc>> = None;
    for (&(a, b), &shown) in spans.iter().zip(&prints) {
        let head = head_of(sub(&base, a, b));
        if !shown {
            if !MOVERS.contains(&head.as_str()) {
                blank(&mut view, a, b);
            }
            continue;
        }
        if depth >= DEPTH {
            continue;
        }
        // `find . -exec sh -c '…' \;` prints what the command it runs prints.
        let mut heads = delegated_heads(sub(&base, a, b));
        heads.push(head);
        if heads.iter().any(|h| ECHOES.contains(&h.as_str())) {
            let from = bisect_left(&bodies, (a, 0));
            let to = bisect_left(&bodies, (b, 0));
            for &(start, end) in bodies.get(from..to).unwrap_or_default() {
                out.extend(printed_at(
                    sub(text, start, end),
                    walk.at(a),
                    depth + 1,
                    host,
                )?);
            }
        }
        let shell = heads.iter().any(|h| LOCAL_SHELLS.contains(&h.as_str()));
        if shell || !wrapper_command_strings(sub(&base, a, b)).is_empty() {
            // `script -qc '…'`, `su -c '…'`: a wrapper's string prints as a
            // shell's payload does.
            for payload in local_shell_payloads(sub(&base, a, b), 1) {
                let texts = printed_at(&payload, walk.at(a), depth + 1, host)?;
                out.extend(relabel(Kind::ShellCode, texts));
            }
        }
        if shell {
            let docs = docs.get_or_insert_with(|| heredocs(text));
            for doc in docs.iter() {
                let Some(&(first, _)) = doc.spans.first() else {
                    continue;
                };
                if opens_on_line(text, first, a) && feeds_a_shell(doc) {
                    let texts = printed_at(&doc.body, walk.at(a), depth + 1, host)?;
                    out.extend(relabel(Kind::Fed, texts));
                }
            }
        }
    }
    let kind = (depth > 0).then_some(Kind::Substitution);
    let view = String::from_utf8(view)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    let mut all = vec![Text {
        kind,
        text: view,
        cwds: cwds.clone(),
    }];
    all.extend(out);
    Ok(all)
}

/// `text.rfind("\n", 0, first - 1) < a < first`: the statement at `a` stands on
/// the line that opens the here-document whose body starts at `first`.
fn opens_on_line(text: &str, first: usize, a: usize) -> bool {
    if a >= first {
        return false;
    }
    // Python's slice end `first - 1`; a body never starts at 0.
    let end = first.saturating_sub(1);
    match sub(text, 0, end).rfind('\n') {
        Some(newline) => newline < a,
        None => true,
    }
}

/// Python's `bisect_left` on a list of pairs.
fn bisect_left(list: &[(usize, usize)], key: (usize, usize)) -> usize {
    let (mut lo, mut hi) = (0, list.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if list.get(mid).is_some_and(|&item| item < key) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Every byte of `view[a..b]` a space, but for a newline.
fn blank(view: &mut [u8], a: usize, b: usize) {
    for byte in view.iter_mut().take(b).skip(a) {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}

/// `_as`: the first text of `texts` relabelled.
fn relabel(kind: Kind, mut texts: Vec<Text>) -> Vec<Text> {
    if let Some(first) = texts.first_mut() {
        first.kind = Some(kind);
    }
    texts
}

/// `prints_operands`: does this statement's program write the CONTENT of a
/// file it names? An in-place edit, a quiet grep and a stage that keeps only
/// names do not.
#[must_use]
pub fn prints_operands(stmt: &str, head: &str) -> bool {
    let reader = PASSES.contains(&head) || READERS_BEYOND.contains(&head);
    if !reader || head == "tee" || quiet(stmt, head) {
        return false;
    }
    if head == "sed"
        && tokens(stmt)
            .iter()
            .any(|t| t.starts_with("-i") || t.starts_with("--in-place"))
    {
        return false;
    }
    !drops_values(stmt, head)
}

/// `_printing`: for each statement, does its output reach the transcript?
fn printing(base: &str, spans: &[(usize, usize)]) -> Vec<bool> {
    let view = stripped(base);
    let (away_blocks, functions) = blocks(&view);
    let mut own = Vec::with_capacity(spans.len());
    let mut muted = false;
    for &(a, b) in spans {
        let stmt = sub(base, a, b);
        let away = redirected(stmt);
        if away
            && stmt.split(py_space).find(|w| !w.is_empty()) == Some("exec")
            && head_of(stmt).is_empty()
        {
            // `exec > log` sends everything after it to the file.
            muted = true;
        }
        own.push(!away && !muted);
    }
    // Right to left, so each statement asks only the stage after it.
    let mut out = own.clone();
    let mut onward = true;
    for k in (0..spans.len()).rev() {
        if !piped(&view, spans, k) {
            onward = true;
        }
        let shown = own.get(k).copied().unwrap_or(false) && onward;
        if let Some(slot) = out.get_mut(k) {
            *slot = shown;
        }
        if k > 0
            && let Some(&(a, b)) = spans.get(k)
        {
            let stage = sub(base, a, b);
            let head = head_of(stage);
            onward = shown
                && PASSES.contains(&head.as_str())
                && !quiet(stage, &head)
                && !drops_values(stage, &head);
        }
    }
    let starts: Vec<usize> = spans.iter().map(|&(a, _)| a).collect();
    let mut silenced = vec![0i64; spans.len() + 1];
    for &(a, b) in &away_blocks {
        if let Some(s) = silenced.get_mut(starts.partition_point(|&s| s < a)) {
            *s += 1;
        }
        if let Some(s) = silenced.get_mut(starts.partition_point(|&s| s < b)) {
            *s -= 1;
        }
    }
    let mut inside = 0i64;
    for (k, slot) in out.iter_mut().enumerate() {
        inside += silenced.get(k).copied().unwrap_or(0);
        *slot = *slot && inside == 0;
    }
    called(base, spans, out, functions)
}

/// `_piped`: is the statement at `k` piped into the next?
fn piped(view: &str, spans: &[(usize, usize)], k: usize) -> bool {
    let (Some(&(_, end)), Some(&(next, _))) = (spans.get(k), spans.get(k + 1)) else {
        return false;
    };
    let sep = if end <= next {
        sub(view, end, next)
    } else {
        ""
    };
    let sep = py_strip(sep);
    sep.starts_with('|') && !sep.starts_with("||")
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
