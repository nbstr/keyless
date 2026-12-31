//! Whether the call that runs a script also writes it.
//!
//! "Writes" is decided with the allowlist on the CLOSED side: a redirect onto
//! the path always counts, and so does any other statement naming the path
//! unless its head is one of [`NON_WRITERS`], a small closed set of programs
//! that only read, list or change modes, or [`crate::hook::statement_writes`]
//! reads the operator that would write and finds none (`sed -n`, a copier's
//! source, an interpreter whose program only reads). A writer nobody listed
//! fails toward refusing.

use super::SHELLS;
use super::operands::{raw_head, write_redirect};
use crate::hook::pyos::{Host, Raised};
use crate::hook::scriptpaths::resolve;
use std::collections::{HashMap, HashSet};

use super::heads::Heads;
use super::outputs::{COPIERS, attached_outputs, compiled_outputs, copies, is_binary};
use crate::hook::shell::languages::is_foreign;
use crate::hook::shell::text::sub;
use crate::hook::shell::words;
use crate::hook::statement_writes::{Statement, statements_of};

/// Programs that never write a file named as their operand, beside
/// [`SHELLS`]. CLOSED on purpose.
const NON_WRITERS: &[&str] = &[
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "wc",
    "ls",
    "stat",
    "file",
    "chmod",
    "chown",
    "chgrp",
    "test",
    "[",
    "[[",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "shellcheck",
    "md5",
    "md5sum",
    "shasum",
    "sha1sum",
    "sha256sum",
    "diff",
    "cmp",
    "bat",
    "echo",
    "printf",
    "realpath",
    "readlink",
    "dirname",
    "basename",
    "xxd",
    "od",
    "hexdump",
    "nl",
    "strings",
    "du",
    "source",
    ".",
    "cd",
    "pushd",
];

fn non_writer(head: &str) -> bool {
    NON_WRITERS.contains(&head) || SHELLS.contains(&head)
}

/// One statement of the text being read: its raw text, its head, and the
/// directories it may run in once every `cd` before it is followed.
pub(super) struct Stmt<'a> {
    pub text: &'a str,
    pub head: String,
    pub cwds: Vec<String>,
}

/// `_Writers`: which statements of one text may write which path, read once
/// and looked up by path. Comparing every statement with every run is
/// quadratic, and a call running several hundred scripts outlasted the hook's
/// timeout.
pub(super) struct Writers<'s, 'a> {
    text: &'s str,
    stmts: &'s [Stmt<'a>],
    spans: &'s [(usize, usize)],
    heads: &'s Heads<'s>,
    /// `{path: [(statement, word, its offset, or None for a redirect target)]}`.
    naming: Option<Naming>,
    /// The statements found to write each path asked about.
    found: HashMap<String, Vec<usize>>,
    /// The text's statements read for what they write, once a word needs it.
    judged: Option<Vec<Statement>>,
    /// The native programs the text compiles: run by path they are no script.
    native: HashSet<String>,
    /// Statements that may write any file, for all this can say.
    anything: Vec<usize>,
    /// Judging one word reads its whole statement, so past this many
    /// characters a word is taken as written, which refuses.
    left: i64,
}

/// `{path: [(statement, word, its offset, or None for a redirect target)]}`.
type Naming = HashMap<String, Vec<(usize, String, Option<usize>)>>;

/// `_JUDGED_FLOOR`.
const JUDGED_FLOOR: i64 = 1 << 20;

fn chars(text: &str) -> i64 {
    i64::try_from(text.chars().count()).unwrap_or(i64::MAX)
}

impl<'s, 'a> Writers<'s, 'a> {
    pub(super) fn new(
        text: &'s str,
        stmts: &'s [Stmt<'a>],
        spans: &'s [(usize, usize)],
        heads: &'s Heads<'s>,
    ) -> Self {
        Writers {
            text,
            stmts,
            spans,
            heads,
            naming: None,
            found: HashMap::new(),
            judged: None,
            native: HashSet::new(),
            anything: Vec::new(),
            left: JUDGED_FLOOR.saturating_add(chars(text).saturating_mul(8)),
        }
    }

    /// `write`: true when a statement other than the one at `run_idx`, and
    /// not another reading of the same words, may write `path`. A program the
    /// call compiles is no script when it is run `by_path`, and is one to a
    /// shell that is handed it.
    pub(super) fn write(
        &mut self,
        run_idx: usize,
        path: &str,
        by_path: bool,
        host: &Host,
    ) -> Result<bool, Raised> {
        if !self.found.contains_key(path) {
            let found = self.writing(path, host)?;
            self.found.insert(path.to_owned(), found);
        }
        if self.native.contains(path) && !by_path {
            return Ok(true);
        }
        let Some(&(run_start, run_end)) = self.spans.get(run_idx) else {
            return Ok(false);
        };
        let found = self.found.get(path).into_iter().flatten();
        // Not the run itself, nor another reading of the same words.
        Ok(found
            .chain(&self.anything)
            .filter_map(|&k| self.spans.get(k))
            .any(|&(a, b)| a >= run_end || run_start >= b))
    }

    /// `_writing`: the statements that may write `path`. A word with an
    /// offset is judged by the operator that would write it.
    fn writing(&mut self, path: &str, host: &Host) -> Result<Vec<usize>, Raised> {
        if self.naming.is_none() {
            self.naming = Some(self.names(host)?);
        }
        let entries = self
            .naming
            .as_ref()
            .and_then(|n| n.get(path))
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for (k, tok, start) in entries {
            let Some(stmt) = self.stmts.get(k) else {
                continue;
            };
            if start.is_some() && self.left > 0 {
                let cost = chars(stmt.text)
                    .saturating_mul(i64::try_from(stmt.cwds.len()).unwrap_or(i64::MAX));
                self.left = self.left.saturating_sub(cost);
                let text = self.text;
                let judged = self.judged.get_or_insert_with(|| statements_of(text, text));
                let Some(statement) = judged.get(k) else {
                    continue;
                };
                let only = |p: &str| p == path;
                let mut writes = false;
                for at in &stmt.cwds {
                    if statement.writes(&tok, start, Some(path), at, &only, host)? {
                        writes = true;
                        break;
                    }
                }
                if !writes {
                    continue;
                }
            }
            out.push(k);
        }
        Ok(out)
    }

    /// `_names`: `{path: [statement]}` for every word that could be a write of
    /// the path it names, the paths a compiler writes, and what each copy
    /// makes.
    fn names(&mut self, host: &Host) -> Result<Naming, Raised> {
        let mut starts: HashMap<usize, usize> = HashMap::new();
        for &(a, b) in self.spans {
            let e = starts.entry(b).or_insert(a);
            *e = (*e).max(a);
        }
        let mut out: Naming = HashMap::new();
        let mut copied: Vec<(usize, Option<String>, String)> = Vec::new();
        for (k, stmt) in self.stmts.iter().enumerate() {
            let raw = raw_head(stmt.text);
            let mut own: Vec<Option<String>> = Vec::new();
            for at in &stmt.cwds {
                own.push(resolve(raw, at, host)?);
            }
            // An interpreter that runs its own argv names what that command
            // names, and the command is judged as the statement it also is.
            let inner_reading = self
                .spans
                .get(k)
                .is_some_and(|&(a, b)| starts.get(&b).is_some_and(|&s| s > a));
            let reads = non_writer(&stmt.head) || (is_foreign(&stmt.head) && inner_reading);
            let compiler = if stmt.text.contains("-o") {
                self.heads.genuine(stmt.text)
            } else {
                String::new()
            };
            let compiled = compiled_outputs(stmt.text, &compiler);
            let copier = COPIERS.contains(&stmt.head.as_str());
            let spans = words(stmt.text);
            let toks: Vec<&str> = spans.iter().map(|&(a, b)| sub(stmt.text, a, b)).collect();
            for (j, (tok, &(tok_start, _))) in toks.iter().zip(&spans).enumerate() {
                if compiled.contains(tok) {
                    let name = tok.strip_prefix("-o").unwrap_or(tok);
                    for at in &stmt.cwds {
                        if let Some(p) = resolve(name, at, host)? {
                            self.native.insert(p);
                        }
                    }
                    continue;
                }
                let mut named: Vec<(String, Option<usize>)> = Vec::new();
                if let Some(target) = write_redirect(tok) {
                    let target = if target.is_empty() {
                        toks.get(j + 1).copied().unwrap_or("")
                    } else {
                        target
                    };
                    named.push((target.to_owned(), None));
                } else if reads || copier {
                    // A copy writes its destination, which `copies` names;
                    // what it copies FROM is read, or gone.
                    continue;
                } else {
                    named.push(((*tok).to_owned(), Some(tok_start)));
                    named.extend(attached_outputs(tok).into_iter().map(|n| (n, None)));
                }
                for (name, start) in named.iter().filter(|(n, _)| !n.is_empty()) {
                    let mut paths: Vec<String> = Vec::new();
                    for at in &stmt.cwds {
                        if let Some(p) = resolve(name, at, host)?
                            && !paths.contains(&p)
                        {
                            paths.push(p);
                        }
                    }
                    for path in paths {
                        // Running the same file again is a run, not a write.
                        if !own.contains(&Some(path.clone())) {
                            out.entry(path)
                                .or_default()
                                .push((k, (*tok).to_owned(), *start));
                        }
                    }
                }
            }
            if copier {
                for at in &stmt.cwds {
                    let Some(made) = copies(stmt.text, &stmt.head, at, host)? else {
                        self.anything.push(k);
                        break;
                    };
                    for (source, path) in made {
                        copied.push((k, resolve(&source, at, host)?, path));
                    }
                }
            }
        }
        let mut binary: HashMap<Option<String>, bool> = HashMap::new();
        for (k, source, made) in copied {
            // A copy of a program that is not text makes no script, unless the
            // call writes the source as well.
            let is_bin = *binary.entry(source.clone()).or_insert_with(|| {
                source.as_ref().is_some_and(|s| self.native.contains(s))
                    || is_binary(source.as_deref())
            });
            let written_source = source.as_ref().is_some_and(|s| out.contains_key(s));
            if Some(&made) != source.as_ref() && (written_source || !is_bin) {
                out.entry(made).or_default().push((k, String::new(), None));
            }
        }
        Ok(out)
    }
}
