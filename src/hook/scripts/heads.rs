//! Is a statement's program the tool its name says, and does that tool run
//! nothing? Two script rules read LESS because of what a program is: a word
//! after a substitution is an argument (`git diff $(git merge-base a b)
//! origin/main`), and a compiler's output is no script (`cc -o F main.c &&
//! ./F`). Each is right for the genuine tool only, so each asks here, and an
//! answer that is not certain is no. This is `genuine_heads.py`.
//!
//! The Python module reads the statement's head READINGS and refuses any
//! statement with more than one, or one behind a wrapper. The Rust grammar
//! reads one head per statement until the shell lane's head-reading port
//! (#177) lands, so the single reading here is the walk's head, and a wrapper
//! is the walk's last wrapper.
//!
//! debt: the name is trusted when an EARLIER call replaced it, in a shell that
//!       keeps its functions, or put another program in a system directory. So
//!       is one a sourced file replaced, when a nested string sources it.
//!       Upgrade trigger: a replayed session runs a script through a replaced
//!       tool.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use crate::hook::shell::text::{py_space, sub};
use crate::hook::shell::{rest_after_head, tokens, unquote, walk_head, words};

const SYSTEM: &[&str] = &[
    "/bin",
    "/usr/bin",
    "/usr/local/bin",
    "/usr/local/go/bin",
    "/opt/homebrew/bin",
    "/opt/homebrew/opt/llvm/bin",
];

const REDEFINERS: &[&str] = &["eval", "source", "."];

/// Tools that never run an operand. CLOSED: a program missing from here may.
const INERT: &[&str] = &[
    "cat",
    "ls",
    "wc",
    "head",
    "tail",
    "diff",
    "cmp",
    "comm",
    "grep",
    "egrep",
    "fgrep",
    "echo",
    "printf",
    "stat",
    "file",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "md5",
    "md5sum",
    "shasum",
    "sha1sum",
    "sha256sum",
    "nl",
    "du",
    "test",
    "[",
    "touch",
    "mkdir",
    "rmdir",
    "rm",
    "chmod",
];

/// Tools whose first word picks what they do, with the picks that run no
/// operand.
fn inert_verbs(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "git" => Some(&[
            "add",
            "branch",
            "cat-file",
            "cherry",
            "diff",
            "diff-tree",
            "log",
            "ls-files",
            "ls-tree",
            "merge-base",
            "range-diff",
            "rev-list",
            "rev-parse",
            "show",
            "status",
        ]),
        "gh" => Some(&["api", "issue", "pr", "release", "repo", "run"]),
        _ => None,
    }
}

/// `[\w+.-]`: a character of a name the text may define.
fn name_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '+' || c == '.' || c == '-'
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `_DEFINED`'s matches: `name()`, `name=` / `name+=`, `function name`, read
/// off the raw text, quotes and all, because a nested string defines names too.
fn defined_names(text: &str) -> HashSet<String> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let at = |k: usize| chars.get(k).map(|&(_, c)| c);
    let byte = |k: usize| chars.get(k).map_or(text.len(), |&(b, _)| b);
    let mut out = HashSet::new();
    let mut i = 0;
    while i < chars.len() {
        let before = if i == 0 { None } else { at(i - 1) };
        // First alternative: a name not glued to a name character before it.
        if before.is_none_or(|c| !name_char(c)) && at(i).is_some_and(name_char) {
            let mut j = i;
            while at(j).is_some_and(name_char) {
                j += 1;
            }
            let mut k = j;
            while at(k).is_some_and(py_space) {
                k += 1;
            }
            if at(k) == Some('(') {
                let mut m = k + 1;
                while at(m).is_some_and(py_space) {
                    m += 1;
                }
                if at(m) == Some(')') {
                    out.insert(sub(text, byte(i), byte(j)).to_owned());
                    i = m + 1;
                    continue;
                }
            }
            // `\+?=`: the run already holds a trailing `+`, so `=` follows it.
            if at(j) == Some('=') {
                out.insert(sub(text, byte(i), byte(j)).to_owned());
                i = j + 1;
                continue;
            }
        }
        // Second alternative: `\bfunction\s+NAME`.
        if before.is_none_or(|c| !word_char(c))
            && text
                .get(byte(i)..)
                .is_some_and(|r| r.starts_with("function"))
        {
            let mut k = i + "function".len();
            let spaced = at(k).is_some_and(py_space);
            while at(k).is_some_and(py_space) {
                k += 1;
            }
            let start = k;
            while at(k).is_some_and(name_char) {
                k += 1;
            }
            if spaced && k > start {
                out.insert(sub(text, byte(start), byte(k)).to_owned());
                i = k;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// `_LOOKUP_CHANGED`: the text assigns `PATH`, or runs `hash` or `enable`.
fn lookup_changed(text: &str) -> bool {
    let bounded = |at: usize, len: usize, check_before: &dyn Fn(&str) -> bool| {
        let before = text.get(..at).unwrap_or("");
        let after_ok = text
            .get(at + len..)
            .and_then(|r| r.chars().next())
            .is_none_or(|c| !word_char(c));
        after_ok && check_before(before)
    };
    let found = |word: &str, check_before: &dyn Fn(&str) -> bool| {
        text.match_indices(word)
            .any(|(at, w)| bounded(at, w.len(), check_before))
    };
    let path_ok = |before: &str| {
        let prev = before.chars().next_back();
        prev.is_none_or(|c| !(word_char(c) || c == '$')) && !before.ends_with("${")
    };
    let word_ok = |before: &str| before.chars().next_back().is_none_or(|c| !word_char(c));
    found("PATH", &path_ok) || found("hash", &word_ok) || found("enable", &word_ok)
}

thread_local! {
    /// `_definitions`, kept: every string and script of a call asks about the
    /// call's own text.
    static DEFINITIONS: RefCell<HashMap<String, (HashSet<String>, bool)>> = RefCell::new(HashMap::new());
}

fn replaced_in(source: &str, name: &str) -> bool {
    DEFINITIONS.with(|cache| {
        let mut cache = cache.borrow_mut();
        if !cache.contains_key(source) {
            if cache.len() >= 8 {
                cache.clear();
            }
            cache.insert(
                source.to_owned(),
                (defined_names(source), lookup_changed(source)),
            );
        }
        cache
            .get(source)
            .is_some_and(|(defined, changed)| *changed || defined.contains(name))
    })
}

/// `Heads`: the programs of one text, in a call whose whole text is `call`.
pub struct Heads<'a> {
    sources: [&'a str; 2],
    redefined: bool,
}

impl<'a> Heads<'a> {
    pub fn new<'h>(call: &'a str, text: &'a str, heads: impl Iterator<Item = &'h str>) -> Self {
        let mut redefined = false;
        for head in heads {
            redefined = redefined || REDEFINERS.contains(&head);
        }
        Heads {
            sources: [call, text],
            redefined,
        }
    }

    fn replaced(&self, name: &str) -> bool {
        self.sources.iter().any(|s| replaced_in(s, name)) || self.redefined
    }

    /// `genuine`: the name of the tool this statement runs, or `""` when it
    /// may be another.
    pub fn genuine(&self, stmt: &str) -> String {
        let walk = walk_head(stmt);
        let Some(head) = walk.head else {
            return String::new();
        };
        if walk.last_wrapper.is_some() {
            return String::new();
        }
        let Some(word) = words(stmt)
            .into_iter()
            .find(|&(_, b)| b == head.end)
            .map(|(a, b)| unquote(sub(stmt, a, b)))
        else {
            return String::new();
        };
        let (folder, name) = match word.rfind('/') {
            Some(at) => (Some(sub(word, 0, at)), sub(word, at + 1, word.len())),
            None => (None, word),
        };
        if folder.is_some_and(|f| !SYSTEM.contains(&f)) || self.replaced(name) {
            return String::new();
        }
        name.to_owned()
    }

    /// `inert`: true when this statement's program certainly runs none of its
    /// operands.
    pub fn inert(&self, stmt: &str) -> bool {
        let name = self.genuine(stmt);
        let Some(verbs) = inert_verbs(&name) else {
            return INERT.contains(&name.as_str());
        };
        let owned = tokens(rest_after_head(stmt));
        let mut toks: &[&str] = &owned;
        while name == "git" && toks.first() == Some(&"-C") {
            toks = toks.get(2..).unwrap_or_default();
        }
        toks.first().is_some_and(|t| verbs.contains(t))
    }
}
