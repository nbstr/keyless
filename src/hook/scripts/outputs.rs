//! The files a statement writes without spelling their path as a word of its
//! own: inside a longer word (`dd of=F`, `curl -oF`, `--output=F`), by a
//! source's own name in a directory (`cp x.sh d/`, `install -t d x.sh`), and as
//! a compiler's NATIVE program (`cc -o F main.c`), which run by its path is no
//! script. This is `output_names.py`.
//!
//! debt: an output option is read by the names tools share, not tool by tool.
//!       A file named by a URL, an archive or a glob (`curl -O`, `tar x`,
//!       `cp *.sh d/`), one inside a copied directory, and one below a
//!       destination known only at run time (`cp x.sh "$d/"`) are not named
//!       here, so a script written that way and run in the same call is read as
//!       it was before it.
//!       Upgrade trigger: a replayed session or an adversarial row reaches a
//!       runner through one of those.

use std::collections::HashSet;

use super::operands::{bare_operator, opens_redirect};
use crate::hook::pyos::{self, Host, Raised};
use crate::hook::scriptpaths::{read, resolve};
use crate::hook::shell::text::sub;
use crate::hook::shell::{rest_after_head, unquote, words};

/// The programs that copy a file to a name the statement chooses.
pub const COPIERS: &[&str] = &["cp", "mv", "install", "rsync", "ln"];

/// Compilers whose `-o` output is a native program. CLOSED: a tool that can
/// write a script to its output, `tsc`, `esbuild`, `make`, is not one.
const COMPILERS: &[&str] = &[
    "cc", "gcc", "g++", "clang", "clang++", "rustc", "swiftc", "go",
];

const MAX_FOLDERS: usize = 2;
const BINARY_SNIFF: usize = 4096;

fn arguments(stmt: &str) -> Vec<&str> {
    let rest = rest_after_head(stmt);
    words(rest)
        .into_iter()
        .map(|(a, b)| sub(rest, a, b))
        .collect()
}

/// `_LONG`, `(?:of|--out(?:put)?(?:-[a-z]+)?)=(.+)\Z`, matched at the start.
fn long_output(tok: &str) -> Option<&str> {
    let after = if let Some(r) = tok.strip_prefix("of") {
        r
    } else {
        let r = tok.strip_prefix("--out")?;
        let r = r.strip_prefix("put").unwrap_or(r);
        match r.strip_prefix('-') {
            Some(letters) => {
                let n = letters.chars().take_while(char::is_ascii_lowercase).count();
                if n == 0 {
                    return None;
                }
                letters.get(n..)?
            }
            None => r,
        }
    };
    after.strip_prefix('=').filter(|v| !v.is_empty())
}

/// `attached_outputs`: the names a word may give an output file, `-oF` and
/// `--output=F`.
pub fn attached_outputs(tok: &str) -> Vec<String> {
    if let Some(value) = long_output(tok) {
        return vec![value.to_owned()];
    }
    // `_CLUSTER`, `-([A-Za-z]{1,8})`: each `o` in the cluster is tried, since
    // where the cluster ends and the name starts is not marked.
    let Some(rest) = tok.strip_prefix('-') else {
        return Vec::new();
    };
    let cluster: Vec<char> = rest
        .chars()
        .take(8)
        .take_while(char::is_ascii_alphabetic)
        .collect();
    let chars: Vec<char> = tok.chars().collect();
    cluster
        .iter()
        .enumerate()
        .filter(|&(k, c)| (*c == 'o' || *c == 'O') && chars.len() > k + 2)
        .map(|(k, _)| {
            let name: String = chars.iter().skip(k + 2).collect();
            name.trim_start_matches('=').to_owned()
        })
        .collect()
}

/// `_WRITES_TEXT`: an option that makes a compiler write TEXT to its output,
/// or takes options from a file that may say so.
fn writes_text(tok: &str) -> bool {
    if tok.starts_with('@') {
        return true;
    }
    let Some(s) = tok.strip_prefix('-') else {
        return false;
    };
    let word_after = |rest: &str| {
        rest.chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
    };
    let dashed = |name: &str| {
        let t = s.strip_prefix('-').unwrap_or(s);
        [s, t]
            .iter()
            .any(|v| v.strip_prefix(name).is_some_and(word_after))
    };
    matches!(s, "E" | "S" | "-preprocess" | "-assemble")
        || s.strip_prefix('M')
            .is_some_and(|r| r.chars().all(|c| c.is_alphanumeric() || c == '_'))
        || dashed("emit")
        || dashed("print")
        || s.starts_with("dump-")
}

/// `compiled_outputs`: the words of a compiler's statement that name the
/// native program it writes. `head` is `""` for a compiler that may be
/// something else.
pub fn compiled_outputs<'a>(stmt: &'a str, head: &str) -> HashSet<&'a str> {
    let mut out = HashSet::new();
    if !COMPILERS.contains(&head) {
        return out;
    }
    let toks = arguments(stmt);
    if (head == "go" && toks.first() != Some(&"build")) || toks.iter().any(|t| writes_text(t)) {
        return out;
    }
    let mut before = "";
    for tok in toks {
        if before == "-o" || (tok.starts_with("-o") && tok.chars().count() > 2) {
            out.insert(tok);
        }
        before = tok;
    }
    out
}

/// `re.match(r"-[A-Za-z]*t\Z", tok)`: a short-option cluster ending in `t`.
fn target_flag(tok: &str) -> bool {
    tok.strip_prefix('-')
        .and_then(|r| r.strip_suffix('t'))
        .is_some_and(|r| r.chars().all(|c| c.is_ascii_alphabetic()))
}

/// `copies`: `(source, a file a copy of it may make)` for a copy run in
/// directory `at`, or `None` when it names more destinations than two, which
/// the caller takes as a write of any file. Whether a destination is a
/// directory is not asked, because the call may be about to make it, so both
/// readings are given.
///
/// # Errors
///
/// Where resolving a path raises.
pub fn copies(
    stmt: &str,
    head: &str,
    at: &str,
    host: &Host,
) -> Result<Option<Vec<(String, String)>>, Raised> {
    let mut into: Vec<String> = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    let mut last: Option<usize> = None;
    let toks = arguments(stmt);
    let mut skip = false;
    for (k, &tok) in toks.iter().enumerate() {
        if skip {
            skip = false;
        } else if opens_redirect(tok) {
            skip = bare_operator(tok);
        } else if let Some(folder) = tok.strip_prefix("--target-directory=") {
            into.push(folder.to_owned());
        } else if head != "rsync" && (tok == "--target-directory" || target_flag(tok)) {
            into.extend(toks.get(k + 1).map(|t| (*t).to_owned()));
            skip = true;
        } else if tok.starts_with('-') && tok.chars().count() > 1 {
            last = Some(names.len());
        } else {
            names.push(tok);
        }
    }
    if into.is_empty() {
        if head == "ln" && names.len() == 1 {
            into.push(".".to_owned());
        } else if names.len() > 1 {
            into.extend(names.last().map(|n| (*n).to_owned()));
            if last == Some(names.len() - 1) && names.len() > 2 {
                into.extend(names.get(names.len() - 2).map(|n| (*n).to_owned()));
            }
        }
    }
    let mut distinct: Vec<&str> = Vec::new();
    for folder in &into {
        if !distinct.contains(&folder.as_str()) {
            distinct.push(folder);
        }
    }
    if distinct.len() > MAX_FOLDERS {
        return Ok(None);
    }
    let mut out = Vec::new();
    for folder in distinct {
        let folder = if folder == "." {
            Some(at.to_owned()).filter(|a| !a.is_empty())
        } else {
            resolve(folder, at, host)?
        };
        let Some(folder) = folder else { continue };
        for &name in &names {
            if into.iter().any(|i| i == name) {
                continue;
            }
            out.push((name.to_owned(), folder.clone()));
            let base = pyos::basename(unquote(name).trim_end_matches('/'));
            out.push((name.to_owned(), pyos::join(&folder, &[base])));
        }
    }
    Ok(Some(out))
}

/// `is_binary`: true when `path` is a file that is there now and is not text.
#[must_use]
pub fn is_binary(path: Option<&str>) -> bool {
    path.filter(|p| !p.is_empty())
        .and_then(|p| read(p, BINARY_SNIFF))
        .is_some_and(|raw| raw.contains(&0))
}
