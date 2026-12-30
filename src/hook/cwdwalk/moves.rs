//! One shell's directories, and what a `cd`, `pushd` or `popd` does to them.

use super::{Dirs, MAX_DIRS};
use crate::hook::pyos::{self, Host, Raised};
use crate::hook::scriptpaths::{home, resolve};
use crate::hook::shell::text::sub;
use crate::hook::shell::{rest_after_head, unquote, words};

fn chars(text: &str) -> usize {
    text.chars().count()
}

/// `_PATH_MAX`: no file is opened by a path longer than this, here or by a
/// guard, so a directory past it can hold nothing a check must judge.
fn path_max() -> usize {
    nix::unistd::pathconf("/", nix::unistd::PathconfVar::PATH_MAX)
        .ok()
        .flatten()
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(4096)
}

/// One shell's directories, the ones before them, its `pushd` stack, where
/// the disk says it stands, and where a failed `cd X &&` would have left it.
#[derive(Clone)]
pub(super) struct Shell {
    pub(super) here: Dirs,
    pub(super) now: String,
    pub(super) before: Option<(Dirs, String)>,
    pub(super) stack: Vec<(Dirs, String)>,
    pub(super) missed: Dirs,
}

/// `_operands`: a mover's directory arguments; `pushd +N` is `$`, a stack
/// position this cannot name.
fn operands(stmt: &str) -> Vec<String> {
    let rest = rest_after_head(stmt);
    let mut out = Vec::new();
    for (a, b) in words(rest) {
        let tok = sub(rest, a, b);
        let flagged = ["-", "+", ">", "<", "2>", "&>"]
            .iter()
            .any(|p| tok.starts_with(p));
        if tok == "-" || !flagged {
            out.push(unquote(tok).to_owned());
        } else if tok.starts_with('+') {
            out.push("$".to_owned());
        }
    }
    out
}

pub(super) fn moved(
    shell: &Shell,
    stmt: &str,
    head: &str,
    only_if_it_worked: bool,
    host: &Host,
) -> Result<Shell, Raised> {
    let args = operands(stmt);
    let mut stack = shell.stack.clone();
    // Going home, or back to a directory already stood in, does not fail.
    let mut certain = true;
    let (targets, now) = if head == "popd" {
        if !args.is_empty() {
            return Ok(shell.clone());
        }
        let Some(top) = stack.pop() else {
            return Ok(shell.clone());
        };
        top
    } else if args.is_empty() {
        if head == "pushd" {
            return Ok(shell.clone());
        }
        let h = home(host)?;
        (vec![h.clone()], h)
    } else if args.first().is_some_and(|a| a == "-") {
        let Some(before) = shell.before.clone() else {
            return Ok(shell.clone());
        };
        before
    } else {
        certain = false;
        let first = args.first().map_or("", String::as_str);
        let limit = path_max();
        let mut targets = Vec::new();
        for cwd in &shell.here {
            if let Some(t) = resolve(first, cwd, host)?
                && chars(&t) <= limit
            {
                targets.push(t);
            }
        }
        if targets.is_empty() {
            return Ok(shell.clone());
        }
        let now = match resolve(first, &shell.now, host)? {
            Some(n) if chars(&n) <= limit && (only_if_it_worked || pyos::isdir(&n)) => n,
            _ => shell.now.clone(),
        };
        (targets, now)
    };
    if head == "pushd" {
        stack.push((shell.here.clone(), shell.now.clone()));
    }
    let mut missed = shell.missed.clone();
    let here = if certain {
        bounded(&targets, &now, &[])
    } else if only_if_it_worked {
        missed = bounded(&shell.here, &shell.now, &missed);
        bounded(&targets, &now, &[])
    } else {
        bounded(&targets, &now, &shell.here)
    };
    Ok(Shell {
        here,
        now,
        before: Some((shell.here.clone(), shell.now.clone())),
        stack,
        missed,
    })
}

/// `_bounded`: `dirs` then `others` without repeats, at most [`MAX_DIRS`] of
/// them: the first, the last and `now` are kept whatever the length.
pub(super) fn bounded(dirs: &[String], now: &str, others: &[String]) -> Dirs {
    let mut out: Dirs = Vec::new();
    for d in dirs.iter().chain(others) {
        if !out.contains(d) {
            out.push(d.clone());
        }
    }
    if out.len() <= MAX_DIRS {
        if !out.iter().any(|d| d == now) {
            out.insert(out.len().min(1), now.to_owned());
        }
        return out;
    }
    let mut kept: Dirs = Vec::new();
    kept.extend(out.first().cloned());
    kept.extend(out.get(1..MAX_DIRS - 2).unwrap_or_default().iter().cloned());
    kept.push(now.to_owned());
    kept.extend(out.last().cloned());
    let mut dedup: Dirs = Vec::new();
    for d in kept {
        if !dedup.contains(&d) {
            dedup.push(d);
        }
    }
    dedup
}
