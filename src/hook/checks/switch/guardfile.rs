//! KL-SWITCH from the shell: a statement that WRITES one of the pack's own
//! files — `hooks.json`, a `.keyless-hooks.json`, keyless's `config.json` — or
//! the directory they live in is refused; one that only names it is not. A
//! program that spells a file only in pieces and writes one, or writes
//! somewhere it does not spell at all, is refused too. This is
//! `hooks/keyless_hooks/checks/switch_guardfile.py`.

use std::collections::BTreeSet;

use serde_json::Value;

use super::messages::{Kind, message};
use super::{
    DIR_SAFE_HEADS, PROJECT_GUARD_BASENAME, Scan, collapse, deny, guard_targets, is_guard_path,
    shell_write_refusal,
};
use crate::hook::cwdwalk::{MOVERS, cwds};
use crate::hook::pyos::{Host, Raised, basename, dirname, isabs, normpath, realpath};
use crate::hook::secretpaths::resolve;
use crate::hook::statement_writes::{Statement, statements_of, views, writes_a_protected_file};
use crate::hook::verdict::Opinion;

/// The overrides that name a guard file outright.
const GUARD_ENV: &[&str] = &["KEYLESS_HOOKS_CONFIG", "KEYLESS_CONFIG"];

/// `start_of(payload)`: where the call starts.
pub(super) fn start_of(cwd: &str, host: &Host) -> Result<Vec<String>, Raised> {
    Ok(vec![if !cwd.is_empty() && isabs(cwd) {
        cwd.to_owned()
    } else {
        host.getcwd()?.to_owned()
    }])
}

struct Guards {
    targets: BTreeSet<String>,
    dirs: BTreeSet<String>,
}

impl Guards {
    /// `_protects`: one of the pack's own files, the project-layer file at any
    /// depth, or a directory they live in.
    fn protected(&self, path: &str, host: &Host) -> bool {
        let path = normpath(path);
        self.targets.contains(&path)
            || self.dirs.contains(&path)
            || self.targets.contains(&realpath(&path, host))
            || basename(&path) == PROJECT_GUARD_BASENAME
    }

    /// `_spells_guard`: does this program text spell a guard file in pieces?
    fn spelled_in(&self, text: &str) -> bool {
        let flat = collapse(text);
        if flat.contains(PROJECT_GUARD_BASENAME) || GUARD_ENV.iter().any(|n| flat.contains(n)) {
            return true;
        }
        self.targets.iter().any(|target| {
            let parent = dirname(target);
            flat.contains(basename(&parent))
                && (flat.contains(basename(target)) || flat.contains(basename(&dirname(&parent))))
        })
    }
}

/// `shell_write_hit`.
pub(super) fn shell_write_hit(scan: &Scan<'_>) -> Result<Option<Opinion>, Raised> {
    let host = scan.host;
    let targets = guard_targets(host);
    let dirs: BTreeSet<String> = targets.iter().map(|t| dirname(t)).collect();
    let mut needles: Vec<&str> = targets.iter().chain(&dirs).map(|p| basename(p)).collect();
    needles.push(PROJECT_GUARD_BASENAME);
    needles.extend(GUARD_ENV);
    if !needles.iter().any(|n| scan.flat.contains(n)) {
        return Ok(None);
    }
    let guards = Guards { targets, dirs };
    let start = start_of(&scan.call.cwd, host)?;
    for (text, raw) in views(scan.cmd, scan.base(), scan.interpreters) {
        let walk = cwds(&text, &start, host)?;
        for (stmt, at) in statements_of(&text, &raw).iter().zip(walk) {
            if MOVERS.contains(&stmt.head.as_str()) && stmt.redirected.is_empty() {
                continue;
            }
            for cwd in &at {
                if let Some(hit) = judge(stmt, cwd, scan, &guards)? {
                    return Ok(Some(hit));
                }
            }
        }
    }
    Ok(None)
}

fn judge(
    stmt: &Statement,
    cwd: &str,
    scan: &Scan<'_>,
    guards: &Guards,
) -> Result<Option<Opinion>, Raised> {
    let host = scan.host;
    let head = stmt.head.as_str();
    let protected = |p: &str| guards.protected(p, host);
    let mut judged = false;
    for (cand, start) in stmt.operands(&scan.interpreters) {
        if is_guard_path(&cand, cwd, &guards.targets, host)? {
            // What it resolves to; `""` for one this process cannot resolve.
            let path = resolve(&cand, cwd, host)?.filter(|p| !p.is_empty());
            judged = true;
            if stmt.writes(&cand, start, path.as_deref(), cwd, &protected, host)? {
                return shell_write_refusal(&cand, cwd, head, host).map(Some);
            }
            continue;
        }
        if DIR_SAFE_HEADS.contains(&head) {
            continue;
        }
        let Some(directory) = resolve(&cand, cwd, host)? else {
            continue;
        };
        if guards.dirs.contains(&directory) {
            judged = true;
            if stmt.writes(&cand, start, Some(&directory), cwd, &protected, host)? {
                return Ok(Some(deny(
                    message(Kind::ShellWrite),
                    vec![
                        ("head", Value::String(head.to_owned())),
                        ("dir", Value::Bool(true)),
                    ],
                )));
            }
        }
    }
    if let Some(program) = &stmt.program
        && !judged
        && guards.spelled_in(&format!("{}\n{}", stmt.text, program.spelled()))
        && writes_a_protected_file(program, cwd, &protected, host)?
    {
        return Ok(Some(deny(
            message(Kind::ShellWrite),
            vec![
                ("head", Value::String(head.to_owned())),
                ("spelled", Value::Bool(true)),
            ],
        )));
    }
    Ok(None)
}
