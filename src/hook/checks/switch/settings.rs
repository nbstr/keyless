//! KL-SWITCH one file over: the Claude Code settings entries that register the
//! pack. A tool write is judged on the document it WOULD PRODUCE; a shell
//! write, whose content does not exist yet, is refused when the file already
//! holds something of keyless's or the command spells `disableAllHooks`.
//! Reading is never refused. This is
//! `hooks/keyless_hooks/checks/switch_settings.py`.

use std::collections::BTreeSet;

use super::guardfile::start_of;
use super::settings_messages::refusal;
use super::{DIR_SAFE_HEADS, Scan};
use crate::hook::call::Call;
use crate::hook::claude_settings::{
    Reason, SETTINGS_BASENAMES, explicit_paths, holds_keyless, is_settings_path, judge,
    looks_like_settings_path, names_switch, receipt_deny_rules,
};
use crate::hook::cwdwalk::{MOVERS, cwds};
use crate::hook::declarations::{read_bounded, written_content};
use crate::hook::pyos::{Host, Raised, basename, dirname, isdir, join, lexists};
use crate::hook::secretpaths::resolve;
use crate::hook::statement_writes::{
    Statement, spells_settings, statements_of, views, writes_a_protected_file,
};
use crate::hook::verdict::Opinion;

/// `tool_write_hit`.
pub(super) fn tool_write_hit(call: &Call, host: &Host) -> Result<Option<Opinion>, Raised> {
    let explicit = explicit_paths(host);
    let Some(target) = resolve(&call.file_path, &call.cwd, host)? else {
        if !looks_like_settings_path(&call.file_path) {
            return Ok(None);
        }
        return Ok(Some(refusal(Reason::Undetermined, &call.tool, false)));
    };
    if !is_settings_path(&target, &explicit, host) {
        return Ok(None);
    }
    Ok(tool_write_reason(call, &target).map(|r| refusal(r, &call.tool, false)))
}

fn tool_write_reason(call: &Call, target: &str) -> Option<Reason> {
    let before = if lexists(target) {
        let Some(text) = read_bounded(target) else {
            return Some(Reason::Undetermined);
        };
        text
    } else if call.tool == "Write" {
        String::new()
    } else {
        return Some(Reason::Undetermined);
    };
    let Some(after) = written_content(call, &before) else {
        return Some(Reason::Undetermined);
    };
    judge(&before, &after, &receipt_deny_rules())
}

/// `_Context`: what every statement of one call is judged against.
pub(super) struct Context {
    pub explicit: Vec<String>,
    pub recorded: BTreeSet<String>,
    pub names_switch: bool,
}

/// `shell_write_hit`.
pub(super) fn shell_write_hit(scan: &Scan<'_>) -> Result<Option<Opinion>, Raised> {
    let host = scan.host;
    let explicit = explicit_paths(host);
    let mut needles: Vec<String> = vec![".claude".to_owned()];
    needles.extend(SETTINGS_BASENAMES.iter().map(|n| (*n).to_owned()));
    needles.extend(explicit.iter().map(|p| basename(&dirname(p)).to_owned()));
    if !needles
        .iter()
        .any(|n| !n.is_empty() && scan.flat.contains(n.as_str()))
    {
        return Ok(None);
    }
    let context = Context {
        explicit,
        recorded: receipt_deny_rules(),
        names_switch: names_switch(scan.cmd),
    };
    let start = start_of(&scan.call.cwd, host)?;
    for (text, raw) in views(scan.cmd, scan.base(), scan.interpreters) {
        let walk = cwds(&text, &start, host)?;
        for (stmt, at) in statements_of(&text, &raw).iter().zip(walk) {
            if MOVERS.contains(&stmt.head.as_str()) && stmt.redirected.is_empty() {
                continue;
            }
            for cwd in &at {
                if let Some(hit) = judge_statement(stmt, cwd, scan, &context)? {
                    return Ok(Some(hit));
                }
            }
        }
    }
    Ok(None)
}

fn judge_statement(
    stmt: &Statement,
    cwd: &str,
    scan: &Scan<'_>,
    context: &Context,
) -> Result<Option<Opinion>, Raised> {
    let host = scan.host;
    let head = stmt.head.as_str();
    let protected = |p: &str| is_settings_path(p, &context.explicit, host);
    let operands = stmt.operands(&scan.interpreters);
    let mut resolved: Vec<(String, Option<String>)> = Vec::new();
    for (cand, _) in &operands {
        if !resolved.iter().any(|(c, _)| c == cand) {
            resolved.push((cand.clone(), resolve(cand, cwd, host)?));
        }
    }
    let mut judged = false;
    for (cand, start) in &operands {
        let path = resolved
            .iter()
            .find(|(c, _)| c == cand)
            .and_then(|(_, p)| p.clone());
        let Some(path) = path else {
            if looks_like_settings_path(cand)
                && stmt.writes(cand, *start, None, cwd, &protected, host)?
            {
                return Ok(Some(refusal(Reason::Undetermined, head, true)));
            }
            continue;
        };
        if is_settings_path(&path, &context.explicit, host) {
            judged = judged || lexists(&path);
            if !stmt.writes(cand, *start, Some(&path), cwd, &protected, host)? {
                continue;
            }
            let others: Vec<&str> = resolved.iter().filter_map(|(_, p)| p.as_deref()).collect();
            if let Some(reason) = file_reason(&path, &others, context) {
                return Ok(Some(refusal(reason, head, true)));
            }
            continue;
        }
        if !DIR_SAFE_HEADS.contains(&head) && isdir(&path) {
            let reason = directory_reason(&path, context);
            judged = judged || reason.is_some();
            if let Some(reason) = reason
                && stmt.writes(cand, *start, Some(&path), cwd, &protected, host)?
            {
                return Ok(Some(refusal(reason, head, true)));
            }
        }
    }
    if let Some(program) = &stmt.program
        && !judged
        && spells_settings(
            &format!("{}\n{}", stmt.text, program.spelled()),
            &context.explicit,
        )
        && writes_a_protected_file(program, cwd, &protected, host)?
    {
        return Ok(Some(refusal(Reason::Undetermined, head, true)));
    }
    Ok(None)
}

/// `_file_reason`: why a shell write to this settings file is refused, or
/// `None`. `others` are the paths the statement's other operands resolve to.
pub(super) fn file_reason(path: &str, others: &[&str], context: &Context) -> Option<Reason> {
    let before = if lexists(path) {
        let Some(text) = read_bounded(path) else {
            return Some(Reason::Undetermined);
        };
        text
    } else {
        String::new()
    };
    if holds_keyless(&before, &context.recorded) {
        return Some(Reason::Holds);
    }
    if context.names_switch {
        return Some(Reason::SwitchOff);
    }
    let copied_from = others.iter().filter(|o| !o.is_empty() && **o != path);
    for other in copied_from {
        if read_bounded(other).is_some_and(|t| !t.is_empty() && names_switch(&t)) {
            return Some(Reason::SwitchOff);
        }
    }
    None
}

/// `_directory_reason`: a recursive delete, a move or a copy into a directory
/// reaches every settings file inside it.
fn directory_reason(directory: &str, context: &Context) -> Option<Reason> {
    for parent in [directory.to_owned(), join(directory, &[".claude"])] {
        for name in SETTINGS_BASENAMES {
            let path = join(&parent, &[name]);
            if !lexists(&path) {
                continue;
            }
            match read_bounded(&path) {
                None => return Some(Reason::Directory),
                Some(text) if holds_keyless(&text, &context.recorded) => {
                    return Some(Reason::Directory);
                }
                Some(_) => {}
            }
        }
    }
    None
}
