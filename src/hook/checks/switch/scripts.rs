//! KL-SWITCH inside a script FILE the call runs (nbstr/keyless#117): the verb,
//! the pack's own uninstallers, and a known write — a redirect, or one of
//! [`WRITERS`] — onto a guard file or onto a settings file that holds keyless's
//! entries, spelled whole. Narrower than a typed command's rule, which refused
//! real project scripts. This is `hooks/keyless_hooks/checks/switch_scripts.py`.
//!
//! debt: left open in a script: a program in a language of its own that writes
//!       one of those files, a path this cannot resolve, a directory holding
//!       one, and a line handed to `sh -c`.
//!       Upgrade trigger: a transcript shows a script turning the pack off so.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::settings::{Context, file_reason};
use super::settings_messages::refusal;
use super::verb::statement_hit;
use super::{guard_target_sets, is_guard_path, shell_write_refusal};
use crate::hook::call::Call;
use crate::hook::checks::prefix;
use crate::hook::claude_settings::{Reason, explicit_paths, is_settings_path, receipt_deny_rules};
use crate::hook::config::Config;
use crate::hook::cwdwalk::cwds;
use crate::hook::filetexts::{Script, bind_names, run_scripts};
use crate::hook::pyos::{Host, Raised};
use crate::hook::scriptpaths::resolve;
use crate::hook::shell::text::sub;
use crate::hook::shell::{head_of, statement_spans, strip_heredocs};
use crate::hook::statement_writes::Statement;
use crate::hook::vaultscan::Use;
use crate::hook::verdict::Opinion;

/// `_NEEDLE`: what a script holding one of these acts must contain.
static NEEDLE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\bkeyless\b[^\n]*\b(?:disable|uninstall)\b|uninstall\.sh|--uninstall|hooks\.json|\.config/keyless|XDG_CONFIG_HOME|KEYLESS_(?:HOOKS_)?CONFIG|settings\.(?:local\.)?json",
    )
    .ok()
});

/// Every match of [`NEEDLE`] holds one of these, so a text holding none is
/// answered without building the pattern.
const NEEDLE_BYTES: &[&str] = &[
    "keyless",
    "uninstall",
    "hooks.json",
    "XDG_CONFIG_HOME",
    "KEYLESS_",
    "settings.",
];

fn needle(text: &str) -> bool {
    NEEDLE_BYTES.iter().any(|n| text.contains(n))
        && NEEDLE.as_ref().is_some_and(|re| re.is_match(text))
}

/// `_WRITERS`.
const WRITERS: &[&str] = &[
    "tee", "cp", "mv", "ln", "install", "sed", "rm", "unlink", "truncate", "dd", "rsync",
];

/// `script_hit`.
///
/// # Errors
///
/// Where reading the scripts or resolving a path raises.
pub(super) fn script_hit(
    call: &Call,
    cfg: &Config,
    interpreters: &[&str],
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    let mut judged: Option<(BTreeSet<String>, Context)> = None;
    let start = super::guardfile::start_of(&call.cwd, host)?;
    let first = start.first().map_or("", String::as_str);
    for script in run_scripts(call, cfg, &interpreters, &needle, first, Use::Last, host)? {
        if !needle(&script.text) {
            continue;
        }
        let (targets, context) = judged.get_or_insert_with(|| {
            let (mut guard, declared) = guard_target_sets(host);
            guard.extend(declared);
            let context = Context {
                explicit: explicit_paths(host),
                recorded: receipt_deny_rules(),
                names_switch: false,
            };
            (guard, context)
        });
        if let Some(hit) = judge(&script, interpreters, targets, context, host)? {
            return Ok(Some(located(hit, &script.path)));
        }
    }
    Ok(None)
}

/// The refusal, said to be in the script, with the script on its row.
fn located(hit: Opinion, path: &str) -> Opinion {
    match hit {
        Opinion::Deny {
            message,
            mut detail,
        } => {
            detail.insert("script".into(), Value::String(prefix(path, 160)));
            Opinion::Deny {
                message: format!("{message}\n\nIt is in the script {path}, which this call runs."),
                detail,
            }
        }
        other => other,
    }
}

fn judge(
    script: &Script,
    interpreters: &[&str],
    targets: &BTreeSet<String>,
    context: &Context,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    let text = strip_heredocs(&script.text);
    let bind = bind_names(&text);
    let spans = statement_spans(&text);
    let walk = cwds(&text, std::slice::from_ref(&script.cwd), host)?;
    for (&(a, b), at) in spans.iter().zip(walk) {
        let stmt = bind.apply(sub(&text, a, b));
        let head = head_of(&stmt);
        if super::verb::keyless_disable_hit(&stmt)
            || (stmt.contains("uninstall")
                && super::verb::uninstaller_hit(&stmt, &head, interpreters))
        {
            return Ok(statement_hit(&stmt, interpreters));
        }
        if !stmt.contains('>') && !WRITERS.contains(&head.as_str()) {
            continue;
        }
        let statement = Statement::new(&stmt, &head, None);
        if let Some(hit) = write_hit(&statement, &at, interpreters, targets, context, host)? {
            return Ok(Some(hit));
        }
    }
    Ok(None)
}

fn write_hit(
    stmt: &Statement,
    cwds: &[String],
    interpreters: &[&str],
    targets: &BTreeSet<String>,
    context: &Context,
    host: &Host,
) -> Result<Option<Opinion>, Raised> {
    let named = &stmt.redirected;
    let mut operands: Vec<(String, Option<usize>)> =
        named.iter().map(|t| (t.clone(), None)).collect();
    if WRITERS.contains(&stmt.head.as_str()) {
        operands.extend(stmt.operands(&interpreters));
    }
    for (cand, at) in &operands {
        for cwd in cwds {
            let Some(path) = resolve(cand, cwd, host)? else {
                continue;
            };
            let guard = is_guard_path(&path, cwd, targets, host)?;
            if !guard && !is_settings_path(&path, &context.explicit, host) {
                continue;
            }
            if !named.contains(cand) {
                let want = path.clone();
                let only = move |p: &str| p == want;
                if !stmt.writes(cand, *at, Some(&path), cwd, &only, host)? {
                    continue;
                }
            }
            if guard {
                return shell_write_refusal(&path, cwd, &stmt.head, host).map(Some);
            }
            if file_reason(&path, &[], context).is_some() {
                return Ok(Some(refusal(Reason::Holds, &stmt.head, true)));
            }
        }
    }
    Ok(None)
}
