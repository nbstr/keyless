//! The rows under GUARDS for the engines: which one decides a call, whether
//! the Python engine was found and where it was looked for, and the shadow
//! counters the flip is measured by. What they read is
//! [`crate::hook::engines::status`], injected through [`super::HookEnv`].

use std::io::{self, Write};

use crate::cmd::setup::register::Row;
use crate::cmd::status::{Mark, Style};
use crate::hook::engines::status::EngineStatus;
use crate::hook::engines::{Configured, Mode, Plan};

use super::print_row;

/// The engine rows. Returns how many are problems.
pub(in crate::cmd::doctor) fn report_engines(
    status: &EngineStatus,
    style: Style,
    out: &mut dyn Write,
) -> io::Result<i32> {
    let mut problems = 0;
    for found in rows(status) {
        problems += print_row(&found, style, out)?;
    }
    Ok(problems)
}

/// What decides a call, said as a reader needs it.
fn deciding(plan: &Plan) -> String {
    match plan {
        Plan::Rust => "the Rust engine decides every call".to_owned(),
        Plan::Python(path) => format!("the Python engine at {} decides every call", path.display()),
        Plan::Shadow(path) => format!(
            "the Python engine at {} decides every call, and the Rust engine runs \
             beside it to be compared",
            path.display()
        ),
    }
}

/// The rows, as data.
pub(in crate::cmd::doctor) fn rows(status: &EngineStatus) -> Vec<Row> {
    let mut out = Vec::new();
    let config = status.config_path.display();
    let mode = status.mode.as_str();
    out.push(match &status.configured {
        Configured::Unrecognized(word) => Row {
            mark: Mark::Broken,
            subject: "engine",
            state: "broken",
            detail: format!(
                "`engine` is `{word}` in {config}, which names no engine, so the default \
                 `{mode}` stands: {}",
                deciding(&status.plan)
            ),
            action: Some("set it to `python`, `shadow` or `rust`, or remove it".to_owned()),
        },
        Configured::Set(_) => Row {
            mark: Mark::Proven,
            subject: "engine",
            state: "proven",
            detail: format!("`{mode}`, set in {config}: {}", deciding(&status.plan)),
            action: None,
        },
        Configured::Unset => Row {
            mark: Mark::Proven,
            subject: "engine",
            state: "proven",
            detail: format!(
                "`{mode}`, the default, since {config} names none: {}",
                deciding(&status.plan)
            ),
            action: None,
        },
    });

    let looked = status
        .python
        .looked
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let looked = if looked.is_empty() {
        "nowhere: neither KEYLESS_PACK_DIR nor the setup receipt names a directory".to_owned()
    } else {
        looked
    };
    out.push(match (&status.python.found, status.mode) {
        (Some(found), _) => Row {
            mark: Mark::Proven,
            subject: "python",
            state: "proven",
            detail: format!(
                "the Python engine is {}, found through {}",
                found.path.display(),
                found.source.as_str()
            ),
            action: None,
        },
        (None, Mode::Rust) => Row {
            mark: Mark::Off,
            subject: "python",
            state: "off",
            detail: format!("no Python engine, and `rust` needs none. Looked in: {looked}"),
            action: None,
        },
        (None, _) => Row {
            mark: Mark::NotSetUp,
            subject: "python",
            state: "absent",
            detail: format!(
                "WARNING: `{mode}` wants the Python engine and none was found, so the \
                 Rust engine decides every call instead. Looked in: {looked}"
            ),
            action: Some(
                "run `keyless setup` from a checkout, which records where the engine is, \
                 or set KEYLESS_PACK_DIR to the directory holding `hooks/`"
                    .to_owned(),
            ),
        },
    });

    match (&status.shadow, status.mode) {
        (Some(counts), _) => {
            let calls: u64 = counts.calls.values().sum();
            let disagreements: u64 = counts.disagreements.values().sum();
            let pre = counts.calls.get("PreToolUse").copied().unwrap_or(0);
            out.push(Row {
                mark: Mark::Unproven,
                subject: "shadow",
                state: "unproven",
                detail: format!(
                    "{calls} call(s) compared since {} ({pre} PreToolUse), the last at \
                     {}; {disagreements} disagreement(s), logged in {}",
                    counts.since,
                    counts.last,
                    status.shadow_log.display()
                ),
                action: None,
            });
        }
        (None, Mode::Shadow) => out.push(Row {
            mark: Mark::Unproven,
            subject: "shadow",
            state: "unproven",
            detail: format!(
                "no call compared yet; disagreements go to {}",
                status.shadow_log.display()
            ),
            action: None,
        }),
        (None, _) => {}
    }
    out
}

#[cfg(test)]
#[path = "engines_tests.rs"]
mod tests;
