//! One process, every check, one verdict.
//!
//! Every check registered for the call's event runs in the registry's order.
//! The first deny returns at once, above every check not yet run, so nothing
//! with a side effect runs on a call that is being refused. A check's tier
//! bounds what it may do, exactly as the Python engine's `evaluate` bounds it:
//!
//! | Opinion | `block` | `observe` | `rewrite` | `warn` |
//! | --- | --- | --- | --- | --- |
//! | deny | deny | recorded, added as context | advice | advice |
//! | rewrite | rewrite | recorded, added as context | rewrite | dropped |
//! | warn | advice | advice | advice | advice |
//!
//! Session-wide observe mode records every deny and rewrite the way an
//! `observe` check's are recorded. An agent that cannot rewrite gets a rewrite
//! as a deny carrying the rewrite's own message.
//!
//! Each check runs isolated (`crate::panics::isolate`): a check that panics,
//! or returns [`Raised`](super::pyos::Raised) where its Python original raised,
//! gives no opinion and leaves one `error` row naming it, and the checks after
//! it still run.

use serde_json::{Map, Value};

use super::adapter::Capabilities;
use super::call::Call;
use super::config::Config;
use super::decisions::{Mode, Row, Sink};
use super::registry::{Check, Tier};
use super::verdict::{Opinion, Verdict};

/// What the engine runs with besides the call and the rule lists.
pub struct Context<'a> {
    /// Session-wide record-only mode.
    pub observe: bool,
    pub capabilities: Capabilities,
    pub checks: &'a [Check],
    pub log: &'a dyn Sink,
}

fn fields_detail(fields: &Map<String, Value>, rewrite_refused: bool) -> Map<String, Value> {
    let mut names: Vec<&String> = fields.keys().collect();
    names.sort();
    let mut detail = Map::new();
    detail.insert(
        "fields".to_owned(),
        Value::Array(
            names
                .into_iter()
                .map(|n| Value::String(n.clone()))
                .collect(),
        ),
    );
    if rewrite_refused {
        detail.insert("unrewritable".to_owned(), Value::Bool(true));
    }
    detail
}

/// Run every check for `call`'s event and give the one verdict.
#[must_use]
pub fn evaluate(call: &Call, cfg: &Config, ctx: &Context<'_>) -> Verdict {
    crate::panics::test_panic_at("hook-engine");
    let mode = if ctx.observe {
        Mode::Observe
    } else {
        Mode::Enforce
    };
    let mut updated = Map::new();
    let mut context = Vec::new();

    for check in ctx.checks.iter().filter(|check| check.event == call.event) {
        let opinion = match crate::panics::isolate(|| (check.run)(call, cfg)) {
            Ok(Ok(Some(opinion))) => opinion,
            Ok(Ok(None)) => continue,
            Ok(Err(_)) | Err(_) => {
                ctx.log.record(&Row::error(check.id, mode));
                continue;
            }
        };
        if opinion.message().is_empty() {
            continue;
        }
        let recording = ctx.observe || check.tier == Tier::Observe;
        let row_mode = if recording { Mode::Observe } else { mode };

        match (opinion, check.tier) {
            (Opinion::Deny { message, detail }, Tier::Block | Tier::Observe) => {
                ctx.log
                    .record(&Row::about(check.id, "deny", row_mode, call, Some(detail)));
                if recording {
                    context.push(format!(
                        "[observe] {} would block this call.\n\n{message}",
                        check.id
                    ));
                    continue;
                }
                return Verdict::Deny { reason: message };
            }
            (Opinion::Rewrite { message, fields }, Tier::Block | Tier::Observe | Tier::Rewrite) => {
                if recording {
                    ctx.log.record(&Row::about(
                        check.id,
                        "rewrite",
                        row_mode,
                        call,
                        Some(fields_detail(&fields, false)),
                    ));
                    context.push(format!(
                        "[observe] {} would rewrite this call.\n\n{message}",
                        check.id
                    ));
                    continue;
                }
                if !ctx.capabilities.rewrite {
                    ctx.log.record(&Row::about(
                        check.id,
                        "deny",
                        mode,
                        call,
                        Some(fields_detail(&fields, true)),
                    ));
                    return Verdict::Deny { reason: message };
                }
                ctx.log.record(&Row::about(
                    check.id,
                    "rewrite",
                    mode,
                    call,
                    Some(fields_detail(&fields, false)),
                ));
                updated.extend(fields);
                context.push(message);
            }
            // A rewrite from a check licensed only to warn is a registry error,
            // and the Python engine drops it without a row. So does this one.
            (Opinion::Rewrite { .. }, Tier::Warn) => {}
            // A deny from a check not licensed to block is a registry error,
            // not a licence: it is degraded to advice.
            (Opinion::Deny { message, detail } | Opinion::Warn { message, detail }, _) => {
                ctx.log
                    .record(&Row::about(check.id, "warn", mode, call, Some(detail)));
                context.push(message);
            }
        }
    }

    Verdict::Proceed { updated, context }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "engine_tests.rs"]
mod tests;
