//! Claude Code's hook wire format.
//!
//! In: the `PreToolUse` or `PostToolUse` payload, an object with
//! `hook_event_name`, `tool_name`, `tool_input`, `cwd`, `session_id`,
//! `permission_mode` and, after the call, `tool_response`.
//!
//! Out, per `docs/adr/0006-the-binary-is-the-only-artifact.md`:
//!
//! | Verdict | stdout |
//! | --- | --- |
//! | deny, `PreToolUse` | `{"hookSpecificOutput": {"hookEventName", "permissionDecision": "deny", "permissionDecisionReason"}}` |
//! | deny, `PostToolUse` | `{"decision": "block", "reason"}` |
//! | rewrite or advice | `{"hookSpecificOutput": {"hookEventName", "updatedInput"?, "additionalContext"?}}` |
//! | nothing to say | nothing |
//! | the guide, `SessionStart` | `{"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext"}}` |
//!
//! `updatedInput` is the whole tool input with the rewritten fields replaced,
//! and it carries no `permissionDecision`: Claude Code honours it without one,
//! so a rewrite grants nothing. Nothing this adapter writes is ever `allow`.

use serde::Serialize;
use serde_json::{Map, Value};

use super::{Adapter, Capabilities};
use crate::hook::call::{Call, ToolKind, string_field};
use crate::hook::event::Event;
use crate::hook::verdict::Verdict;

/// The event a session-start answer names.
const SESSION_START: &str = "SessionStart";

/// The Claude Code adapter, selected by `--agent claude-code`.
#[derive(Debug, Clone, Copy)]
pub struct ClaudeCode;

/// What each of Claude Code's tools does.
#[must_use]
pub fn kind_of(tool: &str) -> ToolKind {
    match tool {
        "Bash" => ToolKind::Shell,
        "Read" | "NotebookRead" => ToolKind::FileRead,
        "Grep" | "Glob" => ToolKind::Search,
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => ToolKind::FileWrite,
        _ => ToolKind::Other,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Specific<'a> {
    hook_event_name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission_decision: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission_decision_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_input: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_context: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Envelope<'a> {
    hook_specific_output: Specific<'a>,
}

#[derive(Serialize)]
struct Block<'a> {
    decision: &'static str,
    reason: &'a str,
}

impl Adapter for ClaudeCode {
    fn name(&self) -> &'static str {
        "claude-code"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { rewrite: true }
    }

    fn parse(&self, event: Event, stdin: &[u8]) -> Option<Call> {
        let Ok(Value::Object(data)) = serde_json::from_slice::<Value>(stdin) else {
            return None;
        };
        if string_field(&data, "hook_event_name") != event.name() {
            return None;
        }
        let input = match data.get("tool_input") {
            Some(Value::Object(input)) => input.clone(),
            _ => Map::new(),
        };
        let file_path = ["file_path", "notebook_path", "path"]
            .iter()
            .map(|key| string_field(&input, key))
            .find(|path| !path.is_empty())
            .unwrap_or_default();
        let tool = string_field(&data, "tool_name");
        Some(Call {
            event,
            kind: kind_of(&tool),
            tool,
            command: string_field(&input, "command"),
            content: string_field(&input, "content"),
            file_path,
            input,
            cwd: string_field(&data, "cwd"),
            session_id: string_field(&data, "session_id"),
            permission_mode: string_field(&data, "permission_mode"),
            response: data.get("tool_response").cloned().unwrap_or(Value::Null),
        })
    }

    fn render(&self, call: &Call, verdict: &Verdict) -> Option<Vec<u8>> {
        let event = call.event.name();
        let rendered = match verdict {
            Verdict::Deny { reason } => match call.event {
                Event::PreToolUse => serde_json::to_vec(&Envelope {
                    hook_specific_output: Specific {
                        hook_event_name: event,
                        permission_decision: Some("deny"),
                        permission_decision_reason: Some(reason),
                        updated_input: None,
                        additional_context: None,
                    },
                }),
                Event::PostToolUse => serde_json::to_vec(&Block {
                    decision: "block",
                    reason,
                }),
            },
            Verdict::Proceed { updated, context } => {
                if updated.is_empty() && context.is_empty() {
                    return None;
                }
                let updated_input = (!updated.is_empty()).then(|| {
                    let mut merged = call.input.clone();
                    merged.extend(updated.iter().map(|(k, v)| (k.clone(), v.clone())));
                    merged
                });
                serde_json::to_vec(&Envelope {
                    hook_specific_output: Specific {
                        hook_event_name: event,
                        permission_decision: None,
                        permission_decision_reason: None,
                        updated_input,
                        additional_context: (!context.is_empty()).then(|| context.join("\n\n")),
                    },
                })
            }
        };
        rendered.ok()
    }

    fn session_start(&self, guide: &str) -> Vec<u8> {
        serde_json::to_vec(&Envelope {
            hook_specific_output: Specific {
                hook_event_name: SESSION_START,
                permission_decision: None,
                permission_decision_reason: None,
                updated_input: None,
                additional_context: Some(guide.to_owned()),
            },
        })
        // Serialising strings into a struct of strings cannot fail; were it to,
        // plain stdout is the other form Claude Code adds to the session.
        .unwrap_or_else(|_| guide.as_bytes().to_vec())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::string_slice, clippy::indexing_slicing)]
#[path = "claude_code_tests.rs"]
mod tests;
