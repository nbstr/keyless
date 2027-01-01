//! The disagreement row: what [`super::compare`] found, with no value from the
//! payload or either answer in it.

use serde_json::{Map, Value, json};

use super::compare::{Answer, Side, check_ids, short_digest};

fn prefix(text: &str, chars: usize) -> String {
    text.chars().take(chars).collect()
}

fn type_of(value: &Value) -> (&'static str, usize) {
    match value {
        Value::Null => ("null", 0),
        Value::Bool(_) => ("bool", 0),
        Value::Number(_) => ("number", 0),
        Value::String(s) => ("string", s.chars().count()),
        Value::Array(a) => ("array", a.len()),
        Value::Object(o) => ("object", o.len()),
    }
}

/// At most this many tool-input keys are described.
const SHAPE_KEYS: usize = 16;

/// The payload's digest and shape: never a value.
#[must_use]
pub fn payload_shape(stdin: &[u8]) -> Value {
    let parsed: Option<Map<String, Value>> = match serde_json::from_slice(stdin) {
        Ok(Value::Object(object)) => Some(object),
        _ => None,
    };
    let input = parsed
        .as_ref()
        .and_then(|p| p.get("tool_input"))
        .and_then(Value::as_object);
    let shape: Vec<Value> = input
        .map(|input| {
            input
                .iter()
                .take(SHAPE_KEYS)
                .map(|(key, value)| {
                    let (kind, len) = type_of(value);
                    json!({"key": prefix(key, 40), "type": kind, "len": len})
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "sha256_16": short_digest(stdin),
        "bytes": stdin.len(),
        "parsed": parsed.is_some(),
        "input": shape,
    })
}

fn side_json(side: &Side) -> Value {
    let answer = Answer::of(&side.stdout);
    json!({
        "exit": side.exit.as_str(),
        "decision": answer.decision(),
        "digest": answer.digest(),
        "checks": check_ids(&side.stdout),
        "elapsed_ms": side.elapsed_ms,
    })
}

/// What the row says about the call, from the payload.
#[derive(Debug, Clone, Default)]
pub struct About {
    pub event: String,
    pub tool: String,
    pub session: String,
    pub cwd: String,
}

impl About {
    /// The fields of `stdin` the decision log keeps, cut as it cuts them.
    #[must_use]
    pub fn of(event: &str, stdin: &[u8]) -> Self {
        let parsed: Value = serde_json::from_slice(stdin).unwrap_or(Value::Null);
        let text = |key: &str, chars: usize| {
            prefix(parsed.get(key).and_then(Value::as_str).unwrap_or(""), chars)
        };
        About {
            event: event.to_owned(),
            tool: text("tool_name", 40),
            session: text("session_id", 64),
            cwd: text("cwd", 200),
        }
    }
}

/// The largest row appended whole: one write that cannot interleave with
/// another session's.
const ROW_MAX: usize = crate::hook::decisions::PIPE_BUF;

/// Replace the value at `pointer`, which the row always has.
fn set(value: &mut Value, pointer: &str, to: Value) {
    if let Some(at) = value.pointer_mut(pointer) {
        *at = to;
    }
}

/// The disagreement row, one JSON line with its newline, at most [`ROW_MAX`]
/// bytes. A row that would be longer, which only escaped control characters in
/// the payload's keys or working directory can make, drops the payload's shape
/// first and then the check ids and working directory, and says so.
#[must_use]
pub fn row(about: &About, stdin: &[u8], python: &Side, rust: &Side, facets: &[&str]) -> Vec<u8> {
    let mut value = json!({
        "ts": crate::time::rfc3339_utc_seconds(crate::time::now_unix_millis()),
        "event": about.event,
        "tool": about.tool,
        "session": about.session,
        "cwd": about.cwd,
        "facets": facets,
        "payload": payload_shape(stdin),
        "python": side_json(python),
        "rust": side_json(rust),
    });
    let mut line = value.to_string();
    if line.len() >= ROW_MAX {
        set(&mut value, "/payload/input", Value::Array(Vec::new()));
        if let Some(object) = value.as_object_mut() {
            object.insert("truncated".to_owned(), Value::Bool(true));
        }
        line = value.to_string();
    }
    if line.len() >= ROW_MAX {
        set(&mut value, "/cwd", Value::String(String::new()));
        for side in ["/python/checks", "/rust/checks"] {
            set(&mut value, side, Value::Array(Vec::new()));
        }
        line = value.to_string();
    }
    line.push('\n');
    line.into_bytes()
}
