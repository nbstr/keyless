//! Whether the two engines gave the same answer, and the row that says how
//! they did not.
//!
//! Three facets are compared, as the parity harness compares them:
//!
//! - `exit`: how each engine ended, as a class: `ok`, `failed` (the Python
//!   engine exited non-zero or died; the Rust engine panicked outside a check)
//!   or `deadline`;
//! - `stdout`: the answer each would have put on stdout, parsed as JSON, with
//!   every string byte-equal; whitespace between tokens is not compared;
//! - `views`: the bytes of every names-only view the Rust engine would have
//!   written, against the file the Python engine wrote at the same path.
//!
//! The row carries no value from the payload or either answer: the event, the
//! tool, session and working directory cut as the decision log cuts them, a
//! digest of the payload and its shape (each tool-input key with its JSON type
//! and length), and for each engine its exit class, its decision, a digest of
//! its answer and the check ids its answer names.

use serde_json::Value;

use crate::audit::sha256;

/// How an engine ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Ok,
    Failed,
    Deadline,
}

impl Exit {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Exit::Ok => "ok",
            Exit::Failed => "failed",
            Exit::Deadline => "deadline",
        }
    }
}

/// One engine's side of a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    pub exit: Exit,
    /// What it would have put on stdout; empty for no opinion.
    pub stdout: Vec<u8>,
    /// Milliseconds from the start of the shadow run to its answer.
    pub elapsed_ms: u64,
}

/// An answer as compared: nothing, JSON, or bytes that are not JSON.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Nothing,
    Json(Value),
    Raw(Vec<u8>),
}

impl Answer {
    #[must_use]
    pub fn of(stdout: &[u8]) -> Self {
        if stdout.iter().all(u8::is_ascii_whitespace) {
            return Answer::Nothing;
        }
        serde_json::from_slice(stdout).map_or_else(|_| Answer::Raw(stdout.to_vec()), Answer::Json)
    }

    /// `deny`, `rewrite`, `warn`, `none`, `other` or `unparsed`.
    #[must_use]
    pub fn decision(&self) -> &'static str {
        let Answer::Json(value) = self else {
            return match self {
                Answer::Nothing => "none",
                _ => "unparsed",
            };
        };
        let hso = value.get("hookSpecificOutput");
        let field = |name: &str| hso.and_then(|h| h.get(name));
        if field("permissionDecision").and_then(Value::as_str) == Some("deny")
            || value.get("decision").and_then(Value::as_str) == Some("block")
        {
            "deny"
        } else if field("updatedInput").is_some() {
            "rewrite"
        } else if field("additionalContext").is_some() {
            "warn"
        } else {
            "other"
        }
    }

    /// The first 16 hex digits of the SHA-256 of the canonical answer.
    #[must_use]
    pub fn digest(&self) -> String {
        match self {
            Answer::Nothing => String::new(),
            Answer::Json(value) => short_digest(value.to_string().as_bytes()),
            Answer::Raw(bytes) => short_digest(bytes),
        }
    }
}

/// The first 16 hex digits of `bytes`' SHA-256.
#[must_use]
pub fn short_digest(bytes: &[u8]) -> String {
    sha256::digest(bytes)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The check ids an answer is described by: at most [`IDS_MAX`], each at most
/// [`ID_MAX`] bytes, so a row stays bounded whatever the answer says.
pub const IDS_MAX: usize = 16;
pub const ID_MAX: usize = 40;

/// Every check id (`KL-` and capitals, digits and dashes) `text` names, sorted,
/// once each, the first [`IDS_MAX`] of them. An id is not a value, so it is
/// safe to keep.
#[must_use]
pub fn check_ids(text: &[u8]) -> Vec<String> {
    let mut ids = std::collections::BTreeSet::new();
    let mut at = 0;
    while let Some(start) = text
        .get(at..)
        .and_then(|rest| rest.windows(3).position(|w| w == b"KL-"))
    {
        let from = at + start + 3;
        let tail = text.get(from..).unwrap_or_default();
        let body = tail
            .iter()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b'-')
            .count();
        let mut id = tail.get(..body.min(ID_MAX - 3)).unwrap_or_default();
        while let Some(rest) = id.strip_suffix(b"-") {
            id = rest;
        }
        if !id.is_empty() {
            ids.insert(format!("KL-{}", String::from_utf8_lossy(id)));
        }
        at = from + body;
    }
    ids.into_iter().take(IDS_MAX).collect()
}

/// The facets on which `python` and `rust` differ, plus `views` when
/// `views_differ`. Empty when they agree.
#[must_use]
pub fn facets(python: &Side, rust: &Side, views_differ: bool) -> Vec<&'static str> {
    let mut out = Vec::new();
    if python.exit != rust.exit {
        out.push("exit");
    }
    if Answer::of(&python.stdout) != Answer::of(&rust.stdout) {
        out.push("stdout");
    }
    if views_differ {
        out.push("views");
    }
    out
}
