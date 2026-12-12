//! What one check says, and what the engine says once every check has spoken.

use serde_json::{Map, Value};

/// A check's opinion of one call. `None` from a check is no opinion, and so is
/// an opinion whose message is empty.
#[derive(Debug, Clone, PartialEq)]
pub enum Opinion {
    /// Refuse the call. Honoured from a `block` check; degraded to advice from
    /// a `rewrite` or `warn` one.
    Deny {
        message: String,
        /// The decision row's `detail`. Never a value from the payload.
        detail: Map<String, Value>,
    },
    /// Replace these top-level fields of the tool input. Honoured from a
    /// `block` or `rewrite` check; dropped from a `warn` one.
    Rewrite {
        message: String,
        fields: Map<String, Value>,
    },
    /// Add the message as context. Honoured from every tier.
    Warn {
        message: String,
        detail: Map<String, Value>,
    },
}

impl Opinion {
    /// The text the agent is shown.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Opinion::Deny { message, .. }
            | Opinion::Rewrite { message, .. }
            | Opinion::Warn { message, .. } => message,
        }
    }
}

/// The engine's one answer for a call.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// The call does not run; the reason is the first denying check's message.
    Deny { reason: String },
    /// The call runs, with these input fields replaced and these messages added
    /// as context. Both empty is "nothing to say".
    Proceed {
        updated: Map<String, Value>,
        context: Vec<String>,
    },
}

impl Verdict {
    /// The verdict that says nothing.
    #[must_use]
    pub fn silent() -> Self {
        Verdict::Proceed {
            updated: Map::new(),
            context: Vec::new(),
        }
    }
}
