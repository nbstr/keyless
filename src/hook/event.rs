//! The two events a check can run on.

/// When in a tool call's life the agent asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Before the tool runs: a deny stops it, a rewrite changes its input.
    PreToolUse,
    /// After the tool ran: a deny can only tell the agent.
    PostToolUse,
}

impl Event {
    /// The spelling `keyless hook <event>` takes on its command line.
    #[must_use]
    pub fn from_cli(word: &str) -> Option<Self> {
        match word {
            "pre-tool-use" => Some(Event::PreToolUse),
            "post-tool-use" => Some(Event::PostToolUse),
            _ => None,
        }
    }

    /// The event's own name, as the checks' registry rows and the decision log
    /// spell it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Event::PreToolUse => "PreToolUse",
            Event::PostToolUse => "PostToolUse",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Event;

    #[test]
    fn the_cli_spellings_are_the_only_ones_accepted() {
        assert_eq!(Event::from_cli("pre-tool-use"), Some(Event::PreToolUse));
        assert_eq!(Event::from_cli("post-tool-use"), Some(Event::PostToolUse));
        assert_eq!(Event::from_cli("PreToolUse"), None);
        assert_eq!(Event::from_cli(""), None);
    }
}
