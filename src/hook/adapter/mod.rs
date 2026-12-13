//! An adapter is the only code that knows an agent's wire format.
//!
//! It turns the agent's payload into a [`Call`] the checks read, turns the
//! engine's [`Verdict`] into the bytes that agent expects on stdout, turns the
//! guide into what its session-start hook hands the session, and declares what
//! the agent honours. Adding an agent is an adapter, its recorded
//! payloads and expected outputs as fixtures, and setup writing that agent's
//! pointers; no check changes.

mod claude_code;

pub use claude_code::ClaudeCode;

use super::call::Call;
use super::event::Event;
use super::verdict::Verdict;

/// What an agent does with what the engine can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// The agent runs a tool call with input the hook replaced. Where it
    /// cannot, a rewrite becomes a deny carrying the rewrite's own message, so
    /// the call never runs with the credential the rewrite would have taken
    /// out.
    pub rewrite: bool,
}

/// One agent's wire format.
pub trait Adapter: Sync {
    /// The `--agent` word that selects it.
    fn name(&self) -> &'static str;

    /// What this agent honours.
    fn capabilities(&self) -> Capabilities;

    /// The call in `stdin`, or `None` for no opinion: a payload that does not
    /// parse, is not an object, or names an event other than `event`.
    fn parse(&self, event: Event, stdin: &[u8]) -> Option<Call>;

    /// The bytes for stdout, or `None` when there is nothing to say.
    fn render(&self, call: &Call, verdict: &Verdict) -> Option<Vec<u8>>;

    /// The bytes this agent's session-start hook prints to hand the session
    /// `guide`: what `keyless guide --session-start --agent <name>` writes.
    fn session_start(&self, guide: &str) -> Vec<u8>;
}

static CLAUDE_CODE: ClaudeCode = ClaudeCode;

/// Every adapter this binary carries.
pub static ADAPTERS: &[&dyn Adapter] = &[&CLAUDE_CODE];

/// The adapter `--agent name` selects.
#[must_use]
pub fn for_agent(name: &str) -> Option<&'static dyn Adapter> {
    ADAPTERS
        .iter()
        .copied()
        .find(|adapter| adapter.name() == name)
}
