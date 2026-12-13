//! `keyless guide`: the agent instructions this binary carries, and the one
//! copy of them.
//!
//! [`TEXT`] is compiled in from `guide/text.md`. `keyless guide` prints it as
//! Markdown, and `keyless guide --session-start --agent <agent>` prints it in
//! the shape that agent's session-start hook hands to the session, which is the
//! agent's adapter's to know ([`crate::hook::adapter::Adapter::session_start`]),
//! so adding an agent changes nothing here. The skill file `keyless setup`
//! still writes is frontmatter followed by these same bytes, and a test fails
//! the day the two differ. See `docs/adr/0006-the-binary-is-the-only-artifact.md`.
//!
//! It reads no config, reaches no store and writes no audit row: there is no
//! value anywhere on its path to print.
//!
//! # Why there is so little of it
//!
//! Every line had to survive one question: **could this have been designed
//! away instead?** Most could, and were:
//!
//! - "there is no verb that prints a value" teaches itself — `keyless get`
//!   answers with the reason rather than an unknown-subcommand error.
//! - "do not `cat` a `.env`" teaches itself — the guard refuses the read and
//!   names the working command in the same breath.
//! - "quote the body and keep it inside `sh -c`" is half a runtime warning: an
//!   unexpanded `$NAME` handed to a program that is not a shell is reported by
//!   `run` itself, at the moment it happens, naming the corrected line.
//!
//! What is left is the half no design can remove: a DEGRADED `run`, whose store
//! could not answer, is INDISTINGUISHABLE from a successful one by exit code,
//! because the exit code belongs to the child and this tool refuses to invent
//! one. A refused run has an exit code of its own, so it needs only a sentence
//! saying what to do next. `--require` turns that DEGRADED into a refusal, but
//! only the caller knows whether its command falls back to another identity or
//! target without the secret, so no runtime message can decide it for them.
//! There is no mechanism that can teach that at the moment it matters, because
//! at that moment nothing has gone wrong yet.
//!
//! The same is true of `declare`. The guards name it when they refuse a shell
//! write to the config, but a session told "point this name at the other field"
//! reaches for the file first, and a refusal is a turn spent learning what one
//! line here says up front. And `--retarget` is a judgement no refusal can make
//! for the reader: whether moving the name is the task, or a mistake the refusal
//! just caught.
//!
//! Keeping the value out of argv is the last half no design can remove. `run`
//! hands the value to the child's environment and its job ends there: a child
//! shell that expands it into a grandchild's arguments does so after `run` has
//! handed over, and masking filters streams, not a process table (see the
//! threat model). Nothing has gone wrong at the moment the expansion is
//! written, so only a line read beforehand can steer it to a form that keeps the
//! value in the environment.
//!
//! # What it must never say
//!
//! The guards' off switch. An agent that is being blocked reaches for whatever
//! it was told stops the block, so the guide names no verb, flag or variable
//! that turns a guard off, and no word somebody would try in order to print a
//! value. The tests below hold both.

use std::io::Write;

use crate::hook::adapter;

/// The agent instructions, as Markdown.
pub const TEXT: &str = include_str!("guide/text.md");

/// The most characters an agent keeps of one hook output string.
///
/// Claude Code caps `additionalContext` and plain hook stdout at 10,000
/// characters, measured per string, and past it keeps a 2,000-character preview
/// and a file path nothing asks the agent to read. A guide past the cap would
/// reach every session as its first fifth.
pub const BUDGET_CHARS: usize = 10_000;

/// What `keyless guide` was asked for.
pub enum Request<'a> {
    /// The Markdown, as a person or an agent reads it.
    Text,
    /// The answer to the named agent's session-start hook.
    SessionStart {
        /// The `--agent` word.
        agent: &'a str,
    },
}

/// Print what `request` asks for and return the exit code.
///
/// An agent with no adapter gets nothing on stdout and one line on stderr
/// naming it, and the exit is 0, as `keyless hook` answers one: this runs as a
/// hook, and a hook that fails must leave the session starting.
pub fn main(request: &Request<'_>, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let bytes = match request {
        Request::Text => TEXT.as_bytes().to_vec(),
        Request::SessionStart { agent } => match adapter::for_agent(agent) {
            Some(adapter) => {
                let mut bytes = adapter.session_start(TEXT);
                bytes.push(b'\n');
                bytes
            }
            None => {
                // A failure to write this line changes nothing: the exit stays 0.
                let _ = writeln!(
                    err,
                    "{}: guide: no adapter for agent `{agent}`; known: {}",
                    crate::NAME,
                    known_agents()
                );
                return 0;
            }
        },
    };
    match out.write_all(&bytes).and_then(|()| out.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn known_agents() -> String {
    adapter::ADAPTERS
        .iter()
        .map(|adapter| format!("`{}`", adapter.name()))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
#[path = "guide/tests.rs"]
mod tests;
