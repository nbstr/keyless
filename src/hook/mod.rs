//! `keyless hook <event> --agent <agent>`: the guards, answering one tool call.
//!
//! It reads one payload, the agent's own, from stdin; decides; writes at most
//! one JSON object to stdout, once, after the decision; and exits 0. It never
//! exits 2, which an agent reads as a block, and never emits `allow`, which
//! would override every other guard's opinion of the same call. A failure fails
//! open: a payload that does not parse, a config that does not parse and an
//! argument it does not know each leave the call with no opinion. The contract
//! is `docs/adr/0006-the-binary-is-the-only-artifact.md`.
//!
//! The binary's `main` dispatches here before clap parses anything and before
//! the CLI loads its own config or opens the audit log, so none of that runs on
//! a tool call, and clap's exit 2 on a word it does not know cannot reach one.
//!
//! The layout follows the data:
//!
//! - [`adapter`]: an agent's wire format in, the verdict's bytes out;
//! - [`call`] and [`event`]: the call every check reads;
//! - [`env`] and [`config`]: the switches and the rule lists;
//! - [`registry`]: every check, its event and its tier;
//! - [`checks`]: the check families, each a port of one Python check module;
//! - [`engine`]: the pipeline, with each check isolated;
//! - [`verdict`]: what a check says and what the engine says;
//! - [`decisions`]: the decision log;
//! - [`secretpaths`], [`targets`], [`scriptpaths`] and [`served`]: what a path
//!   names, what its reader expands, which script a command runs and what
//!   keyless serves, ported from the Python modules of the same names on
//!   [`pyos`], Python's own path and glob semantics;
//! - [`shell`]: the shell grammar every command-shaped check reads through;
//! - [`fingerprint`]: credential-shaped literals in text, which the
//!   credential-literal family decides on;
//! - [`scripts`], [`kubectl`] and [`vaultscan`]: which script files a command
//!   runs, what a `kubectl` call renders, and which vault verbs a call invokes,
//!   which the vault family reads.
//!
//! [`respond`] is the whole decision as a function from the payload to the
//! bytes for stdout. Shadow mode (`"engine": "shadow"` in `hooks.json`) runs the
//! Python engine beside it and compares the two answers; it wraps [`respond`]
//! and changes nothing inside it.
//!
//! A panic here is the one failure that does not fail open by design: outside a
//! check, the process aborts (`crate::panics`), which the agent reads as a hook
//! error and lets the call through. So this module is written not to panic, and
//! clippy holds it to that.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]

pub mod adapter;
pub mod call;
pub mod checks;
pub mod config;
pub mod cwdwalk;
pub mod decisions;
pub mod defaults;
pub mod engine;
pub mod env;
pub mod event;
pub mod fingerprint;
pub mod kubectl;
pub mod pyos;
pub mod registry;
pub mod scriptpaths;
pub mod scripts;
pub mod secretpaths;
pub mod served;
pub mod shell;
pub mod targets;
pub mod vaultscan;
pub mod verdict;

use std::ffi::OsString;
use std::io::{self, Read, Write};

use adapter::Adapter;
use decisions::LogFile;
use engine::Context;
use env::Env;
use event::Event;
use registry::Check;

/// What the command line asked for.
#[derive(Clone, Copy)]
pub struct Request {
    pub event: Event,
    pub adapter: &'static dyn Adapter,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("event", &self.event)
            .field("agent", &self.adapter.name())
            .finish()
    }
}

fn agents() -> String {
    adapter::ADAPTERS
        .iter()
        .map(|a| a.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Read `<event> --agent <agent>` (or `--agent=<agent>`, in either order).
///
/// # Errors
///
/// The one line for stderr, naming what was wrong.
pub fn parse_args(args: &[OsString]) -> Result<Request, String> {
    let mut event: Option<String> = None;
    let mut agent: Option<String> = None;
    let mut words = args.iter().map(|a| a.to_string_lossy().into_owned());
    while let Some(word) = words.next() {
        if word == "--agent" {
            agent = Some(words.next().unwrap_or_default());
        } else if let Some(value) = word.strip_prefix("--agent=") {
            agent = Some(value.to_owned());
        } else if event.is_none() && !word.starts_with('-') {
            event = Some(word);
        } else {
            return Err(format!("`{word}` is not an argument of `hook`"));
        }
    }
    let Some(event) = event else {
        return Err("no event given; the events are pre-tool-use and post-tool-use".to_owned());
    };
    let Some(parsed) = Event::from_cli(&event) else {
        return Err(format!(
            "`{event}` is not an event; the events are pre-tool-use and post-tool-use"
        ));
    };
    let Some(agent) = agent else {
        return Err(format!(
            "--agent is required; this binary has an adapter for {}",
            agents()
        ));
    };
    match adapter::for_agent(&agent) {
        Some(adapter) => Ok(Request {
            event: parsed,
            adapter,
        }),
        None => Err(format!(
            "no adapter for the agent `{agent}`; this binary has one for {}",
            agents()
        )),
    }
}

/// The bytes for stdout for one payload, or `None` for no opinion.
#[must_use]
pub fn respond(request: Request, stdin: &[u8], env: &Env, checks: &[Check]) -> Option<Vec<u8>> {
    if env.disable {
        return None;
    }
    let call = request.adapter.parse(request.event, stdin)?;
    let cfg = config::load(&call.cwd, env);
    if !cfg.enabled {
        return None;
    }
    let log = LogFile::at(env.log_path());
    let verdict = engine::evaluate(
        &call,
        &cfg,
        &Context {
            observe: env.observe || cfg.observe,
            capabilities: request.adapter.capabilities(),
            checks,
            log: &log,
        },
    );
    request.adapter.render(&call, &verdict)
}

/// `keyless hook`, given the arguments after `hook`. Always returns 0.
#[must_use]
pub fn main(args: &[OsString]) -> i32 {
    let request = match parse_args(args) {
        Ok(request) => request,
        Err(reason) => {
            let _ = writeln!(
                io::stderr(),
                "{} hook: {reason}. No opinion given.",
                crate::NAME
            );
            return 0;
        }
    };
    let mut stdin = Vec::new();
    if io::stdin().read_to_end(&mut stdin).is_err() {
        return 0;
    }
    let checks = registry::for_process();
    if let Some(bytes) = respond(request, &stdin, &Env::from_process(), &checks) {
        let mut out = io::stdout().lock();
        let _ = out.write_all(&bytes);
        let _ = out.flush();
    }
    0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::string_slice, clippy::indexing_slicing)]
#[path = "mod_tests.rs"]
mod tests;
