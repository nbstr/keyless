//! The three entries setup registers in Claude Code, and how a handler that is
//! already in a settings file is recognised as one of them, as the Python
//! pack, or as neither.
//!
//! The table is ADR 0006's, "The pointers": each entry names the binary, a
//! verb and the agent, and nothing else. No interpreter, no checkout path and
//! no shell logic, so the one thing that can go missing is the binary, and a
//! missing binary makes the shell exit 127, which the harness lets through.

use std::path::Path;

use crate::hook::deadline::{FLAG, SETUP_REGISTERED_MS};

use super::words::{quote, words};

/// The file every Python registration of the pack runs.
pub(crate) const PYTHON_MARKER: &str = "keyless_hook.py";

/// The agent name the pointers pass.
pub(crate) const AGENT: &str = "claude-code";

/// What Claude Code shows while a keyless entry runs.
pub(crate) const STATUS_MESSAGE: &str = "keyless";

/// The guards' limit, in the whole seconds both `timeout` and the flag hold.
pub(crate) const GUARD_SECONDS: u64 = SETUP_REGISTERED_MS / 1000;

/// The session-start entry's limit. It prints a constant.
pub(crate) const GUIDE_SECONDS: u64 = 10;

/// One entry setup registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pointer {
    /// `SessionStart`: the guide.
    Guide,
    /// `PreToolUse`: the guards, before the call.
    PreToolUse,
    /// `PostToolUse`: the guards, after it.
    PostToolUse,
}

impl Pointer {
    /// Every pointer, in the order setup writes them.
    pub(crate) const ALL: [Pointer; 3] =
        [Pointer::PreToolUse, Pointer::PostToolUse, Pointer::Guide];

    /// The settings key it is registered under.
    pub(crate) const fn event(self) -> &'static str {
        match self {
            Pointer::Guide => "SessionStart",
            Pointer::PreToolUse => "PreToolUse",
            Pointer::PostToolUse => "PostToolUse",
        }
    }

    /// The pointer registered under `event`, if any.
    pub(crate) fn for_event(event: &str) -> Option<Pointer> {
        Pointer::ALL
            .into_iter()
            .find(|pointer| pointer.event() == event)
    }

    /// Whether this is a guard, which carries the limit in its command.
    pub(crate) const fn is_guard(self) -> bool {
        !matches!(self, Pointer::Guide)
    }

    /// The `timeout` setup registers.
    pub(crate) const fn seconds(self) -> u64 {
        if self.is_guard() {
            GUARD_SECONDS
        } else {
            GUIDE_SECONDS
        }
    }

    /// The words after the binary, for a guard whose flag names `seconds`.
    fn verb_words(self, seconds: &str) -> Vec<String> {
        let mut out: Vec<String> = match self {
            Pointer::Guide => vec!["guide".into(), "--session-start".into()],
            Pointer::PreToolUse => vec!["hook".into(), "pre-tool-use".into()],
            Pointer::PostToolUse => vec!["hook".into(), "post-tool-use".into()],
        };
        out.push("--agent".into());
        out.push(AGENT.into());
        if self.is_guard() {
            out.push(FLAG.into());
            out.push(seconds.to_owned());
        }
        out
    }

    /// The command line, naming `bin` and the limit `seconds`.
    pub(crate) fn command(self, bin: &Path, seconds: u64) -> String {
        self.command_from(&quote(&bin.display().to_string()), &seconds.to_string())
    }

    /// The command line after `bin_word`, a binary already written as a shell
    /// word, with the flag naming `seconds` as the entry's `timeout` reads.
    pub(crate) fn command_from(self, bin_word: &str, seconds: &str) -> String {
        let mut out = bin_word.to_owned();
        for word in self.verb_words(seconds) {
            out.push(' ');
            out.push_str(&word);
        }
        out
    }

    /// The whole handler setup writes.
    pub(crate) fn handler(self, bin: &Path) -> super::json::Json {
        use super::json::Json;
        Json::Object(vec![
            ("type".into(), Json::String("command".into())),
            (
                "command".into(),
                Json::String(self.command(bin, self.seconds())),
            ),
            ("timeout".into(), Json::seconds(self.seconds())),
            ("statusMessage".into(), Json::String(STATUS_MESSAGE.into())),
        ])
    }
}

/// What one handler's command is, to keyless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Handler {
    /// One of the pointers, in exactly the form setup writes, possibly with a
    /// different limit. `bin` is the binary as the command spells it, and
    /// `seconds` the limit its flag names, `None` when it names none.
    Ours {
        pointer: Pointer,
        bin: String,
        seconds: Option<String>,
    },
    /// A command that runs the binary some other way: extra words, another
    /// agent, a wrapper in front. Somebody wrote it, and it is left alone.
    OtherKeyless,
    /// A command that names the Python pack, `python3 <script>` or any shell
    /// program whose words name it.
    Python,
    /// Not keyless.
    Foreign,
}

/// Whether `word` names the `keyless` binary.
fn is_binary(word: &str) -> bool {
    Path::new(word)
        .file_name()
        .is_some_and(|name| name == crate::NAME)
}

/// Classify one handler's command.
pub(crate) fn classify(command: &str) -> Handler {
    if command.contains(PYTHON_MARKER) {
        return Handler::Python;
    }
    let all = words(command);
    let Some((bin, rest)) = all.split_first() else {
        return Handler::Foreign;
    };
    if !is_binary(bin) {
        return if all.iter().any(|word| is_binary(word)) {
            Handler::OtherKeyless
        } else {
            Handler::Foreign
        };
    }
    for pointer in Pointer::ALL {
        let wanted = pointer.verb_words("");
        let fixed = if pointer.is_guard() {
            &wanted[..wanted.len() - 2]
        } else {
            &wanted[..]
        };
        if rest.len() < fixed.len() || rest[..fixed.len()] != *fixed {
            continue;
        }
        let tail = &rest[fixed.len()..];
        let seconds = match tail {
            [] => None,
            [flag, value] if pointer.is_guard() && flag == FLAG => Some(value.clone()),
            [single] if pointer.is_guard() => {
                match single.strip_prefix(FLAG).and_then(|r| r.strip_prefix('=')) {
                    Some(value) => Some(value.to_owned()),
                    None => return Handler::OtherKeyless,
                }
            }
            _ => return Handler::OtherKeyless,
        };
        return Handler::Ours {
            pointer,
            bin: bin.clone(),
            seconds,
        };
    }
    Handler::OtherKeyless
}

#[cfg(test)]
#[path = "pointer_tests.rs"]
mod tests;
