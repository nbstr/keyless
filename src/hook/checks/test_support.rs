//! What the check families' unit tests share: a call, and a scratch directory
//! that removes itself.
//!
//! A fixture here never declares a name a check would list, because listing one
//! asks what keyless serves, which reads the config of the account running the
//! tests. The parity harness covers that half, under an isolated `HOME`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Map, Value};

use crate::hook::call::{Call, ToolKind, string_field};
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

/// A file that declares no names: two lines of prose.
pub const PROSE: &str = "plain prose line one\nplain prose line two\n";

/// The message and detail of a deny; anything else fails the test.
#[allow(clippy::panic)]
pub fn denied(opinion: Option<Opinion>) -> (String, Map<String, Value>) {
    match opinion {
        Some(Opinion::Deny { message, detail }) => (message, detail),
        other => panic!("expected a deny, got {other:?}"),
    }
}

/// A call to `tool` with `input`, from `cwd`, kind as the Claude Code adapter
/// assigns it.
pub fn call(event: Event, tool: &str, input: &Value, cwd: &str) -> Call {
    let input: Map<String, Value> = input.as_object().cloned().unwrap_or_default();
    let kind = match tool {
        "Bash" => ToolKind::Shell,
        "Read" | "NotebookRead" => ToolKind::FileRead,
        "Grep" | "Glob" => ToolKind::Search,
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => ToolKind::FileWrite,
        _ => ToolKind::Other,
    };
    let file_path = ["file_path", "notebook_path", "path"]
        .iter()
        .map(|key| string_field(&input, key))
        .find(|value| !value.is_empty())
        .unwrap_or_default();
    Call {
        event,
        tool: tool.to_owned(),
        kind,
        command: string_field(&input, "command"),
        content: string_field(&input, "content"),
        file_path,
        input,
        cwd: cwd.to_owned(),
        session_id: String::new(),
        permission_mode: String::new(),
        response: Value::Null,
    }
}

/// A scratch directory, removed on drop.
pub struct Scratch(pub PathBuf);

static NEXT: AtomicUsize = AtomicUsize::new(0);

impl Scratch {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "keyless-checks-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // The temp directory is behind a symlink on macOS; a check resolves
        // through it, so the fixture names the real path from the start.
        Scratch(dir.canonicalize().unwrap())
    }

    pub fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }

    /// Write `name` under the directory and return its path.
    pub fn file(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
