//! Running `keyless hook` as the agent does: payload on stdin, an isolated
//! `HOME`, state directory and config, and no socket.
#![allow(dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub const BIN: &str = env!("CARGO_BIN_EXE_keyless");
pub const DAEMON: &str = env!("CARGO_BIN_EXE_keylessd");

/// A temporary root holding `home/`, `state/` and nothing else, removed on drop.
pub struct Sandbox {
    pub root: PathBuf,
}

impl Sandbox {
    pub fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("keyless-hook-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        Sandbox { root }
    }

    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    /// A command whose every path the engine or the CLI could reach is inside
    /// the sandbox, and whose switches are unset unless a test sets them.
    pub fn command(&self, program: &str, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command
            .args(args)
            .env("HOME", self.root.join("home"))
            .env("KEYLESS_HOOKS_STATE", self.state())
            .env("KEYLESS_HOOKS_CONFIG", self.root.join("hooks.json"))
            .env("KEYLESS_CONFIG", self.root.join("config.json"))
            .env("KEYLESS_AUDIT", self.root.join("audit.jsonl"))
            .env("XDG_STATE_HOME", self.root.join("xdg-state"))
            .env("XDG_CONFIG_HOME", self.root.join("xdg-config"))
            .env_remove("KEYLESS_HOOKS_DISABLE")
            .env_remove("KEYLESS_HOOKS_OBSERVE")
            .env_remove("KEYLESS_SOCKET")
            .env_remove("KEYLESS_TEST_PANIC")
            .env_remove("KEYLESS_HOOK_TEST_PANICKING_CHECK")
            .env_remove("KEYLESS_HOOK_TEST_SLOW_CHECK")
            .env_remove("KEYLESS_HOOK_TEST_CRASH")
            .env_remove("KEYLESS_HOOK_TEST_SHADOW_CAP")
            // No Python engine unless a test names one, so `keyless hook`
            // is the Rust engine deciding, whatever the shell running the
            // suite exports.
            .env_remove("KEYLESS_PACK_DIR")
            .env_remove("KEYLESS_RECEIPT");
        command
    }

    /// Run `keyless hook <args>` with `stdin` on its stdin.
    pub fn hook_with(&self, args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> Output {
        let mut full = vec!["hook"];
        full.extend_from_slice(args);
        let mut command = self.command(BIN, &full);
        for (k, v) in env {
            command.env(k, v);
        }
        feed(command, stdin)
    }

    pub fn hook(&self, stdin: &[u8]) -> Output {
        self.hook_with(&["pre-tool-use", "--agent", "claude-code"], stdin, &[])
    }

    pub fn rows(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.state().join("hook-decisions.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// Every file under the sandbox, relative to it.
    pub fn files(&self) -> Vec<PathBuf> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, root, out);
                } else {
                    out.push(path.strip_prefix(root).unwrap().to_path_buf());
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.root, &self.root, &mut out);
        out
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn feed(mut command: Command, stdin: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A child that exits without reading closes the pipe; that is its answer.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait_with_output().unwrap()
}

/// A Claude Code payload for `tool` with `input`, under `cwd`.
pub fn payload(event: &str, tool: &str, input: serde_json::Value, cwd: &str) -> Vec<u8> {
    serde_json::json!({
        "hook_event_name": event, "tool_name": tool, "tool_input": input,
        "cwd": cwd, "session_id": "sess-1", "permission_mode": "default"
    })
    .to_string()
    .into_bytes()
}
