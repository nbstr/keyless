//! Running a pointer exactly as Claude Code would, on a synthetic input, to
//! see whether what it names actually answers.
//!
//! The command goes through `sh -c`, as Claude Code runs a hook's command.
//! The guard's input is a read of a `.env` this module writes into a fresh
//! scratch directory, holding one synthetic line that is nobody's value, and
//! the directory is removed when the probe ends.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a probe may take before it counts as an answer that did not come.
const PROBE_LIMIT: Duration = Duration::from_secs(20);

/// What `bin --version` prints, first line, trimmed.
pub(super) fn version_of(bin: &Path) -> Option<String> {
    let output = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .map(|line| line.trim().to_owned())
}

/// Run `command` under `sh -c` with `stdin`, and return its stdout.
fn run(command: &str, stdin: &[u8], cwd: &Path) -> Result<Vec<u8>, String> {
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not be started ({error})"))?;
    if let Some(mut input) = child.stdin.take() {
        let _ = input.write_all(stdin);
    }
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = Vec::new();
                if let Some(mut pipe) = child.stdout.take() {
                    let _ = pipe.read_to_end(&mut stdout);
                }
                return if status.success() {
                    Ok(stdout)
                } else {
                    Err(format!("exited {status}"))
                };
            }
            Ok(None) if started.elapsed() < PROBE_LIMIT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "did not answer in {} s",
                    PROBE_LIMIT.as_secs()
                ));
            }
            Err(error) => return Err(format!("could not be waited on ({error})")),
        }
    }
}

/// A scratch directory holding a synthetic `.env`, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Result<Scratch, String> {
    let dir = std::env::temp_dir().join(format!(
        "keyless-doctor-probe-{}-{}",
        std::process::id(),
        crate::time::now_unix_millis()
    ));
    std::fs::create_dir_all(&dir).map_err(|error| format!("had no scratch directory ({error})"))?;
    let scratch = Scratch(dir);
    std::fs::write(
        scratch.0.join(".env"),
        "KEYLESS_DOCTOR_PROBE=synthetic-not-a-credential\n",
    )
    .map_err(|error| format!("had no synthetic file ({error})"))?;
    Ok(scratch)
}

/// Run a guard pointer on a read of a synthetic `.env`, and require the
/// refusal or the names-only rewrite.
pub(super) fn probe_guard(command: &str) -> Result<(), String> {
    let dir = scratch()?;
    let file = dir.0.join(".env");
    let payload = serde_json::json!({
        "session_id": "keyless-doctor-probe",
        "transcript_path": "",
        "cwd": dir.0.display().to_string(),
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": file.display().to_string()},
    });
    let stdout = run(command, payload.to_string().as_bytes(), &dir.0)?;
    let answer: serde_json::Value = serde_json::from_slice(&stdout)
        .map_err(|_| "said nothing about a read of a credential file".to_owned())?;
    let specific = answer.get("hookSpecificOutput");
    let denied = specific
        .and_then(|s| s.get("permissionDecision"))
        .is_some_and(|d| d == "deny");
    let rewritten = specific.and_then(|s| s.get("updatedInput")).is_some();
    if denied || rewritten {
        Ok(())
    } else {
        Err("answered a read of a credential file without refusing or rewriting it".into())
    }
}

/// Run the guide pointer, and require the session-start shape.
pub(super) fn probe_guide(command: &str) -> Result<(), String> {
    let dir = scratch()?;
    let stdout = run(command, b"{}", &dir.0)?;
    let answer: serde_json::Value = serde_json::from_slice(&stdout)
        .map_err(|_| "printed nothing a session can add".to_owned())?;
    let context = answer
        .get("hookSpecificOutput")
        .and_then(|s| s.get("additionalContext"))
        .and_then(serde_json::Value::as_str);
    if context.is_some_and(|text| !text.is_empty()) {
        Ok(())
    } else {
        Err("printed JSON with no guide in it".into())
    }
}
