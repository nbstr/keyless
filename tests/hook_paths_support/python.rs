//! `tests/hook_paths/pyside.py`, run once over a batch of calls.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use keyless::hook::pyos::Host;

/// The Python side's script.
pub fn pyside() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/hook_paths/pyside.py")
}

/// One call for `pyside.py call`.
pub fn request(function: &str, args: &Value, host: &Host) -> Value {
    json!({"fn": function, "args": args, "home": host.home_var, "cwd": host.cwd})
}

/// Python's answer to every request, in order.
pub fn answers(requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new("python3")
        .arg(pyside())
        .arg("call")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("LANG", "en_US.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3 runs");
    let mut input = Vec::new();
    for request in requests {
        input.extend(serde_json::to_vec(request).expect("a request serialises"));
        input.push(b'\n');
    }
    let mut stdin = child.stdin.take().expect("stdin");
    let writer = std::thread::spawn(move || {
        stdin.write_all(&input).expect("feed pyside");
    });
    let output = child.wait_with_output().expect("pyside ends");
    writer.join().expect("the writer finished");
    assert!(
        output.status.success(),
        "pyside.py call failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answers: Vec<Value> = String::from_utf8(output.stdout)
        .expect("pyside writes UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("an answer parses"))
        .collect();
    assert_eq!(
        answers.len(),
        requests.len(),
        "pyside answered every request"
    );
    answers
}
