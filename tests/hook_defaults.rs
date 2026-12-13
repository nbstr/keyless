//! The compiled-in rule lists are the Python engine's, entry for entry.
//!
//! `src/hook/defaults.rs` was generated from `hooks/keyless_hooks/config.py`, and
//! this test asks the Python module itself for its lists and compares. It goes
//! with the Python engine: once that file is deleted it fails, naming itself,
//! rather than passing on nothing.

use std::process::Command;

use keyless::hook::config::Config;
use serde_json::{Value, json};

const DUMP: &str = r#"
import json, sys
sys.path.insert(0, sys.argv[1])
from keyless_hooks import config as c
print(json.dumps({
    "protected": c.DEFAULT_PROTECTED,
    "allowed": c.DEFAULT_ALLOWED,
    "non_readers": c.DEFAULT_NON_READERS,
    "interpreters": c.DEFAULT_INTERPRETERS,
    "pattern_tools": c.DEFAULT_PATTERN_TOOLS,
    "pattern_subcommands": c.DEFAULT_PATTERN_SUBCOMMANDS,
    "vault_verbs": c.DEFAULT_VAULT_VERBS,
    "vendor_runners": c.DEFAULT_VENDOR_RUNNERS,
    "secret_segments": c.DEFAULT_SECRET_SEGMENTS,
    "secret_pairs": c.DEFAULT_SECRET_SEGMENT_PAIRS,
}))
"#;

#[test]
fn every_default_list_is_the_python_engines() {
    let hooks = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks");
    assert!(
        hooks.join("keyless_hooks").join("config.py").is_file(),
        "the Python engine is gone; delete this test with it"
    );
    let output = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(DUMP)
        .arg(&hooks)
        .output()
        .expect("python3 runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let python: Value = serde_json::from_slice(&output.stdout).unwrap();

    let rust = Config::default();
    let pairs: Vec<Value> = rust
        .secret_pairs
        .iter()
        .map(|(a, b)| json!([a, b]))
        .collect();
    let ours = json!({
        "protected": rust.protected,
        "allowed": rust.allowed,
        "non_readers": rust.non_readers,
        "interpreters": rust.interpreters,
        "pattern_tools": rust.pattern_tools,
        "pattern_subcommands": rust.pattern_subcommands,
        "vault_verbs": rust.vault_verbs,
        "vendor_runners": rust.vendor_runners,
        "secret_segments": rust.secret_segments,
        "secret_pairs": pairs,
    });
    for key in python.as_object().unwrap().keys() {
        assert_eq!(ours[key], python[key], "{key} differs from config.py");
    }
    assert_eq!(ours, python);
}
