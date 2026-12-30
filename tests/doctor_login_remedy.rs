//! What `doctor` tells a reader to do about a Proton login that ended, on a
//! machine that can ask somebody for the login and on one that cannot.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use support::scratch;

const ASKS: &str = "nx auth.require proton";
const RAW: &str = "pass-cli login";

/// `doctor`'s report with `nx` holding `contents` on `PATH`, or no `nx` at all,
/// its wrapped lines joined so a phrase reads whole at any path length.
fn report(tag: &str, nx: Option<&[u8]>) -> String {
    let dir = scratch(tag);
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("create the PATH directory");
    if let Some(contents) = nx {
        install(&bin.join("nx"), contents);
    }
    let config = dir.join("config.json");
    let body = serde_json::json!({"stores": {
        "keychain": {"enabled": false},
        "proton": {
            "enabled": true,
            "binary": dir.join("no-such-pass-cli"),
            "session_dir": dir.join("agent"),
            "timeout_ms":60000,
        },
    }});
    std::fs::write(&config, body.to_string()).expect("write the config");
    let output = Command::new(env!("CARGO_BIN_EXE_keyless"))
        .arg("--config")
        .arg(&config)
        .arg("--audit")
        .arg(dir.join("audit.jsonl"))
        .arg("doctor")
        .env("PATH", &bin)
        .env("HOME", &dir)
        .output()
        .expect("the binary must run");
    let _ = std::fs::remove_dir_all(&dir);
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn install(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).expect("write the stand-in");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("make it executable");
}

#[test]
fn a_machine_that_can_ask_for_the_login_is_told_to_ask_first() {
    // Never run, only found: these bytes are no program at all.
    let said = report("doctor-login-asks", Some(b"\xcf\xfa\xed\xfe decoy"));
    let asks = said
        .find(ASKS)
        .unwrap_or_else(|| panic!("no `{ASKS}`: {said}"));
    let raw = said
        .find(RAW)
        .unwrap_or_else(|| panic!("no `{RAW}`: {said}"));
    assert!(asks < raw, "the raw command came first: {said}");
}

#[test]
fn a_machine_that_cannot_is_told_only_what_works_there() {
    for (tag, nx) in [
        ("doctor-login-absent", None),
        // The build tool of the same name, which has no such verb.
        (
            "doctor-login-other-nx",
            Some(b"#!/usr/bin/env node\n".as_slice()),
        ),
    ] {
        let said = report(tag, nx);
        assert!(!said.contains(ASKS), "{tag}: {said}");
        assert!(said.contains(RAW), "{tag}: {said}");
    }
}
