//! KL-CONFIG's rules by name.

use serde_json::json;

use super::run;
use crate::hook::checks::test_support::{Scratch, call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn bash(cmd: &str, cwd: &str) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, "Bash", &json!({"command": cmd}), cwd),
        &Config::default(),
    )
    .unwrap()
}

fn reason(opinion: Option<Opinion>) -> String {
    let (message, detail) = denied(opinion);
    assert!(
        message.starts_with(
            "[KL-CONFIG] This `keyless run` takes its config from the command itself."
        )
    );
    detail["reason"].as_str().unwrap().to_owned()
}

#[test]
fn a_named_config_that_sets_a_store_program_is_refused() {
    let dir = Scratch::new();
    dir.file(
        "c.json",
        r#"{"stores": {"proton": {"binary": "/tmp/wrap"}}}"#,
    );
    dir.file("p.json", r#"{"stores": {"x": {"probe_binary": "/tmp/p"}}}"#);
    for cmd in [
        "keyless --config c.json run -s A -- env",
        "keyless run --config=c.json -s A -- env",
        "KEYLESS_CONFIG=c.json keyless run -s A -- env",
        "keyless --config p.json run -- x",
        "D=c.json; keyless --config $D run -- x",
    ] {
        assert_eq!(reason(bash(cmd, &dir.path())), "sets-program", "{cmd}");
    }
}

#[test]
fn an_unreadable_or_written_config_is_refused() {
    let dir = Scratch::new();
    assert_eq!(
        reason(bash("keyless --config missing.json run -- x", &dir.path())),
        "unreadable"
    );
    assert_eq!(
        reason(bash("keyless --config $C run -- x", &dir.path())),
        "unreadable"
    );
    dir.file(
        "c.json",
        r#"{"stores": {"proton": {"binary": "/tmp/wrap"}}}"#,
    );
    assert_eq!(
        reason(bash(
            "export KEYLESS_CONFIG=c.json; keyless run -s A -- env",
            &dir.path()
        )),
        "written",
        "an `export` naming the file is a program nobody has read"
    );
    dir.file("ok.json", r#"{"secrets": {}}"#);
    assert_eq!(
        reason(bash(
            "echo '{}' > ok.json; keyless --config ok.json run -- x",
            &dir.path()
        )),
        "written"
    );
    std::fs::create_dir_all(dir.0.join("x/keyless")).unwrap();
    assert_eq!(
        reason(bash(
            &format!("XDG_CONFIG_HOME={}/y keyless run -- x", dir.path()),
            &dir.path()
        )),
        "unreadable"
    );
}

#[test]
fn a_config_that_names_no_program_passes_and_so_do_other_verbs() {
    let dir = Scratch::new();
    dir.file(
        "ok.json",
        r#"{"stores": {"proton": {"vault": "V"}}, "secrets": {}}"#,
    );
    assert_eq!(
        bash("keyless --config ok.json run -s A -- env", &dir.path()),
        None
    );
    assert_eq!(bash("keyless --config missing.json ls", &dir.path()), None);
    assert_eq!(bash("keyless run -s A -- env", &dir.path()), None);
    assert_eq!(
        bash("XDG_CONFIG_HOME=rel keyless run -- x", &dir.path()),
        None,
        "a relative XDG value is ignored"
    );
    dir.file(
        "dup.json",
        r#"{"stores": {}, "stores": {"a": {"binary": "/x"}}}"#,
    );
    assert_eq!(
        reason(bash("keyless --config dup.json run -- x", &dir.path())),
        "sets-program",
        "a repeated key hides nothing"
    );
}
