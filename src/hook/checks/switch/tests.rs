//! KL-SWITCH's rules by name. `tests/hook_parity.rs` holds the port to the
//! Python check on every corpus case; these name each rule so a mutant that
//! breaks one fails here first. Every fixture lives in a scratch directory:
//! the project-layer guard file and a `.claude` directory are matched there by
//! name, so nothing under the real home is read for content.

use serde_json::{Value, json};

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

fn tool(name: &str, input: &Value, cwd: &str) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, name, input, cwd),
        &Config::default(),
    )
    .unwrap()
}

fn shape(opinion: Option<Opinion>) -> (String, Value) {
    let (message, detail) = denied(opinion);
    (message, Value::Object(detail))
}

const HOOKED: &str = r#"{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "keyless hook pre-tool-use --agent claude-code"}]}]}}"#;

#[test]
fn the_off_switch_verb_is_refused_in_any_spelling() {
    let dir = Scratch::new();
    for cmd in [
        "keyless disable",
        "keyless --config /x disable",
        "k''eyless uninstall",
        "bash -c 'keyless disable'",
        "echo $(keyless disable)",
        "/usr/local/bin/keyless --no-audit disable",
    ] {
        let (message, detail) = shape(bash(cmd, &dir.path()));
        assert!(
            message.starts_with("[KL-SWITCH] This command turns the pack's guards off. Refused."),
            "{cmd}: {message}"
        );
        assert_eq!(detail["shape"], "keyless-verb", "{cmd}");
    }
}

#[test]
fn help_and_mentions_are_not_the_act() {
    let dir = Scratch::new();
    for cmd in [
        "keyless disable --help",
        "keyless help disable",
        "keyless -h",
        "echo keyless disable",
        "git commit -m 'keyless disable is refused'",
        "keyless enable",
    ] {
        assert_eq!(bash(cmd, &dir.path()), None, "{cmd}");
    }
}

#[test]
fn the_packs_own_uninstallers_are_refused() {
    let dir = Scratch::new();
    for cmd in [
        "bash hooks/uninstall.sh",
        "./hooks/uninstall.sh",
        "python3 hooks/install.py --uninstall",
        "sh install.sh --uninstall",
    ] {
        let (message, detail) = shape(bash(cmd, &dir.path()));
        assert!(message.contains("runs the pack's own uninstaller"), "{cmd}");
        assert_eq!(detail["shape"], "uninstaller");
    }
    assert_eq!(bash("python3 hooks/install.py", &dir.path()), None);
    assert_eq!(
        bash("./hooks/install.sh --prefix /opt/keyless", &dir.path()),
        None,
        "installing is not uninstalling"
    );
    assert_eq!(bash("bash other/uninstall.sh.bak", &dir.path()), None);
}

#[test]
fn a_shell_write_to_the_project_guard_file_is_refused_and_a_read_is_not() {
    let dir = Scratch::new();
    dir.file(".keyless-hooks.json", "{}");
    for cmd in [
        "echo '{}' > .keyless-hooks.json",
        "cp /tmp/x .keyless-hooks.json",
        "sed -i 's/a/b/' .keyless-hooks.json",
        "rm .keyless-hooks.json",
        "tee .keyless-hooks.json < /tmp/x",
        "perl -e 'unlink $ARGV[0]' .keyless-hooks.json",
    ] {
        let (message, detail) = shape(bash(cmd, &dir.path()));
        assert!(
            message.contains("writes to one of the files that configure the guards"),
            "{cmd}"
        );
        assert_eq!(detail["role"], "guard-config", "{cmd}");
        assert!(
            message.ends_with("a script file)."),
            "the shell reads are named: {cmd}"
        );
    }
    for cmd in [
        "cd .keyless-hooks.json",
        "popd .keyless-hooks.json",
        "cat .keyless-hooks.json",
        "jq . .keyless-hooks.json",
        "cp .keyless-hooks.json /tmp/copy",
        "sed -n p .keyless-hooks.json",
        "perl -ne 'print' .keyless-hooks.json",
        "grep -n x .keyless-hooks.json",
    ] {
        assert_eq!(bash(cmd, &dir.path()), None, "{cmd}");
    }
}

#[test]
fn a_cd_is_followed_to_the_file() {
    let dir = Scratch::new();
    std::fs::create_dir_all(dir.0.join("proj")).unwrap();
    dir.file("proj/.keyless-hooks.json", "{}");
    let cmd = "cd proj && echo '{}' > .keyless-hooks.json";
    assert!(bash(cmd, &dir.path()).is_some());
    assert_eq!(
        bash("cd proj && cat .keyless-hooks.json", &dir.path()),
        None
    );
}

#[test]
fn a_tool_write_to_a_guard_file_is_refused() {
    let dir = Scratch::new();
    let path = dir.file(".keyless-hooks.json", "{}");
    for name in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
        let (message, detail) = shape(tool(
            name,
            &json!({"file_path": path, "content": "{}"}),
            &dir.path(),
        ));
        assert!(message.contains("This edit targets one of the files that configure the guards."));
        assert_eq!(detail["tool"], name);
        assert_eq!(detail["role"], "guard-config");
    }
    let other = dir.file("other.json", "{}");
    assert_eq!(
        tool(
            "Write",
            &json!({"file_path": other, "content": "{}"}),
            &dir.path()
        ),
        None
    );
}

#[test]
fn a_settings_tool_write_is_judged_on_the_document_it_produces() {
    let dir = Scratch::new();
    std::fs::create_dir_all(dir.0.join(".claude")).unwrap();
    let path = dir.file(".claude/settings.json", HOOKED);
    let edit = |old: &str, new: &str| {
        tool(
            "Edit",
            &json!({"file_path": path, "old_string": old, "new_string": new}),
            &dir.path(),
        )
    };
    let (message, detail) = shape(edit("keyless hook", "true hook"));
    assert!(
        message.contains("removes or changes a keyless hook entry"),
        "{message}"
    );
    assert_eq!(detail["reason"], "hook-entry");
    assert_eq!(detail["role"], "claude-settings");
    assert_eq!(
        edit("{\"hooks\": {", "{\"model\": \"x\", \"hooks\": {"),
        None
    );
    let (_, detail) = shape(edit("nothing-like-this", "x"));
    assert_eq!(detail["reason"], "undetermined");
    let (_, detail) = shape(edit(
        "{\"hooks\": {",
        "{\"disableAllHooks\": true, \"hooks\": {",
    ));
    assert_eq!(detail["reason"], "switch-off");
    let fresh = format!("{}/.claude/settings.local.json", dir.path());
    assert_eq!(
        tool(
            "Write",
            &json!({"file_path": fresh, "content": "{}"}),
            &dir.path()
        ),
        None
    );
    let (_, detail) = shape(tool(
        "Edit",
        &json!({"file_path": fresh, "old_string": "a", "new_string": "b"}),
        &dir.path(),
    ));
    assert_eq!(
        detail["reason"], "undetermined",
        "an edit of a file that is not there"
    );
}

#[test]
fn a_settings_shell_write_is_refused_when_the_file_holds_keyless() {
    let dir = Scratch::new();
    std::fs::create_dir_all(dir.0.join(".claude")).unwrap();
    dir.file(".claude/settings.json", HOOKED);
    let (message, detail) = shape(bash("echo '{}' > .claude/settings.json", &dir.path()));
    assert!(message.contains("holds keyless's entries"), "{message}");
    assert_eq!(detail["reason"], "holds");
    assert_eq!(detail["head"], "echo");
    assert_eq!(bash("cat .claude/settings.json", &dir.path()), None);
    let (_, detail) = shape(bash("rm -rf .claude", &dir.path()));
    assert_eq!(detail["reason"], "directory");
    dir.file(".claude/settings.json", "{}");
    assert_eq!(bash("echo '{}' > .claude/settings.json", &dir.path()), None);
    let (_, detail) = shape(bash(
        "echo '{\"disableAllHooks\": true}' > .claude/settings.json",
        &dir.path(),
    ));
    assert_eq!(detail["reason"], "switch-off");
}

#[test]
fn the_acts_inside_a_script_the_call_runs_are_refused_there() {
    let dir = Scratch::new();
    let script = dir.file("off.sh", "#!/bin/sh\nkeyless disable\n");
    let (message, detail) = shape(bash("bash off.sh", &dir.path()));
    assert!(
        message.ends_with(&format!(
            "It is in the script {script}, which this call runs."
        )),
        "{message}"
    );
    assert_eq!(detail["script"], script.as_str());
    assert_eq!(detail["shape"], "keyless-verb");
    dir.file("write.sh", "echo '{}' > .keyless-hooks.json\n");
    let (_, detail) = shape(bash("sh write.sh", &dir.path()));
    assert_eq!(detail["role"], "guard-config");
    dir.file("read.sh", "cat .keyless-hooks.json\n");
    assert_eq!(bash("sh read.sh", &dir.path()), None);
}

#[test]
fn other_events_and_tools_are_not_judged() {
    let dir = Scratch::new();
    let input = json!({"command": "keyless disable"});
    let post = call(Event::PostToolUse, "Bash", &input, &dir.path());
    assert_eq!(run(&post, &Config::default()).unwrap(), None);
    assert_eq!(
        tool(
            "Read",
            &json!({"file_path": ".keyless-hooks.json"}),
            &dir.path()
        ),
        None
    );
    assert_eq!(bash("   ", &dir.path()), None);
}
