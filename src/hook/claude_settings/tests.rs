//! What a settings document holds of keyless, and when a write takes it away.

use std::collections::BTreeSet;

use super::{
    Reason, holds_keyless, is_settings_path, judge, looks_like_settings_path, names_switch, shlex,
};
use crate::hook::pyos::Host;

const HOOKED: &str = r#"{"model": "x", "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "/opt/homebrew/bin/keyless hook pre-tool-use --agent claude-code", "timeout": 10}]}]}, "permissions": {"deny": ["Bash(op read:*)", "Read(mine)"]}}"#;

fn recorded() -> BTreeSet<String> {
    ["Bash(op read:*)".to_owned()].into_iter().collect()
}

#[test]
fn an_unrelated_edit_keeps_everything() {
    let after = HOOKED.replace("\"model\": \"x\"", "\"model\": \"y\"");
    assert_eq!(judge(HOOKED, &after, &recorded()), None);
    let mine_gone = HOOKED.replace(", \"Read(mine)\"", "");
    assert_eq!(
        judge(HOOKED, &mine_gone, &recorded()),
        None,
        "a rule nobody recorded"
    );
}

#[test]
fn a_hook_entry_dropped_or_changed_is_refused() {
    let dropped = r#"{"model": "x", "permissions": {"deny": ["Bash(op read:*)"]}}"#;
    assert_eq!(judge(HOOKED, dropped, &recorded()), Some(Reason::HookEntry));
    let shorter = HOOKED.replace("\"timeout\": 10", "\"timeout\": 1");
    assert_eq!(
        judge(HOOKED, &shorter, &recorded()),
        Some(Reason::HookEntry)
    );
    let float = HOOKED.replace("\"timeout\": 10", "\"timeout\": 10.0");
    assert_eq!(judge(HOOKED, &float, &recorded()), Some(Reason::HookEntry));
    let matcher = HOOKED.replace("[{\"hooks\"", "[{\"matcher\": \"Bash\", \"hooks\"");
    assert_eq!(
        judge(HOOKED, &matcher, &recorded()),
        Some(Reason::HookEntry)
    );
    assert_eq!(
        judge(HOOKED, "{ broken", &recorded()),
        Some(Reason::HookEntry)
    );
}

#[test]
fn a_recorded_deny_rule_dropped_is_refused() {
    let after = HOOKED.replace("\"Bash(op read:*)\", ", "");
    assert_eq!(judge(HOOKED, &after, &recorded()), Some(Reason::DenyRule));
}

#[test]
fn the_switch_turned_on_is_refused_in_any_truthy_spelling() {
    for value in ["true", "\"true\"", "1", "{}"] {
        let after = format!(r#"{{"disableAllHooks": {value}}}"#);
        assert_eq!(
            judge("{}", &after, &recorded()),
            Some(Reason::SwitchOff),
            "{value}"
        );
        assert_eq!(
            judge(&after, &after, &recorded()),
            None,
            "unchanged {value}"
        );
    }
    for value in ["false", "null"] {
        let after = format!(r#"{{"disableAllHooks": {value}}}"#);
        assert_eq!(judge("{}", &after, &recorded()), None, "{value}");
    }
}

#[test]
fn holding_and_naming() {
    assert!(holds_keyless(HOOKED, &recorded()));
    assert!(holds_keyless(
        r#"{"permissions": {"deny": ["Bash(op read:*)"]}}"#,
        &recorded()
    ));
    assert!(!holds_keyless(
        r#"{"permissions": {"deny": ["Read(mine)"]}}"#,
        &recorded()
    ));
    assert!(!holds_keyless(
        r#"{"hooks": {"Stop": [{"hooks": [{"command": "echo hello"}]}]}}"#,
        &recorded()
    ));
    assert!(
        holds_keyless(
            r#"{"hooks": {"Stop": [{"hooks": [{"command": "echo keyless"}]}]}}"#,
            &recorded()
        ),
        "any word naming the program"
    );
    assert!(holds_keyless(
        r#"{"hooks": {"Stop": [{"hooks": [{"command": "python3 /x/keyless_hook.py"}]}]}}"#,
        &recorded()
    ));
    assert!(names_switch("echo '\"disable'All'Hooks\": true'"));
    assert!(!names_switch("echo hooks"));
}

#[test]
fn where_settings_files_are() {
    let host = Host {
        home_var: Some("/h".into()),
        cwd: Some("/".into()),
    };
    assert!(is_settings_path("/p/.claude/settings.json", &[], &host));
    assert!(is_settings_path(
        "/p/.claude/settings.local.json",
        &[],
        &host
    ));
    assert!(!is_settings_path("/p/claude/settings.json", &[], &host));
    assert!(is_settings_path(
        "/dots/s.json",
        &["/dots/s.json".to_owned()],
        &host
    ));
    assert!(looks_like_settings_path("\"$HOME/.claude/settings.json\""));
    assert!(!looks_like_settings_path("settings.json"));
}

#[test]
fn shlex_splits_as_python_does() {
    assert_eq!(
        shlex::split("a 'b c' \"d\\\"e\" f\\ g ''"),
        Some(vec![
            "a".into(),
            "b c".into(),
            "d\"e".into(),
            "f g".into(),
            String::new()
        ])
    );
    assert_eq!(shlex::split("\"a\\b\""), Some(vec!["a\\b".into()]));
    assert_eq!(
        shlex::split("\"a\\\\b\""),
        Some(vec!["a\\b".into()]),
        "an escaped backslash"
    );
    assert_eq!(shlex::split("'open"), None);
    assert_eq!(shlex::split("trailing\\"), None);
}

#[test]
fn every_pointer_setup_writes_is_a_keyless_handler() {
    use crate::cmd::setup::register::pointer::Pointer;
    // The commands setup itself builds, so a pointer setup starts writing in
    // another shape cannot slip out from under KL-SWITCH unnoticed. A path
    // with a space is written quoted, and still names the binary.
    for bin in ["/opt/homebrew/bin/keyless", "/opt/a b/bin/keyless"] {
        for pointer in Pointer::ALL {
            let command = pointer.command(std::path::Path::new(bin), pointer.seconds());
            let doc = serde_json::json!({"hooks": {pointer.event(): [{"hooks": [
                {"type": "command", "command": command, "timeout": pointer.seconds()}
            ]}]}})
            .to_string();
            assert!(holds_keyless(&doc, &BTreeSet::new()), "{command}");
            assert_eq!(
                judge(&doc, "{}", &BTreeSet::new()),
                Some(Reason::HookEntry),
                "dropping `{command}`"
            );
        }
    }
}
