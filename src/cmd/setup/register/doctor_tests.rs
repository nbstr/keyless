//! Doctor's pointer rows against scratch settings files and a stand-in
//! binary: a shell script named `keyless` whose answers each case chooses.

// debt: one file for every pointer row, all sharing the `Case` fixture.
//       Upgrade trigger: a second fixture, or the CODE count passes 290.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::cmd::receipt::ClaudeRecord;
use crate::cmd::status::Mark;

use super::super::Found;
use super::{Probe, rows_with};

struct Case {
    dir: PathBuf,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Case {
    fn new(tag: &str) -> Case {
        let dir = std::env::temp_dir().join(format!(
            "keyless-register-doctor-{}-{tag}-{}",
            std::process::id(),
            format!("{:?}", std::thread::current().id()).replace(['(', ')'], "")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("claude")).expect("dir");
        Case { dir }
    }

    fn found(&self) -> Found {
        Found {
            dir: self.dir.join("claude"),
            settings: self.dir.join("claude").join("settings.json"),
        }
    }

    /// A stand-in `keyless` answering `--version` as this build does, and
    /// `hook` and `guide` with `hook_out` and `guide_out`.
    fn binary(&self, hook_out: &str, guide_out: &str) -> PathBuf {
        let bin = self.dir.join("bin").join("keyless");
        std::fs::create_dir_all(bin.parent().expect("parent")).expect("dir");
        let script = format!(
            "#!/bin/sh\ncat > /dev/null\ncase \"$1\" in\n--version) echo 'keyless {}' ;;\nhook) printf '%s' '{hook_out}' ;;\nguide) printf '%s' '{guide_out}' ;;\nesac\n",
            env!("CARGO_PKG_VERSION")
        );
        std::fs::write(&bin, script).expect("write");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        bin
    }

    fn settings(&self, text: &str) {
        std::fs::write(self.found().settings, text).expect("settings");
    }

    fn rows(
        &self,
        bin: &Path,
        run: bool,
        recorded: Option<&ClaudeRecord>,
    ) -> Vec<(Mark, &'static str, String)> {
        rows_with(&self.found(), bin, None, Probe { run, recorded })
            .into_iter()
            .map(|row| (row.mark, row.state, row.detail))
            .collect()
    }
}

const DENY: &str = r#"{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "no"}}"#;
const GUIDE: &str = r#"{"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "the guide"}}"#;

fn pointers(bin: &Path, timeout: u64) -> String {
    let b = bin.display();
    format!(
        r#"{{"hooks": {{
            "PreToolUse": [{{"hooks": [{{"type": "command", "command": "{b} hook pre-tool-use --agent claude-code --registered-timeout {timeout}", "timeout": {timeout}}}]}}],
            "PostToolUse": [{{"hooks": [{{"type": "command", "command": "{b} hook post-tool-use --agent claude-code --registered-timeout {timeout}", "timeout": {timeout}}}]}}],
            "SessionStart": [{{"hooks": [{{"type": "command", "command": "{b} guide --session-start --agent claude-code", "timeout": 10}}]}}]
        }}}}"#
    )
}

#[test]
fn healthy_pointers_are_proven_by_running_them() {
    let case = Case::new("healthy");
    let bin = case.binary(DENY, GUIDE);
    case.settings(&pointers(&bin, 60));
    let rows = case.rows(&bin, true, None);
    let proven: Vec<_> = rows
        .iter()
        .filter(|(mark, _, _)| *mark == Mark::Proven)
        .collect();
    assert_eq!(proven.len(), 2, "{rows:#?}");
    assert!(
        rows.iter().all(|(mark, _, _)| !mark.is_problem()),
        "{rows:#?}"
    );
}

#[test]
fn a_guard_that_lets_the_synthetic_read_through_is_broken() {
    // Nothing, an empty object, and advice that lets the call run: none of
    // them is a refusal or a rewrite.
    let case = Case::new("silent");
    for answer in [
        "",
        "{}",
        r#"{"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "x"}}"#,
    ] {
        let bin = case.binary(answer, GUIDE);
        case.settings(&pointers(&bin, 60));
        let rows = case.rows(&bin, true, None);
        assert!(
            rows.iter().any(|(mark, _, detail)| *mark == Mark::Broken
                && detail.starts_with("PreToolUse: run as written")),
            "{answer}: {rows:#?}"
        );
    }
    let bin = case.binary("", GUIDE);
    // Not run, it is not judged at all.
    let unrun = case.rows(&bin, false, None);
    assert!(
        unrun.iter().all(|(mark, _, _)| !mark.is_problem()),
        "{unrun:#?}"
    );
}

#[test]
fn a_pointer_naming_a_binary_that_is_gone_is_broken() {
    let case = Case::new("gone");
    let bin = case.binary(DENY, GUIDE);
    case.settings(&pointers(&case.dir.join("nowhere").join("keyless"), 60));
    let rows = case.rows(&bin, true, None);
    let broken: Vec<_> = rows
        .iter()
        .filter(|(mark, _, _)| *mark == Mark::Broken)
        .collect();
    assert_eq!(broken.len(), 3, "{rows:#?}");
    assert!(broken[0].2.contains("exits 127"), "{rows:#?}");
}

#[test]
fn an_old_limit_on_a_pointer_is_stale() {
    let case = Case::new("limit");
    let bin = case.binary(DENY, GUIDE);
    case.settings(&pointers(&bin, 10));
    let rows = case.rows(&bin, false, None);
    let stale = rows
        .iter()
        .filter(|(_, state, _)| *state == "stale")
        .count();
    assert_eq!(stale, 2, "{rows:#?}");
}

#[test]
fn a_recorded_pointer_somebody_removed_names_restore() {
    let case = Case::new("removed");
    let bin = case.binary(DENY, GUIDE);
    case.settings("{}");
    let record = ClaudeRecord {
        events: vec!["PostToolUse".into()],
        ..ClaudeRecord::default()
    };
    let rows = rows_with(
        &case.found(),
        &bin,
        None,
        Probe {
            run: false,
            recorded: Some(&record),
        },
    );
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0].state, "absent");
    assert!(
        rows[0]
            .action
            .as_deref()
            .is_some_and(|a| a.contains("--restore"))
    );
    // Without a record the same file says nothing: nothing was removed.
    assert!(case.rows(&bin, false, None).is_empty());
}

#[test]
fn disable_all_hooks_in_either_layer_is_broken() {
    let case = Case::new("switch");
    let bin = case.binary(DENY, GUIDE);
    case.settings("{}");
    std::fs::write(
        case.found().dir.join("settings.local.json"),
        r#"{"disableAllHooks": true}"#,
    )
    .expect("write");
    let rows = case.rows(&bin, false, None);
    assert!(
        rows.iter()
            .any(|(mark, _, detail)| *mark == Mark::Broken && detail.contains("disableAllHooks")),
        "{rows:#?}"
    );
}

#[test]
fn a_forwarder_running_the_pack_is_named_red() {
    let case = Case::new("forwarder");
    let bin = case.binary(DENY, GUIDE);
    let script = case.dir.join("pre.sh");
    std::fs::write(&script, "#!/bin/sh\npython3 /k/hooks/keyless_hook.py\n").expect("write");
    case.settings(&format!(
        r#"{{"hooks": {{"PreToolUse": [{{"hooks": [{{"type": "command", "command": "sh {}"}}]}}]}}}}"#,
        script.display()
    ));
    let rows = case.rows(&bin, false, None);
    assert!(
        rows.iter().any(|(mark, _, detail)| *mark == Mark::Broken
            && detail.contains(&format!("{}, line 2", script.display()))),
        "{rows:#?}"
    );
}

#[test]
fn another_build_of_the_same_version_is_named_and_a_copy_is_not() {
    let case = Case::new("builds");
    let bin = case.binary(DENY, GUIDE);
    let bytes = std::fs::read(&bin).expect("read");

    // A byte-for-byte copy at another path is this binary.
    let copy = case.dir.join("copy").join("keyless");
    std::fs::create_dir_all(copy.parent().expect("parent")).expect("dir");
    std::fs::write(&copy, &bytes).expect("write");
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    case.settings(&pointers(&copy, 60));
    let rows = case.rows(&bin, false, None);
    assert!(
        rows.iter().all(|(_, state, _)| *state != "stale"),
        "{rows:#?}"
    );

    // Another build answering the same `--version` is not (#231).
    let other = case.dir.join("other").join("keyless");
    std::fs::create_dir_all(other.parent().expect("parent")).expect("dir");
    let mut changed = bytes.clone();
    changed.extend_from_slice(b"# another build\n");
    std::fs::write(&other, changed).expect("write");
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    case.settings(&pointers(&other, 60));
    let rows = case.rows(&bin, false, None);
    let stale: Vec<_> = rows
        .iter()
        .filter(|(_, state, detail)| *state == "stale" && detail.contains("another build"))
        .collect();
    assert_eq!(stale.len(), 3, "{rows:#?}");
}

#[test]
fn a_forwarder_beside_a_pointer_is_still_named_red() {
    let case = Case::new("forwarder-beside");
    let bin = case.binary(DENY, GUIDE);
    let script = case.dir.join("post.sh");
    std::fs::write(&script, "#!/bin/sh\npython3 /k/hooks/keyless_hook.py\n").expect("write");
    let b = bin.display();
    case.settings(&format!(
        r#"{{"hooks": {{"PostToolUse": [
            {{"hooks": [{{"type": "command", "command": "{b} hook post-tool-use --agent claude-code --registered-timeout 60", "timeout": 60}}]}},
            {{"hooks": [{{"type": "command", "command": "sh {}"}}]}}
        ]}}}}"#,
        script.display()
    ));
    let rows = case.rows(&bin, false, None);
    assert!(
        rows.iter().any(|(mark, _, detail)| *mark == Mark::Broken
            && detail.contains(&format!("{}, line 2", script.display()))),
        "{rows:#?}"
    );
}
