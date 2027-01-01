//! `keyless setup` over an install the Python pack made, driven against the
//! built binary on a scratch home: each old entry shape is replaced by the
//! binary's pointer, a second run has nothing to do, a forwarder script is
//! named and never edited, and `uninstall` takes back exactly the pointers the
//! migration recorded.

mod support;

use std::path::PathBuf;
use std::process::{Command, Output};

use support::{flat, keyless_command_at, scratch, terminal};

/// A scratch machine whose agent directory is named by `CLAUDE_CONFIG_DIR`,
/// so the resolver's own rule decides where setup writes.
struct Machine {
    root: PathBuf,
}

impl Machine {
    fn with_settings(tag: &str, settings: &str) -> Machine {
        let machine = Machine { root: scratch(tag) };
        std::fs::create_dir_all(machine.home()).expect("mkdir home");
        std::fs::create_dir_all(machine.claude()).expect("mkdir claude");
        std::fs::write(machine.settings(), settings).expect("write settings");
        machine
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// Deliberately NOT `~/.claude`: setup has to find it through
    /// `CLAUDE_CONFIG_DIR`, or it writes a file the harness never opens.
    fn claude(&self) -> PathBuf {
        self.root.join("claude-config")
    }

    fn settings(&self) -> PathBuf {
        self.claude().join("settings.json")
    }

    fn receipt(&self) -> PathBuf {
        self.root
            .join("xdg-state")
            .join("keyless")
            .join("setup-receipt.json")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = keyless_command_at(&self.home());
        command
            .args(args)
            .arg("--config")
            .arg(self.root.join("config.json"))
            .arg("--audit")
            .arg(self.root.join("audit.jsonl"))
            .env("CLAUDE_CONFIG_DIR", self.claude())
            .env_remove("KEYLESS_CLAUDE_DIR")
            .env("XDG_CONFIG_HOME", self.root.join("xdg-config"))
            .env("XDG_STATE_HOME", self.root.join("xdg-state"))
            // The pointer names the binary under test, wherever PATH would
            // otherwise find another `keyless`.
            .env("PATH", "/usr/bin:/bin")
            .env("NO_COLOR", "1")
            .env("KEYLESS_ASCII", "1");
        command
    }

    fn setup(&self) -> Output {
        self.command(&["setup", "--store", "keychain", "--yes"])
            .output()
            .expect("the binary must run")
    }

    fn uninstall(&self) -> (i32, String) {
        let term = terminal::start(self.command(&["uninstall"]));
        term.await_output("Type `uninstall` to continue");
        term.type_line("uninstall");
        term.finish()
    }

    fn settings_text(&self) -> String {
        std::fs::read_to_string(self.settings()).expect("settings")
    }

    fn settings_json(&self) -> serde_json::Value {
        serde_json::from_str(&self.settings_text()).expect("settings parse")
    }
}

fn out(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_keyless")
}

fn pointer(event: &str) -> String {
    format!(
        "{} hook {event} --agent claude-code --registered-timeout 60",
        bin()
    )
}

/// Settings registering `command` on both guard events, as an install by the
/// Python pack did, beside a handler and a setting of somebody else's.
fn python_install(command: &str) -> String {
    let command = serde_json::to_string(command).expect("quote");
    format!(
        r#"{{
  "model": "opus",
  "hooks": {{
    "PreToolUse": [{{"matcher": "", "hooks": [
      {{"type": "command", "command": {command}, "timeout": 10}},
      {{"type": "command", "command": "/theirs/audit-every-call"}}
    ]}}],
    "PostToolUse": [{{"hooks": [{{"type": "command", "command": {command}, "timeout": 10}}]}}]
  }}
}}"#
    )
}

#[test]
fn every_python_entry_shape_migrates_to_the_pointer_and_uninstall_takes_it_back() {
    let shapes = [
        ("python3", "python3 /src/keyless/hooks/keyless_hook.py"),
        (
            "python3-limit",
            "python3 /src/keyless/hooks/keyless_hook.py --registered-timeout 60",
        ),
        (
            "wrapper",
            "/usr/local/bin/warmhook python3 \"${HOME}/src/keyless/hooks/keyless_hook.py\"",
        ),
        (
            "shell-program",
            "w=/x; [ -x \"$w\" ] || w=python3; exec \"$w\" /k/hooks/keyless_hook.py",
        ),
        (
            "warm-launcher",
            "w=\"${CLAUDE_CONFIG_DIR:-$HOME/.claude}/tools/warmhook/bin/warmhook\"; [ -x \"$w\" ] || w=python3; exec \"$w\" \"${HOME}/projects/keyless/hooks/keyless_hook.py\"",
        ),
    ];
    for (tag, command) in shapes {
        let machine = Machine::with_settings(&format!("migrate-{tag}"), &python_install(command));
        let first = machine.setup();
        let text = out(&first);
        assert!(first.status.success(), "{tag}: setup failed:\n{text}");

        let settings = machine.settings_json();
        let pre = &settings["hooks"]["PreToolUse"][0];
        assert_eq!(
            pre["matcher"], "",
            "{tag}: the group was not kept:\n{settings:#}"
        );
        assert_eq!(pre["hooks"][0]["command"], pointer("pre-tool-use"), "{tag}");
        assert_eq!(pre["hooks"][0]["timeout"], 60, "{tag}");
        assert_eq!(
            pre["hooks"][1]["command"], "/theirs/audit-every-call",
            "{tag}"
        );
        assert_eq!(
            settings["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
            pointer("post-tool-use"),
            "{tag}"
        );
        assert_eq!(
            settings["hooks"]["SessionStart"][0]["hooks"][0]["command"],
            format!("{} guide --session-start --agent claude-code", bin()),
            "{tag}"
        );
        assert_eq!(settings["model"], "opus", "{tag}");
        assert!(
            !machine.settings_text().contains("keyless_hook.py"),
            "{tag}: a Python entry survived:\n{}",
            machine.settings_text()
        );
        assert!(
            flat(&text).contains("replaced the PreToolUse entry that ran the Python pack"),
            "{tag}: setup did not say what it replaced:\n{text}"
        );

        // Idempotent: the second run says so and writes nothing.
        let after_first = machine.settings_text();
        let second = out(&machine.setup());
        assert!(second.contains("nothing to do"), "{tag}:\n{second}");
        assert_eq!(
            machine.settings_text(),
            after_first,
            "{tag}: the second run rewrote the file"
        );

        // Exact: the migrated pointers go, and everything that was not
        // keyless's stays.
        let (code, removed) = machine.uninstall();
        assert_eq!(code, 0, "{tag}:\n{removed}");
        let after = machine.settings_json();
        assert_eq!(
            after["hooks"]["PreToolUse"][0]["hooks"],
            serde_json::json!([{"type": "command", "command": "/theirs/audit-every-call"}]),
            "{tag}: uninstall was not exact:\n{after:#}"
        );
        assert!(
            after["hooks"].get("PostToolUse").is_none(),
            "{tag}:\n{after:#}"
        );
        assert!(
            after["hooks"].get("SessionStart").is_none(),
            "{tag}:\n{after:#}"
        );
        assert!(after.get("permissions").is_none(), "{tag}:\n{after:#}");
        assert_eq!(after["model"], "opus", "{tag}");
    }
}

#[test]
fn a_forwarder_script_is_named_with_its_line_and_never_edited() {
    let machine = Machine::with_settings("migrate-forwarder", "{}");
    let script = machine.root.join("pre.sh");
    let body = "#!/bin/sh\n# runs the pack\npython3 /src/keyless/hooks/keyless_hook.py\n";
    std::fs::write(&script, body).expect("write forwarder");
    let settings = format!(
        r#"{{"hooks": {{"PreToolUse": [{{"hooks": [{{"type": "command", "command": "sh {}", "timeout": 30}}]}}]}}}}"#,
        script.display()
    );
    std::fs::write(machine.settings(), &settings).expect("write settings");

    let text = out(&machine.setup());
    assert_eq!(std::fs::read_to_string(&script).expect("read"), body);
    let after = machine.settings_json();
    assert_eq!(
        after["hooks"]["PreToolUse"],
        serde_json::json!([{"hooks": [{"type": "command", "command": format!("sh {}", script.display()), "timeout": 30}]}]),
        "the forwarder's registration was edited:\n{after:#}"
    );
    assert!(
        flat(&text).contains(&format!("{}, line 3", script.display())),
        "the forwarder was not named with its line:\n{text}"
    );
    assert!(flat(&text).contains(&pointer("pre-tool-use")), "{text}");
}

#[test]
fn a_settings_file_that_does_not_parse_is_refused_and_left_alone() {
    let machine = Machine::with_settings("migrate-unparseable", "{ \"hooks\": ");
    let output = machine.setup();
    let text = out(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert_eq!(machine.settings_text(), "{ \"hooks\": ");
    assert!(flat(&text).contains("is not valid JSON"), "{text}");
    assert!(
        !machine.receipt().exists()
            || !std::fs::read_to_string(machine.receipt())
                .expect("receipt")
                .contains("PreToolUse"),
        "the receipt claims an event in a file nothing was written to"
    );
}
