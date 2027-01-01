//! The one path rule (`src/paths/resolve.rs`), driven through the binaries
//! and the Python engine that depend on it.
//!
//! The rule's own table is tested in both languages beside each copy. These
//! hold what the table cannot: that every reader actually goes through it.
//!
//! - #142: `keyless disable` writes the guards' switch under a custom
//!   `XDG_CONFIG_HOME`, and BOTH engines then read it, each with a control
//!   showing the same engine acting while the switch is absent.
//! - #132: `keyless setup`, given no `--claude-dir`, installs into
//!   `$CLAUDE_CONFIG_DIR`, the directory Claude Code reads.
//! - `keyless doctor` names every resolved path and what chose it.
//!
//! Every run starts from an empty environment holding only what the case
//! names, so nothing here can reach the developer's own files.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use support::{scratch, terminal};

const BIN: &str = env!("CARGO_BIN_EXE_keyless");

/// A scratch machine: a home, an XDG config home and an XDG state home that
/// are deliberately NOT under the home, and a project holding a `.env`.
struct Machine {
    root: PathBuf,
}

impl Machine {
    fn new(tag: &str) -> Machine {
        let machine = Machine { root: scratch(tag) };
        for dir in [
            machine.home(),
            machine.xdg_config(),
            machine.xdg_state(),
            machine.project(),
        ] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        // The file is protected by its name; what it holds does not matter.
        std::fs::write(machine.project().join(".env"), "DEBUG=true\n").expect("write the .env");
        machine
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn xdg_config(&self) -> PathBuf {
        self.root.join("xdg-config")
    }

    fn xdg_state(&self) -> PathBuf {
        self.root.join("xdg-state")
    }

    fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    /// Where the rule puts the switch on this machine.
    fn switch(&self) -> PathBuf {
        self.xdg_config().join("keyless").join("hooks.json")
    }

    fn decisions(&self) -> PathBuf {
        self.xdg_state()
            .join("keyless")
            .join("hook-decisions.jsonl")
    }

    fn rows(&self) -> usize {
        std::fs::read_to_string(self.decisions())
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }

    fn command(&self, program: impl AsRef<std::ffi::OsStr>, extra: &[(&str, &Path)]) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.xdg_config())
            .env("XDG_STATE_HOME", self.xdg_state())
            .env("NO_COLOR", "1")
            .env("KEYLESS_ASCII", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        for (name, value) in extra {
            command.env(name, value);
        }
        command
    }

    fn keyless(&self, args: &[&str], extra: &[(&str, &Path)]) -> Output {
        self.command(BIN, extra)
            .args(args)
            .arg("--config")
            .arg(self.root.join("config.json"))
            .arg("--audit")
            .arg(self.root.join("audit.jsonl"))
            .output()
            .expect("the binary runs")
    }

    fn payload(&self) -> String {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "cat .env"},
            "cwd": self.project(),
            "session_id": "paths-resolved",
        })
        .to_string()
    }

    fn feed(&self, mut command: Command) -> Output {
        use std::io::Write;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the engine starts");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(self.payload().as_bytes())
            .expect("write the payload");
        child.wait_with_output().expect("the engine ends")
    }

    /// The Python engine on `cat .env` in the project.
    fn python_engine(&self) -> Output {
        let hook = Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks/keyless_engine.py");
        let mut command = self.command("python3", &[]);
        command.arg(hook);
        self.feed(command)
    }

    /// `keyless hook`, with the debug build's always-panicking check registered
    /// so that a running engine leaves one `error` row and an engine switched
    /// off leaves none.
    fn rust_engine(&self) -> Output {
        let mut command = self.command(BIN, &[]);
        command
            .args(["hook", "pre-tool-use", "--agent", "claude-code"])
            .env("KEYLESS_HOOK_TEST_PANICKING_CHECK", "1");
        self.feed(command)
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_switch_written_by_disable_under_a_custom_xdg_config_home_is_read_by_both_engines() {
    let machine = Machine::new("paths-switch-xdg");

    // Controls: with no switch, each engine acts on the call.
    let python = machine.python_engine();
    assert!(
        String::from_utf8_lossy(&python.stdout).contains("\"deny\""),
        "control: the Python engine did not refuse `cat .env`: {}",
        text(&python)
    );
    let rust = machine.rust_engine();
    assert_eq!(rust.status.code(), Some(0), "{}", text(&rust));
    let control_rows = machine.rows();
    assert!(
        control_rows >= 1,
        "control: the Rust engine ran no check, so its silence below would prove nothing"
    );

    // `disable` asks a person at a terminal; answer it the way they would.
    let mut command = machine.command(BIN, &[]);
    command
        .arg("disable")
        .arg("--config")
        .arg(machine.root.join("config.json"))
        .arg("--audit")
        .arg(machine.root.join("audit.jsonl"));
    let term = terminal::start(command);
    term.await_output("Type `disable` to continue");
    term.type_line("disable");
    let (code, said) = term.finish();
    assert_eq!(code, 0, "{said}");
    assert!(
        machine.switch().is_file(),
        "disable did not write {}:\n{said}",
        machine.switch().display()
    );
    assert!(
        !machine.home().join(".config").exists(),
        "disable wrote under ~/.config although XDG_CONFIG_HOME names elsewhere"
    );

    let python = machine.python_engine();
    assert!(
        python.stdout.is_empty(),
        "the Python engine did not read the switch disable wrote: {}",
        text(&python)
    );
    let rust = machine.rust_engine();
    assert!(rust.stdout.is_empty(), "{}", text(&rust));
    assert_eq!(
        machine.rows(),
        control_rows,
        "the Rust engine ran a check with the guards switched off"
    );
}

#[test]
fn setup_honours_claude_config_dir() {
    let machine = Machine::new("paths-claude-config-dir");
    let claude = machine.root.join("claude-work");
    std::fs::create_dir_all(&claude).expect("mkdir");
    std::fs::write(claude.join("settings.json"), "{}").expect("write settings");

    let output = machine.keyless(
        &["setup", "--store", "keychain", "--yes"],
        &[("CLAUDE_CONFIG_DIR", &claude)],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
    let settings: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(claude.join("settings.json")).expect("read settings"),
    )
    .expect("settings parse");
    assert!(
        settings["hooks"]["PreToolUse"].is_array(),
        "setup did not register the guards in $CLAUDE_CONFIG_DIR/settings.json:\n{settings}\n{}",
        text(&output)
    );
    assert!(
        !machine.home().join(".claude").exists(),
        "setup wrote into ~/.claude, which Claude Code does not read here"
    );
    assert!(
        text(&output).contains(&claude.join("settings.json").display().to_string()),
        "setup did not name the settings file it wrote:\n{}",
        text(&output)
    );
}

#[test]
fn doctor_reports_the_resolved_paths() {
    let machine = Machine::new("paths-doctor");
    let claude = machine.root.join("claude-work");
    let output = machine.keyless(&["doctor"], &[("CLAUDE_CONFIG_DIR", &claude)]);
    let said = text(&output);
    assert!(said.contains("PATHS"), "{said}");
    let expect = [
        (machine.switch(), "set by $XDG_CONFIG_HOME"),
        (machine.decisions(), "set by $XDG_STATE_HOME"),
        (
            machine.xdg_state().join("keyless/setup-receipt.json"),
            "set by $XDG_STATE_HOME",
        ),
        (claude.join("settings.json"), "set by $CLAUDE_CONFIG_DIR"),
        (machine.root.join("config.json"), "set by --config"),
        (machine.root.join("audit.jsonl"), "set by --audit"),
    ];
    // `note` wraps a long line, so the report is read with its wrapping undone.
    let joined = said.split_whitespace().collect::<Vec<_>>().join(" ");
    for (path, why) in expect {
        let line = format!("{}, {why}", path.display());
        assert!(
            joined.contains(&line),
            "doctor did not report `{line}`:\n{said}"
        );
    }
}

#[test]
fn the_claude_dir_flag_outranks_claude_config_dir() {
    let machine = Machine::new("paths-claude-dir-flag");
    let named = machine.root.join("claude-named");
    let flagged = machine.root.join("claude-flagged");
    for dir in [&named, &flagged] {
        std::fs::create_dir_all(dir).expect("mkdir");
        std::fs::write(dir.join("settings.json"), "{}").expect("write settings");
    }
    let output = machine.keyless(
        &[
            "setup",
            "--store",
            "keychain",
            "--yes",
            "--claude-dir",
            flagged.to_str().expect("utf-8"),
        ],
        &[("CLAUDE_CONFIG_DIR", &named)],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
    let read = |dir: &Path| std::fs::read_to_string(dir.join("settings.json")).expect("read");
    assert!(read(&flagged).contains("PreToolUse"), "{}", text(&output));
    assert_eq!(
        read(&named),
        "{}",
        "setup wrote where --claude-dir did not point"
    );
}
