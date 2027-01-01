//! Engine selection and shadow mode, at the process boundary.
//!
//! Each case runs `keyless hook` on a temporary `HOME` with a pack directory of
//! its own, named through `KEYLESS_PACK_DIR` or the setup receipt. The Python
//! engine in that pack is either the repository's own (its `hooks/` linked in)
//! or a fake that answers with fixed bytes, fails, or sleeps, so each rule is
//! driven by an engine whose answer the test knows.
//!
//! What "the Rust engine decided" means is measured, not assumed: the same
//! payload is run with `"engine": "rust"` and the answers must be equal.

mod hook_support;

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use hook_support::{Sandbox, payload};
use serde_json::{Value, json};

const ARGS: [&str; 5] = [
    "pre-tool-use",
    "--agent",
    "claude-code",
    "--registered-timeout",
    "60",
];

/// Bytes no `serde_json` writer produces: a space before a colon, two after a
/// comma, a trailing newline. Equal bytes on stdout are Python's bytes.
const FAKE_ANSWER: &str = "{\"hookSpecificOutput\" :  {\"hookEventName\": \"PreToolUse\",  \"additionalContext\": \"fake python\"}}\n";

/// A call whose slow engine sleeps 30 s, under a 2 s registration, ends well
/// before the sleep would: what is proved is that the slow engine is not
/// waited on. The registered limit itself is not the bound, because the
/// queue runs this suite on a loaded host where process start alone has
/// cost tens of milliseconds past it.
const SLOW_BOUND: Duration = Duration::from_secs(10);

struct Case {
    sandbox: Sandbox,
}

impl Case {
    fn new(tag: &str) -> Self {
        let case = Case {
            sandbox: Sandbox::new(&format!("engines-{tag}")),
        };
        std::fs::create_dir_all(case.work()).unwrap();
        std::fs::write(
            case.work().join(".env"),
            "API_TOKEN=placeholder\nREGION=eu\n",
        )
        .unwrap();
        case
    }

    fn root(&self) -> &Path {
        &self.sandbox.root
    }

    fn work(&self) -> PathBuf {
        self.root().join("work")
    }

    fn pack(&self) -> PathBuf {
        self.root().join("pack")
    }

    /// Where a fake engine leaves its traces.
    fn marker(&self, name: &str) -> PathBuf {
        self.root().join(name)
    }

    fn hooks_json(&self, value: &Value) {
        std::fs::write(self.root().join("hooks.json"), value.to_string()).unwrap();
    }

    /// The pack's `hooks/` is the repository's: the real Python engine.
    fn real_engine(&self) {
        std::fs::create_dir_all(self.pack()).unwrap();
        std::os::unix::fs::symlink(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks"),
            self.pack().join("hooks"),
        )
        .unwrap();
    }

    /// A fake `hooks/<file>` running `body` after recording its argv and pid.
    fn fake(&self, file: &str, body: &str) {
        let hooks = self.pack().join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let script = format!(
            "import os, sys, time\n\
             open({argv:?}, 'w').write(' '.join(sys.argv[1:]))\n\
             open({pid:?}, 'w').write(str(os.getpid()))\n\
             sys.stdin.read()\n{body}\n",
            argv = self.marker("argv").display().to_string(),
            pid = self.marker("pid").display().to_string(),
        );
        std::fs::write(hooks.join(file), script).unwrap();
    }

    fn fake_engine(&self, body: &str) {
        self.fake("keyless_engine.py", body);
    }

    fn read_env(&self) -> Vec<u8> {
        payload(
            "PreToolUse",
            "Read",
            json!({"file_path": self.work().join(".env")}),
            &self.work().display().to_string(),
        )
    }

    fn benign(&self) -> Vec<u8> {
        payload(
            "PreToolUse",
            "Bash",
            json!({"command": "ls"}),
            &self.work().display().to_string(),
        )
    }

    fn run_with(&self, args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> (Output, Duration) {
        let pack = self.pack().display().to_string();
        let mut full = vec![
            ("KEYLESS_PACK_DIR", pack.as_str()),
            ("PYTHONDONTWRITEBYTECODE", "1"),
        ];
        full.extend_from_slice(env);
        let started = Instant::now();
        let out = self.sandbox.hook_with(args, stdin, &full);
        (out, started.elapsed())
    }

    fn run(&self, stdin: &[u8], env: &[(&str, &str)]) -> Output {
        let (out, _) = self.run_with(&ARGS, stdin, env);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        out
    }

    /// The Rust engine's answer to `stdin` in this sandbox, rows and views
    /// included, by running it with `"engine": "rust"` and putting the
    /// person's file back after.
    fn rust_answer(&self, stdin: &[u8]) -> Vec<u8> {
        let file = self.root().join("hooks.json");
        let before = std::fs::read(&file).ok();
        self.hooks_json(&json!({"engine": "rust"}));
        let out = self.run(stdin, &[]);
        match before {
            Some(bytes) => std::fs::write(&file, bytes).unwrap(),
            None => std::fs::remove_file(&file).unwrap(),
        }
        out.stdout
    }

    fn shadow_rows(&self) -> Vec<Value> {
        std::fs::read_to_string(self.sandbox.state().join("hook-shadow.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn counts(&self) -> Value {
        let text =
            std::fs::read_to_string(self.sandbox.state().join("hook-shadow-counts.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

#[test]
fn with_no_key_and_no_python_engine_the_rust_engine_decides() {
    let case = Case::new("none");
    let expected = case.rust_answer(&case.read_env());
    assert_eq!(
        json_of(&expected)["hookSpecificOutput"]["updatedInput"]["file_path"]
            .as_str()
            .map(|p| p.contains("keyless-hook-views")),
        Some(true),
        "the control: Rust rewrites this read"
    );
    for mode in [None, Some("python"), Some("shadow")] {
        if let Some(mode) = mode {
            case.hooks_json(&json!({"engine": mode}));
        }
        assert_eq!(case.run(&case.read_env(), &[]).stdout, expected, "{mode:?}");
    }
    assert!(case.shadow_rows().is_empty());
}

#[test]
fn python_mode_and_the_default_emit_the_python_engines_bytes_exactly() {
    let case = Case::new("python");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    for mode in [None, Some("python")] {
        if let Some(mode) = mode {
            case.hooks_json(&json!({"engine": mode}));
        }
        let out = case.run(&case.read_env(), &[]);
        assert_eq!(out.stdout, FAKE_ANSWER.as_bytes(), "{mode:?}");
    }
    // Run as its registration ran it, with the same limit.
    assert_eq!(
        std::fs::read_to_string(case.marker("argv")).unwrap(),
        "--registered-timeout 60.000"
    );
    // The Python engine's rows are the only rows: the binary wrote none.
    assert!(case.sandbox.rows().is_empty());
}

#[test]
fn the_receipt_names_the_pack_when_the_variable_does_not() {
    let case = Case::new("receipt");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    let receipt = case.root().join("receipt.json");
    std::fs::write(
        &receipt,
        json!({"version": 1, "pack_dir": case.pack()}).to_string(),
    )
    .unwrap();
    let mut command = case.sandbox.command(hook_support::BIN, &["hook"]);
    command.args(ARGS).env("KEYLESS_RECEIPT", &receipt);
    let out = hook_support::feed(command, &case.benign());
    assert_eq!(out.stdout, FAKE_ANSWER.as_bytes());
}

#[test]
fn rust_mode_never_starts_the_python_engine() {
    let case = Case::new("rust");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    case.hooks_json(&json!({"engine": "rust"}));
    let out = case.run(&case.benign(), &[]);
    assert!(out.stdout.is_empty());
    assert!(!case.marker("pid").exists());
}

#[test]
fn a_project_file_cannot_choose_the_engine() {
    let case = Case::new("project");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    let project = case.work().join(".keyless-hooks.json");
    // The person says rust; the project says python: rust.
    case.hooks_json(&json!({"engine": "rust"}));
    std::fs::write(&project, r#"{"engine": "python"}"#).unwrap();
    assert!(case.run(&case.benign(), &[]).stdout.is_empty());
    // The person says nothing; the project says rust: the default, python.
    std::fs::remove_file(case.root().join("hooks.json")).unwrap();
    std::fs::write(&project, r#"{"engine": "rust"}"#).unwrap();
    assert_eq!(case.run(&case.benign(), &[]).stdout, FAKE_ANSWER.as_bytes());
}

#[test]
fn a_stub_without_the_engine_is_never_run_and_the_rust_engine_answers_in_time() {
    let case = Case::new("stub");
    // The stub L5 ships executes `keyless hook`. Found, it would loop.
    case.fake(
        "keyless_hook.py",
        &format!(
            "os.execv({bin:?}, [{bin:?}, 'hook'] + sys.argv[1:])",
            bin = hook_support::BIN
        ),
    );
    let expected = case.rust_answer(&case.read_env());
    for mode in ["python", "shadow"] {
        case.hooks_json(&json!({"engine": mode}));
        let (out, wall) = case.run_with(&ARGS, &case.read_env(), &[]);
        assert_eq!(out.stdout, expected, "{mode}");
        assert!(wall < Duration::from_secs(5), "{mode}: {wall:?}");
    }
    assert!(!case.marker("pid").exists(), "the stub ran");
}

#[test]
fn no_python3_on_path_is_no_python_engine_and_the_rust_engine_decides() {
    let case = Case::new("nopython");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    let expected = case.rust_answer(&case.read_env());
    let empty = case.root().join("empty-path");
    std::fs::create_dir_all(&empty).unwrap();
    for mode in ["python", "shadow"] {
        case.hooks_json(&json!({"engine": mode}));
        let out = case.run(&case.read_env(), &[("PATH", &empty.display().to_string())]);
        assert_eq!(out.stdout, expected, "{mode}");
    }
    assert!(case.shadow_rows().is_empty());
}

#[test]
fn a_python_engine_that_fails_is_no_opinion_never_the_rust_engine() {
    let case = Case::new("pyfail");
    let rust = case.rust_answer(&case.read_env());
    assert!(!rust.is_empty(), "the control: Rust has an opinion here");
    for body in [
        format!("sys.stdout.write({FAKE_ANSWER:?}); sys.stdout.flush(); sys.exit(1)"),
        "sys.exit(2)".to_owned(),
        // Killed by a signal. SIGKILL and not `os.abort()`: macOS files a crash
        // report, with a dialog, for every SIGABRT.
        "os.kill(os.getpid(), 9)".to_owned(),
    ] {
        case.fake_engine(&body);
        case.hooks_json(&json!({"engine": "python"}));
        let out = case.run(&case.read_env(), &[]);
        assert!(
            out.stdout.is_empty(),
            "{body}: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Python engine"),
            "{body}"
        );
    }
}

#[test]
fn a_python_engine_past_the_deadline_is_killed_and_the_call_refused() {
    let case = Case::new("pyslow");
    case.fake_engine("time.sleep(30)");
    for mode in ["python", "shadow"] {
        let _ = std::fs::remove_file(case.sandbox.state().join("hook-decisions.jsonl"));
        case.hooks_json(&json!({"engine": mode}));
        let args = [
            "pre-tool-use",
            "--agent",
            "claude-code",
            "--registered-timeout",
            "2",
        ];
        let (out, wall) = case.run_with(&args, &case.benign(), &[]);
        assert_eq!(out.status.code(), Some(0));
        let answer = json_of(&out.stdout);
        assert_eq!(
            answer["hookSpecificOutput"]["permissionDecision"], "deny",
            "{mode}"
        );
        assert_eq!(
            answer["hookSpecificOutput"]["permissionDecisionReason"],
            keyless::hook::deadline::MESSAGE
        );
        assert!(
            wall >= Duration::from_millis(1600) && wall < SLOW_BOUND,
            "{mode}: {wall:?}"
        );
        let rows = case.sandbox.rows();
        assert_eq!(rows.len(), 1, "{mode}: {rows:?}");
        assert_eq!(rows[0]["check"], "KL-DEADLINE");
        let pid = std::fs::read_to_string(case.marker("pid")).unwrap();
        let alive = std::process::Command::new("kill")
            .args(["-0", pid.trim()])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(!alive, "{mode}: the Python engine {pid} outlived the call");
    }
}

#[test]
fn shadow_emits_pythons_bytes_and_logs_a_seeded_disagreement() {
    let case = Case::new("disagree");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    case.hooks_json(&json!({"engine": "shadow"}));
    let out = case.run(&case.benign(), &[]);
    assert_eq!(out.stdout, FAKE_ANSWER.as_bytes());
    let rows = case.shadow_rows();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row["facets"], json!(["stdout"]));
    assert_eq!(row["event"], "PreToolUse");
    assert_eq!(row["tool"], "Bash");
    assert_eq!(row["python"]["decision"], "warn");
    assert_eq!(row["rust"]["decision"], "none");
    assert!(
        !row.to_string().contains("fake python"),
        "a message reached the row"
    );
    let counts = case.counts();
    assert_eq!(counts["calls"]["PreToolUse"], 1);
    assert_eq!(counts["disagreements"]["PreToolUse"], 1);
}

#[test]
fn shadow_with_the_real_engine_agrees_and_leaves_one_engines_rows_and_view() {
    let case = Case::new("agree");
    case.real_engine();
    let rust = case.rust_answer(&case.read_env());
    let view = json_of(&rust)["hookSpecificOutput"]["updatedInput"]["file_path"]
        .as_str()
        .unwrap()
        .to_owned();
    let rust_view = std::fs::read(&view).unwrap();
    std::fs::remove_file(&view).unwrap();
    let _ = std::fs::remove_file(case.sandbox.state().join("hook-decisions.jsonl"));

    case.hooks_json(&json!({"engine": "shadow"}));
    for stdin in [case.read_env(), case.benign()] {
        let out = case.run(&stdin, &[]);
        assert_eq!(json_of(&out.stdout), json_of(&case.rust_answer(&stdin)));
    }
    assert!(case.shadow_rows().is_empty(), "{:?}", case.shadow_rows());
    let counts = case.counts();
    assert_eq!(counts["calls"]["PreToolUse"], 2);
    assert_eq!(
        counts["disagreements"]["PreToolUse"].as_u64().unwrap_or(0),
        0
    );
    // The rust_answer runs above wrote rows of their own; the shadow calls'
    // rows are the Python engine's only, one per fire, never two.
    assert_eq!(std::fs::read(&view).unwrap(), rust_view);
}

#[test]
fn shadow_never_writes_the_rust_engines_view() {
    let case = Case::new("views");
    let rust = case.rust_answer(&case.read_env());
    let view = PathBuf::from(
        json_of(&rust)["hookSpecificOutput"]["updatedInput"]["file_path"]
            .as_str()
            .unwrap(),
    );
    assert!(view.is_file(), "the control: Rust alone writes {view:?}");
    std::fs::remove_file(&view).unwrap();

    // Python answers without a view; the Rust engine would have written one.
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    case.hooks_json(&json!({"engine": "shadow"}));
    assert_eq!(
        case.run(&case.read_env(), &[]).stdout,
        FAKE_ANSWER.as_bytes()
    );
    assert!(
        !view.exists(),
        "the shadow run wrote the Rust engine's view"
    );
    let rows = case.shadow_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["facets"], json!(["stdout", "views"]));
}

#[test]
fn shadow_writes_only_the_python_engines_decision_rows() {
    let case = Case::new("rows");
    case.real_engine();
    case.hooks_json(&json!({"engine": "shadow"}));
    case.run(&case.read_env(), &[]);
    let rows = case.sandbox.rows();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["check"], "KL-FILE");
}

#[test]
fn a_rust_crash_in_shadow_leaves_pythons_answer_and_is_logged() {
    let case = Case::new("rustcrash");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    case.hooks_json(&json!({"engine": "shadow"}));
    let out = case.run(&case.benign(), &[("KEYLESS_TEST_PANIC", "hook-engine")]);
    assert_eq!(out.stdout, FAKE_ANSWER.as_bytes());
    let rows = case.shadow_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["rust"]["exit"], "failed");
    assert!(
        rows[0]["facets"]
            .as_array()
            .unwrap()
            .contains(&json!("exit"))
    );
}

#[test]
fn a_python_crash_in_shadow_is_no_opinion_and_is_logged() {
    let case = Case::new("pycrash");
    case.fake_engine("sys.exit(1)");
    case.hooks_json(&json!({"engine": "shadow"}));
    let out = case.run(&case.read_env(), &[]);
    assert!(out.stdout.is_empty());
    let rows = case.shadow_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["python"]["exit"], "failed");
    assert_eq!(rows[0]["rust"]["decision"], "rewrite");
    assert_eq!(rows[0]["facets"], json!(["exit", "stdout"]));
}

#[test]
fn a_slow_rust_engine_in_shadow_does_not_hold_pythons_answer_past_the_deadline() {
    let case = Case::new("rustslow");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    case.hooks_json(&json!({"engine": "shadow"}));
    let args = [
        "pre-tool-use",
        "--agent",
        "claude-code",
        "--registered-timeout",
        "2",
    ];
    let (out, wall) = case.run_with(
        &args,
        &case.benign(),
        &[("KEYLESS_HOOK_TEST_SLOW_CHECK", "30000")],
    );
    assert_eq!(out.stdout, FAKE_ANSWER.as_bytes());
    assert!(wall < SLOW_BOUND, "{wall:?}");
    let rows = case.shadow_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["rust"]["exit"], "deadline");
}

#[test]
fn the_shadow_log_rotates_at_its_cap() {
    let case = Case::new("rotate");
    case.fake_engine(&format!("sys.stdout.write({FAKE_ANSWER:?})"));
    case.hooks_json(&json!({"engine": "shadow"}));
    for _ in 0..3 {
        case.run(&case.benign(), &[("KEYLESS_HOOK_TEST_SHADOW_CAP", "10")]);
    }
    let state = case.sandbox.state();
    assert_eq!(case.shadow_rows().len(), 1);
    let rotated = std::fs::read_to_string(state.join("hook-shadow.jsonl.1")).unwrap();
    assert_eq!(rotated.lines().count(), 1);
    assert_eq!(case.counts()["disagreements"]["PreToolUse"], 3);
}
