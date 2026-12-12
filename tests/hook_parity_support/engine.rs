//! Running one engine on one case, and what it left behind.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::corpus::Case;
use super::workspace::{CaseDirs, Workspace};

/// The repository's own Python hook entry point.
pub fn python_hook() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks/keyless_hook.py")
}

/// `python3`, resolved once from this process's `PATH`, the way the battery
/// spawns `sys.executable`: a case may set its own `PATH`, empty included, and
/// that is the engine's input, not where the interpreter is found.
pub fn python3() -> PathBuf {
    static FOUND: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    FOUND
        .get_or_init(|| {
            std::env::var_os("PATH")
                .iter()
                .flat_map(std::env::split_paths)
                .map(|dir| dir.join("python3"))
                .find(|candidate| candidate.is_file())
                .expect("python3 is not on PATH; the parity harness runs the Python engine")
        })
        .clone()
}

/// The binary under test.
pub fn keyless_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_keyless"))
}

/// One side of the comparison.
#[derive(Debug, Clone)]
pub enum Engine {
    /// `python3 hooks/keyless_hook.py`.
    Python,
    /// `keyless hook <event> --agent claude-code`.
    Keyless(PathBuf),
    /// `python3 <script>` with extra environment: a control engine.
    Script(PathBuf, Vec<(String, String)>),
    /// `keyless hook …` with extra environment: the panic-isolation pass.
    KeylessWith(PathBuf, Vec<(String, String)>),
}

impl Engine {
    pub fn name(&self) -> String {
        match self {
            Engine::Python => "python3 hooks/keyless_hook.py".into(),
            Engine::Keyless(_) => "keyless hook".into(),
            Engine::Script(p, env) => format!("python3 {} {env:?}", p.display()),
            Engine::KeylessWith(_, env) => format!("keyless hook {env:?}"),
        }
    }

    fn command(&self, event: &str) -> Command {
        let hook_argv = |bin: &Path| {
            let mut c = Command::new(bin);
            c.args(["hook", event, "--agent", "claude-code"]);
            c
        };
        match self {
            Engine::Python => {
                let mut c = Command::new(python3());
                c.arg(python_hook());
                c
            }
            Engine::Script(script, _) => {
                let mut c = Command::new(python3());
                c.arg(script);
                c
            }
            Engine::Keyless(bin) | Engine::KeylessWith(bin, _) => hook_argv(bin),
        }
    }

    /// Environment the engine itself adds. Applied after the case's isolated
    /// environment is built, which starts from `env_clear`, so it survives it.
    fn extra_env(&self) -> &[(String, String)] {
        match self {
            Engine::Script(_, env) | Engine::KeylessWith(_, env) => env,
            Engine::Python | Engine::Keyless(_) => &[],
        }
    }
}

/// How the process ended, at the resolution the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitClass {
    /// 0: the host reads stdout.
    Zero,
    /// 2: the host treats it as a block.
    Two,
    /// Any other code: a hook error, which the host lets through.
    OtherNonZero,
    /// Killed by a signal.
    Signal,
    /// Did not finish inside the deadline.
    Timeout,
}

/// What stdout held.
#[derive(Debug, Clone, PartialEq)]
pub enum Stdout {
    Empty,
    Json(Value),
    /// Not JSON. Compared byte for byte.
    Raw(String),
}

/// Everything one engine did on one case.
#[derive(Debug, Clone)]
pub struct Observation {
    pub exit: ExitClass,
    pub stdout: Stdout,
    /// Decision-log rows this call appended, `ts` removed.
    pub rows: Vec<Value>,
    /// Names-only views this call wrote: file name -> bytes.
    pub views: BTreeMap<String, Vec<u8>>,
    pub stderr: String,
}

const DEADLINE: Duration = Duration::from_secs(30);

fn event_arg(stdin: &[u8]) -> &'static str {
    // The pointer passes the event it is registered on. A payload naming
    // PostToolUse came from that pointer; everything else, including stdin that
    // does not parse, from the PreToolUse one.
    match serde_json::from_slice::<Value>(stdin) {
        Ok(v) if v.get("hook_event_name").and_then(Value::as_str) == Some("PostToolUse") => {
            "post-tool-use"
        }
        _ => "pre-tool-use",
    }
}

fn b64_stdin(case: &Case) -> Vec<u8> {
    let text = case.stdin_b64.as_deref().unwrap_or("");
    let ws_free: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    super::workspace::b64_decode(&ws_free)
}

/// The bytes the case feeds on stdin.
pub fn stdin_of(case: &Case, ws: &Workspace, dirs: &CaseDirs) -> Vec<u8> {
    match (&case.stdin, &case.stdin_runs) {
        (Some(text), _) => ws.expand(text, Some(dirs), None).into_bytes(),
        (None, Some(runs)) => ws
            .expand(&super::corpus::unpack(runs), Some(dirs), None)
            .into_bytes(),
        (None, None) => b64_stdin(case),
    }
}

fn log_path(dirs: &CaseDirs) -> PathBuf {
    dirs.state.join("hook-decisions.jsonl")
}

fn views_dir(dirs: &CaseDirs) -> PathBuf {
    dirs.state.join("keyless-hook-views")
}

fn read_views(dirs: &CaseDirs) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(views_dir(dirs)) {
        for entry in entries.flatten() {
            if let Ok(bytes) = std::fs::read(entry.path()) {
                out.insert(entry.file_name().to_string_lossy().into_owned(), bytes);
            }
        }
    }
    out
}

fn parse_rows(text: &str) -> Vec<Value> {
    text.lines()
        .map(|line| match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(mut map)) => {
                map.remove("ts");
                Value::Object(map)
            }
            Ok(other) => other,
            Err(_) => Value::String(format!("<unparseable row> {line}")),
        })
        .collect()
}

/// The battery's own name for this outcome, as `harness._classify` gives it.
pub fn kind(o: &Observation) -> &'static str {
    let v = match &o.stdout {
        Stdout::Empty => return "silent",
        Stdout::Raw(_) => return "malformed",
        Stdout::Json(v) => v,
    };
    let hso = v.get("hookSpecificOutput");
    let field = |k: &str| hso.and_then(|h| h.get(k));
    match field("permissionDecision").and_then(Value::as_str) {
        Some("deny") => return "deny",
        Some("allow") => return "allow",
        _ => {}
    }
    if field("updatedInput").is_some() {
        "rewrite"
    } else if field("additionalContext").is_some() {
        "warn"
    } else if v.get("decision").and_then(Value::as_str) == Some("block") {
        "deny"
    } else {
        "other"
    }
}

/// Run `engine` on `case` in `dirs`. The directory must be freshly built.
pub fn observe(engine: &Engine, case: &Case, ws: &Workspace, dirs: &CaseDirs) -> Observation {
    let stdin = stdin_of(case, ws, dirs);
    let rows_before = std::fs::read_to_string(log_path(dirs)).unwrap_or_default();
    let views_before = read_views(dirs);

    let mut cmd = engine.command(event_arg(&stdin));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("LANG", "en_US.UTF-8")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("HOME", &dirs.home)
        .env("TMPDIR", &dirs.tmp)
        .env("XDG_STATE_HOME", dirs.home.join(".local/state"))
        .env("XDG_CONFIG_HOME", dirs.home.join(".config"))
        .env("XDG_CACHE_HOME", dirs.home.join(".cache"))
        .env("KEYLESS_HOOKS_STATE", &dirs.state)
        .env(
            "KEYLESS_HOOKS_CONFIG",
            dirs.state.join("no-such-config.json"),
        )
        .env(
            "KEYLESS_CONFIG",
            dirs.state.join("no-such-keyless-config.json"),
        );
    if let Some(hooks_json) = &case.hooks_json {
        let path = dirs.dir.join("hooks.json");
        std::fs::write(&path, ws.expand(hooks_json, Some(dirs), None))
            .expect("cannot write a case hooks.json");
        cmd.env("KEYLESS_HOOKS_CONFIG", path);
    }
    for (key, value) in &case.env {
        cmd.env(key, ws.expand(value, Some(dirs), None));
    }
    for (key, value) in engine.extra_env() {
        cmd.env(key, value);
    }
    cmd.current_dir(&dirs.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .unwrap_or_else(|error| panic!("cannot start {}: {error}", engine.name()));
    {
        let mut pipe = child.stdin.take().expect("stdin was piped");
        // A hook that exits before reading all of stdin closes the pipe; that
        // is its business, not a harness failure.
        let _ = pipe.write_all(&stdin);
    }
    let mut out_pipe = child.stdout.take().expect("stdout was piped");
    let mut err_pipe = child.stderr.take().expect("stderr was piped");
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("cannot wait on a hook") {
            break Some(status);
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

    let exit = match status {
        None => ExitClass::Timeout,
        Some(s) => match s.code() {
            Some(0) => ExitClass::Zero,
            Some(2) => ExitClass::Two,
            Some(_) => ExitClass::OtherNonZero,
            None => ExitClass::Signal,
        },
    };
    let text = String::from_utf8_lossy(&stdout).into_owned();
    let stdout = if text.trim().is_empty() {
        Stdout::Empty
    } else {
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => Stdout::Json(v),
            Err(_) => Stdout::Raw(text),
        }
    };
    let rows_after = std::fs::read_to_string(log_path(dirs)).unwrap_or_default();
    let appended = rows_after.get(rows_before.len()..).unwrap_or(&rows_after);
    let views = read_views(dirs)
        .into_iter()
        .filter(|(name, bytes)| views_before.get(name) != Some(bytes))
        .collect();
    Observation {
        exit,
        stdout,
        rows: parse_rows(appended),
        views,
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }
}
