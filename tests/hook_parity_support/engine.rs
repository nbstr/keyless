//! Running one engine on one case, and what it left behind.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use serde_json::Value;

use super::corpus::Case;
use super::limits::{BACKSTOP, CPU_BUDGET_SECS};
use super::workspace::{CaseDirs, Workspace};

/// The repository's own Python hook entry point.
pub fn python_hook() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks/keyless_engine.py")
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
    /// `python3 hooks/keyless_engine.py`.
    Python,
    /// `keyless hook <event> --agent claude-code`.
    Keyless(PathBuf),
    /// `python3 <script>` with extra environment: a control engine.
    Script(PathBuf, Vec<(String, String)>),
    /// `keyless hook …` with extra environment: the panic-isolation pass.
    KeylessWith(PathBuf, Vec<(String, String)>),
    /// A control engine ended at its own wall-clock backstop instead of
    /// [`BACKSTOP`]: the hang control, which must not wait the real one out.
    ScriptWithin(PathBuf, Vec<(String, String)>, Duration),
}

impl Engine {
    pub fn name(&self) -> String {
        match self {
            Engine::Python => "python3 hooks/keyless_engine.py".into(),
            Engine::Keyless(_) => "keyless hook".into(),
            Engine::Script(p, env) | Engine::ScriptWithin(p, env, _) => {
                format!("python3 {} {env:?}", p.display())
            }
            Engine::KeylessWith(_, env) => format!("keyless hook {env:?}"),
        }
    }

    fn command(&self, event: &str) -> Command {
        let hook_argv = |bin: &Path| {
            let mut c = Command::new(bin);
            c.args(["hook", event, "--agent", "claude-code"]);
            c
        };
        let mut c = match self {
            Engine::Python => {
                let mut c = Command::new(python3());
                c.arg(python_hook());
                c
            }
            Engine::Script(script, _) | Engine::ScriptWithin(script, _, _) => {
                let mut c = Command::new(python3());
                c.arg(script);
                c
            }
            Engine::Keyless(bin) | Engine::KeylessWith(bin, _) => hook_argv(bin),
        };
        c.args(["--registered-timeout", super::limits::REGISTERED_TIMEOUT]);
        c
    }

    /// Environment the engine itself adds. Applied after the case's isolated
    /// environment is built, which starts from `env_clear`, so it survives it.
    fn extra_env(&self) -> &[(String, String)] {
        match self {
            Engine::Script(_, env)
            | Engine::KeylessWith(_, env)
            | Engine::ScriptWithin(_, env, _) => env,
            Engine::Python | Engine::Keyless(_) => &[],
        }
    }

    /// When a case still running on this engine is ended.
    fn backstop(&self) -> Duration {
        match self {
            Engine::ScriptWithin(_, _, backstop) => *backstop,
            _ => BACKSTOP,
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
    /// Did not finish: spent its CPU budget, or ran past the wall-clock
    /// backstop. `limits.rs` says why neither is a limit load reaches.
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
    /// What the case cost the process; never compared.
    pub cost: Cost,
}

/// What one engine process spent on one case, as the kernel charged it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cost {
    /// User plus system CPU, from `wait4`.
    pub cpu: Duration,
    /// From spawn to reaping, on the wall; reported, never judged.
    pub wall: Duration,
    /// What ended a case that did not finish: `backstop` or `cpu budget`. `None` for a process that exited on its own.
    pub ended_by: Option<&'static str>,
}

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

    // SAFETY: the closure runs in the forked child before exec and calls only
    // setpgid and setrlimit, both async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            let limit = nix::libc::rlimit {
                rlim_cur: CPU_BUDGET_SECS,
                // SIGKILL a process that survives SIGXCPU by catching it.
                rlim_max: CPU_BUDGET_SECS + 5,
            };
            // Its own process group, so an engine that is ended takes every
            // process it started with it.
            if nix::libc::setpgid(0, 0) == 0
                && nix::libc::setrlimit(nix::libc::RLIMIT_CPU, &raw const limit) == 0
            {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    #[allow(
        clippy::zombie_processes,
        reason = "reaped by `reap`, with wait4, for its rusage"
    )]
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|error| panic!("cannot start {}: {error}", engine.name()));
    let mut pipe = child.stdin.take().expect("stdin was piped");
    // Written beside the wait rather than before it, so an engine that hangs
    // without reading a payload larger than the pipe holds is still ended. A
    // hook that exits before reading all of stdin closes the pipe; that is its
    // business, not a harness failure.
    let in_thread = std::thread::spawn(move || {
        let _ = pipe.write_all(&stdin);
    });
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
    let (status, cost) = reap(child.id(), engine.backstop());
    let _ = in_thread.join();
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

    let exit = match status {
        None => ExitClass::Timeout,
        Some(s) if s.signal() == Some(nix::libc::SIGXCPU) => ExitClass::Timeout,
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
        cost,
    }
}

/// Wait for `pid` to exit, ending its process group at `backstop`, and reap it
/// with `wait4` for the CPU it was charged. `None` is a process this
/// ended. The process is this harness's own child, reaped here and nowhere
/// else: `std`'s `Child` is never waited on, so a pid is never signalled after
/// it has been reaped and could have been reused.
fn reap(pid: u32, backstop: Duration) -> (Option<ExitStatus>, Cost) {
    let raw = nix::libc::pid_t::try_from(pid).expect("a pid fits a pid_t");
    let started = std::time::Instant::now();
    let mut ended: Option<&'static str> = None;
    loop {
        let mut status = 0;
        // SAFETY: an all-zero rusage is valid; wait4 fills it.
        let mut usage: nix::libc::rusage = unsafe { std::mem::zeroed() };
        let flags = if ended.is_some() {
            0
        } else {
            nix::libc::WNOHANG
        };
        // SAFETY: `raw` is this process's unreaped child; both pointers are live.
        let got = unsafe { nix::libc::wait4(raw, &raw mut status, flags, &raw mut usage) };
        if got == raw {
            let tv = |t: nix::libc::timeval| {
                Duration::from_secs(u64::try_from(t.tv_sec).unwrap_or(0))
                    + Duration::from_micros(u64::try_from(t.tv_usec).unwrap_or(0))
            };
            let exited = ExitStatus::from_raw(status);
            let cost = Cost {
                cpu: tv(usage.ru_utime) + tv(usage.ru_stime),
                wall: started.elapsed(),
                ended_by: ended.or_else(|| {
                    (exited.signal() == Some(nix::libc::SIGXCPU)).then_some("cpu budget")
                }),
            };
            return (ended.is_none().then_some(exited), cost);
        }
        assert!(
            got == 0 || std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted,
            "cannot wait on a hook: {}",
            std::io::Error::last_os_error()
        );
        if ended.is_none() && started.elapsed() > backstop {
            // SAFETY: the leader is alive and unreaped, so the group it leads
            // is still the one this harness made.
            unsafe { nix::libc::killpg(raw, nix::libc::SIGKILL) };
            ended = Some("backstop");
            continue;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
