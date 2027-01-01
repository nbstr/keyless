//! One timed call, and one interleaved cell: CPU charged by `wait4`.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use super::hook_support::Sandbox;

/// One run's CPU, user plus system, and its stdout.
struct Run {
    cpu: Duration,
    stdout: Vec<u8>,
    success: bool,
}

/// Run `command` with `stdin`, reaping it with `wait4` for its own rusage.
fn charged(mut command: Command, stdin: &[u8]) -> Run {
    #[allow(
        clippy::zombie_processes,
        reason = "reaped below by wait4, for its rusage"
    )]
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("cannot start keyless");
    // A large payload outgrows the pipe buffer, so it is written on its own
    // thread while stdout is drained here; one thread doing both deadlocks
    // when the child answers before it has read everything.
    let mut pipe = child.stdin.take().expect("stdin was piped");
    let owned = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        // A child that exits without reading closes the pipe; that is its answer.
        let _ = pipe.write_all(&owned);
    });
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .expect("stdout was piped")
        .read_to_end(&mut stdout)
        .expect("cannot read keyless's stdout");
    writer.join().expect("the stdin writer panicked");
    let pid = nix::libc::pid_t::try_from(child.id()).expect("a pid fits a pid_t");
    let mut status = 0;
    // SAFETY: an all-zero rusage is valid; wait4 fills it.
    let mut usage: nix::libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: pid is this process's own unreaped child, and both out-pointers
    // are live. `child` is never waited on through std afterwards.
    let reaped = unsafe { nix::libc::wait4(pid, &raw mut status, 0, &raw mut usage) };
    assert_eq!(reaped, pid, "wait4 did not reap keyless");
    let tv = |t: nix::libc::timeval| {
        Duration::from_secs(u64::try_from(t.tv_sec).expect("non-negative"))
            + Duration::from_micros(u64::try_from(t.tv_usec).expect("non-negative"))
    };
    Run {
        cpu: tv(usage.ru_utime) + tv(usage.ru_stime),
        stdout,
        success: nix::libc::WIFEXITED(status) && nix::libc::WEXITSTATUS(status) == 0,
    }
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

/// One cell of the table.
pub struct Cell {
    pub bytes: usize,
    pub over: Duration,
    pub rounds: usize,
}

/// The median CPU of `bin hook_args…` on `stdin`, a command of `bytes`
/// bytes, over `--version`, interleaved.
pub fn measure(
    sandbox: &Sandbox,
    bin: &str,
    hook_args: &[&str],
    stdin: &[u8],
    bytes: usize,
    rounds: usize,
    label: &str,
) -> Cell {
    let (mut version, mut hook) = (Vec::new(), Vec::new());
    // The first round pays the page cache for both; it is not a sample, but
    // its cost decides how many rounds this cell can afford.
    let mut rounds = rounds.max(1);
    let mut round = 0;
    loop {
        let v = charged(sandbox.command(bin, &["--version"]), b"");
        let h = charged(sandbox.command(bin, hook_args), stdin);
        assert!(v.success, "{label}: keyless --version failed");
        assert!(h.success, "{label}: keyless hook exited non-zero");
        assert!(
            h.stdout.is_empty(),
            "{label}: a check fired, so this times a refusal and not the no-fire path \
             (a \"Too long to judge\" refusal is the engine's wall-clock deadline: raise it \
             with KEYLESS_PERF_TIMEOUT): {}",
            String::from_utf8_lossy(&h.stdout)
        );
        if round == 0 {
            if h.cpu > Duration::from_secs(1) {
                rounds = rounds.min(3);
            }
        } else {
            version.push(v.cpu);
            hook.push(h.cpu);
            if round >= rounds {
                break;
            }
        }
        round += 1;
    }
    let n = hook.len();
    Cell {
        bytes,
        over: median(hook).saturating_sub(median(version)),
        rounds: n,
    }
}
