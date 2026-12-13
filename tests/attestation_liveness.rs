//! A legitimate peer the daemon was too slow to reach.
//!
//! Nothing in this file is an attack. It is the one place where a refusal was
//! the bug: a caller alive and authorised at the moment it connected, which the
//! daemon did not get to in time.
//!
//! The daemon audit log held 31 `peer-unreadable` refusals over five days,
//! several against real `keyless run` callers that succeeded seconds later on
//! retry. Every call `identify` makes after the first two asks about the
//! CURRENT state of the peer's pid or socket, so it can only answer for a peer
//! that is still there at the moment it is asked — and, measured directly
//! below, that includes the socket options described elsewhere as "captured at
//! connect and available for the life of the socket": once the peer's own end
//! is fully closed, `LOCAL_PEERPID` and its siblings can themselves answer
//! `ENOTCONN` rather than what the kernel captured. Deferring the asking to a
//! freshly spawned, freshly scheduled connection thread put an unbounded,
//! host-load-dependent wait between "the peer connected" and "the peer was
//! asked about" — long enough, under real contention, for a short-lived caller
//! to finish its own work and exit before the daemon ever looked.
//! `Daemon::dispatch` now asks on the accept loop's own thread, which is
//! already running and never waits to be scheduled for the first time.
//!
//! The three tests below are the two sides of that fix. The first two force
//! the genuinely-unanswerable case — a peer confirmed dead, by `wait()`,
//! before the daemon ever looks — and check that the refusal correctly still
//! happens and now names the call that failed (this is not a bug: nobody is
//! left to serve). The third is the case that WAS a bug: a peer that is alive
//! when it connects and leaves shortly after, which must now be served.
//!
//! The attacks on the serving decision are `tests/attestation.rs`; the audit
//! log's tamper-evidence is `tests/audit_chain.rs`.

// The daemon is macOS-only (`src/lib.rs`), so this whole file is. On any other
// platform the crate below compiles to nothing and the binary reports 0 tests —
// ABSENT rather than ignored, which is why the exact ignored count asserted in
// `scripts/verify.sh` is unaffected by this file existing.
#![cfg(any(target_os = "macos", keyless_force_xnu))]

mod support;

use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::time::Duration;

use keyless::daemon::{Daemon, Running};
use keyless::ipc::peer::{PeerError, code_hash_of_file, identify};

use support::{
    DECOY_VALUE, PATIENCE, daemon_config, example_binary, own_identity, scratch, short_socket_path,
    start_daemon, write_secrets,
};

#[test]
fn a_connection_queued_before_the_peer_died_is_still_refused_and_the_row_says_why() {
    let dir = scratch("peer-dead-before-accept");
    let mut config = daemon_config(&dir);
    config.cache_ttl_seconds = 0;
    write_secrets(&config.stores.file.path, &[("DECOY", DECOY_VALUE)]);

    let alpha = example_binary("keyless_peer_alpha");
    let alpha_hash = code_hash_of_file(&alpha).expect("alpha is signed");
    let me = own_identity();
    let policy = keyless::attest::Policy::new()
        .allow_uid(me.uid)
        .allow_image(alpha_hash);

    // Bound and listening — the kernel now queues a connect — but nothing is
    // accepting yet, so nothing can race the daemon into looking too soon.
    let daemon = Daemon::bind(&config, policy).expect("bind");
    let socket = daemon.socket().to_path_buf();

    let mut child = Command::new(&alpha)
        .env("KLP_SOCKET", &socket)
        .env("KLP_NAME", "DECOY")
        .env("KLP_MODE", "abandon")
        .env("KLP_ABANDON_MS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the peer");
    let status = child.wait().expect("reap the peer");
    assert!(
        status.success(),
        "the peer did not exit cleanly: {status:?}"
    );

    // Only now does anything start asking who is on the socket.
    let running = Running::spawn(daemon, &config).expect("start serving");
    std::thread::sleep(Duration::from_millis(200));
    drop(running);

    let raw = std::fs::read_to_string(&config.audit).expect("read the audit log");
    assert!(
        raw.contains("\"decision\":\"peer-unreadable\""),
        "a peer confirmed dead before the daemon ever looked was not refused: {raw}"
    );
    assert!(
        raw.contains("\"reason\":\"") && raw.contains(" failed: "),
        "the refusal did not name which kernel call could not read the peer: {raw}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_peer_already_gone_when_identified_is_refused_by_the_call_that_found_it() {
    // The same mechanism as the test above, one layer down: `identify` called
    // directly against a real, cross-process peer confirmed dead by `wait()`,
    // with no daemon in between. `attestation.rs`'s
    // `a_process_that_has_exited_cannot_be_attested` proves the two raw kernel
    // calls refuse a reaped pid; this proves the whole function `keylessd`
    // actually calls does the same, and names which call it was.
    //
    // Which one fires is not fixed to the two live reads: once the peer's own
    // end of the socket is fully closed, `LOCAL_PEERPID` and its siblings can
    // themselves answer `ENOTCONN` rather than the value the kernel captured
    // at connect — measured here rather than assumed from the header comment
    // in `ipc::ffi`, which describes them as available for the life of the
    // socket and is a claim about an accepted socket whose PEER has not yet
    // fully gone.
    let dir = scratch("identify-gone");
    let socket = short_socket_path(&dir);
    let listener = UnixListener::bind(&socket).expect("bind a raw listener");

    let alpha = example_binary("keyless_peer_alpha");
    let mut child = Command::new(&alpha)
        .env("KLP_SOCKET", &socket)
        .env("KLP_NAME", "DECOY")
        .env("KLP_MODE", "abandon")
        .env("KLP_ABANDON_MS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the peer");

    let (stream, _) = listener.accept().expect("accept the peer's connection");
    let status = child.wait().expect("reap the peer");
    assert!(
        status.success(),
        "the peer did not exit cleanly: {status:?}"
    );

    let error = identify(stream.as_fd()).expect_err("a reaped peer must not attest");
    match error {
        PeerError::Kernel { call, .. } => {
            const KNOWN: &[&str] = &[
                "getpeereid",
                "LOCAL_PEERCRED",
                "LOCAL_PEERPID",
                "LOCAL_PEERTOKEN",
                "proc_pidinfo",
                "csops",
            ];
            assert!(
                KNOWN.contains(&call),
                "the refusal named a call `identify` does not make: {call}"
            );
        }
        other => panic!("expected a kernel-call failure, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn callers_that_leave_moments_after_connecting_are_still_served() {
    // The bug. Each of these peers is alive and legitimate when it connects,
    // and gone shortly after — the shape every real `keyless run` caller in
    // the audit log's burst took, having given up on its own silence deadline
    // and moved on before the daemon got to it. None of this concurrency is
    // artificial: the point is that the daemon's own accept loop, not a freshly
    // spawned thread's own scheduling, is what decides how long that peer has
    // to still be there.
    let dir = scratch("abandon-burst");
    let mut config = daemon_config(&dir);
    config.cache_ttl_seconds = 0;
    write_secrets(&config.stores.file.path, &[("DECOY", DECOY_VALUE)]);

    let alpha = example_binary("keyless_peer_alpha");
    let alpha_hash = code_hash_of_file(&alpha).expect("alpha is signed");
    let me = own_identity();
    let policy = keyless::attest::Policy::new()
        .allow_uid(me.uid)
        .allow_image(alpha_hash);
    let running = start_daemon(&config, policy);

    const COUNT: usize = 20; // real concurrency, comfortably under MAX_CONNECTIONS (64)
    let children: Vec<_> = (0..COUNT)
        .map(|_| {
            Command::new(&alpha)
                .env("KLP_SOCKET", running.socket())
                .env("KLP_NAME", "DECOY")
                .env("KLP_MODE", "abandon")
                // Generous next to the 15ms default: spawning COUNT processes
                // at once is itself real contention, worse still with other
                // test functions in this binary doing the same at once, and
                // the grace has to survive all of that on top of whatever the
                // daemon takes — the connect failures captured below are what
                // say whether it did not. The figure was sized when this case
                // shared a binary with seventeen others; this binary holds
                // three, so the contention it has to survive is strictly less
                // and 150 ms is a ceiling here rather than a fit.
                .env("KLP_ABANDON_MS", "150")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn a peer")
        })
        .collect();
    let mut connect_failures: Vec<String> = Vec::new();
    for child in children {
        let output = child.wait_with_output().expect("reap a peer");
        assert!(
            output.status.success(),
            "a peer did not exit cleanly: {:?}",
            output.status
        );
        // `abandon` mode reports nothing on the path this test means to
        // exercise — connect, write, leave — and reports the error and
        // nothing else if it never got that far. A line here means the
        // connection never reached the daemon at all, which is a different
        // failure from the one this test is for.
        let line = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !line.is_empty() {
            connect_failures.push(line);
        }
    }
    assert!(
        connect_failures.is_empty(),
        "{} of {COUNT} peers never reached the daemon: {connect_failures:?}",
        connect_failures.len()
    );
    // Every connection the daemon serves or refuses leaves exactly one row, so
    // the log holding COUNT rows is the event that says every connection has
    // been decided. It is waited FOR rather than slept past: dropping `running`
    // joins the accept loop and not the connections it handed off, so a
    // connection still being decided when the log is read is missing from it,
    // and a fixed pause only guesses how long deciding twenty takes. Twenty
    // peers spawned at once on a loaded machine have been measured leaving 12
    // and 17 rows after a 200 ms pause. `PATIENCE` bounds a failure only — the
    // assertions below report a caller that never got a row at all.
    let deadline = std::time::Instant::now() + PATIENCE;
    while std::fs::read_to_string(&config.audit)
        .map(|raw| raw.lines().count())
        .unwrap_or(0)
        < COUNT
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(running);

    let raw = std::fs::read_to_string(&config.audit).expect("read the audit log");
    let allow = raw.matches("\"decision\":\"allow\"").count();
    let unreadable = raw.matches("\"decision\":\"peer-unreadable\"").count();
    assert_eq!(
        unreadable, 0,
        "a legitimate caller that left shortly after connecting was refused: {raw}"
    );
    assert_eq!(
        allow, COUNT,
        "not every legitimate caller was served: {raw}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
