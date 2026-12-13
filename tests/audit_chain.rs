//! Forging the audit log, and the exact point where the chain stops helping.
//!
//! The chain detects an edit only where the editor cannot also recompute every
//! hash after it. So one case here is an adversary that must fail — a row
//! rewritten, and a row deleted, each breaking the chain — and the other is an
//! adversary that must WIN: a writer who can rewrite the whole file recomputes
//! every hash and produces a log that verifies perfectly. That second one is
//! the honest half, kept as a checked property rather than a caveat somebody
//! might quietly drop from the README.
//!
//! What stops that writer in production is not the chain. It is that the file
//! belongs to the daemon's uid and the session's uid cannot write it — and
//! this file, like the rest of the suite, runs everything under one uid. So it
//! asserts the mode that describes the boundary, `0o640`, and never the
//! boundary itself.
//!
//! The attacks on the serving decision are `tests/attestation.rs`; a legitimate
//! peer the daemon was too slow to reach is `tests/attestation_liveness.rs`.

// The daemon is macOS-only (`src/lib.rs`), so this whole file is. On any other
// platform the crate below compiles to nothing and the binary reports 0 tests —
// ABSENT rather than ignored, which is why the exact ignored count asserted in
// `scripts/verify.sh` is unaffected by this file existing.
#![cfg(any(target_os = "macos", keyless_force_xnu))]

mod support;

use std::time::Duration;

use keyless::audit::AuditLog;

use support::{
    DECOY_VALUE, daemon_config, policy_allowing_self, scratch, start_daemon, write_secrets,
};

#[test]
fn rewriting_a_row_breaks_the_chain() {
    let dir = scratch("audit-forge");
    let mut config = daemon_config(&dir);
    config.cache_ttl_seconds = 0;
    write_secrets(&config.stores.file.path, &[("DECOY", DECOY_VALUE)]);
    let running = start_daemon(&config, policy_allowing_self());

    // The peer is this test process, which is what `policy_allowing_self`
    // pinned; drive three requests through the client so there are rows.
    let store = keyless::store::daemon::DaemonStore::new(
        running.socket().to_path_buf(),
        Duration::from_secs(5),
    );
    for _ in 0..3 {
        let _ = keyless::store::Store::resolve(&store, "DECOY");
    }
    drop(running);

    let log = AuditLog::new(config.audit.to_path_buf());
    let rows = log.verify().expect("a fresh log must verify").rows;
    assert!(rows >= 3, "expected the daemon's rows, got {rows}");

    // The forgery. As the calling user, edit a row to say a different program
    // asked for the secret.
    let raw = std::fs::read_to_string(&config.audit).expect("read");
    let forged = raw.replace("\"decision\":\"allow\"", "\"decision\":\"deny\"");
    assert_ne!(
        forged, raw,
        "the substitution did not land, so nothing was forged"
    );
    std::fs::write(&config.audit, &forged).expect("write");

    let error = log.verify().expect_err("an edited row must not verify");
    assert!(error.to_string().contains("chain broken"), "{error}");

    // And the other forgery: recompute nothing, just delete a row.
    std::fs::write(&config.audit, &raw).expect("restore");
    assert!(log.verify().is_ok(), "the restore must put it back");
    let without_middle: String = raw
        .lines()
        .enumerate()
        .filter(|(index, _)| *index != 1)
        .map(|(_, line)| format!("{line}\n"))
        .collect();
    std::fs::write(&config.audit, without_middle).expect("write");
    assert!(log.verify().is_err(), "a deleted row must break the chain");

    // The hash is not the boundary — the file mode is. Assert the mode the
    // daemon creates, because the chain detects an edit only where the editor
    // cannot also recompute every hash after it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&config.audit)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "mode was {mode:04o}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_wholesale_rewrite_is_not_detected_by_the_chain_alone() {
    // The honest half. A writer who can rewrite the whole file can recompute
    // every hash and produce a log that verifies perfectly. This test exists
    // so that fact is a checked property rather than a caveat somebody might
    // quietly drop from the README.
    //
    // What stops it in production is that the file belongs to the daemon's
    // uid and the session's uid cannot write it — which this suite cannot
    // exercise, because it runs everything under one uid.
    let dir = scratch("audit-rewrite");
    let path = dir.join("audit.jsonl");
    let log = AuditLog::new(path.clone());
    let masker = keyless::mask::Masker::new();
    for i in 0..4 {
        log.append(&keyless::audit::Event::new(
            "resolve",
            keyless::State::Injected,
            vec![format!("NAME{i}")],
            &[] as &[String],
            &masker,
        ))
        .expect("append");
    }
    assert_eq!(log.verify().expect("verify").rows, 4);

    // Rewrite from scratch, as an attacker with write access would.
    std::fs::remove_file(&path).expect("remove");
    let forged = AuditLog::new(path.clone());
    forged
        .append(&keyless::audit::Event::new(
            "resolve",
            keyless::State::Injected,
            vec!["NOTHING_HAPPENED".to_owned()],
            &[] as &[String],
            &masker,
        ))
        .expect("append");

    assert_eq!(
        forged.verify().expect("a rewritten log verifies").rows,
        1,
        "a from-scratch rewrite produces a chain that verifies; only the file \
         mode stops it, and only across two uids"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
