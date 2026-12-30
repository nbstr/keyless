//! The never-block invariant under attack, rather than under failure.
//!
//! [`never_block`](../never_block.rs) covers the failures a store is *expected*
//! to have: absent, unhealthy, empty-handed, slow. Every one of them is
//! something the world does to `keyless`.
//!
//! This file covers what an ATTACKER does to it, and every property here was
//! found by falsifying the README's Rule 1 — *"there is no code path in which
//! `keyless run` exits without spawning the child"* — rather than by reading
//! the code. Each one ended in the same place: **no child process, and nothing
//! on screen saying why.**
//!
//! # Four files, one threat model
//!
//! This file holds the cases where the attack is a BACKEND misbehaving while it
//! is being asked, and the doctrine above governs the other three the same way:
//!
//! * [`hostile_input`](../hostile_input.rs) — input that ends the run before
//!   any store is asked: the argument list, and a config file that is not a
//!   file.
//! * [`hostile_env`](../hostile_env.rs) — the environment handed to the child,
//!   or refused before it is built: which variable a secret may be bound to,
//!   and what `execve` will not accept.
//! * [`hostile_pipes`](../hostile_pipes.rs) — a descriptor nobody closes and
//!   nobody drains, after the spawn.
//!
//! Named rather than numbered, and that is what the index is for. The sections
//! this file used to carry ran 1, 2, 3, 4, 6, 7, 8 from its founding commit
//! onwards: a missing §5 is a number nobody audits, where a missing file is a
//! dead link in the paragraph above.
//!
//! # How each of these is proved
//!
//! By a side effect the parent cannot fake. A test that asserts on `run`'s
//! return value is asserting on the thing under test; a file that only the
//! CHILD could have written is not. So every test here spawns a child whose
//! whole job is to write a marker, and reads the marker.
//!
//! # Two shapes of failure, and only one of them is an exit code
//!
//! A refusal exits. A **hang** does not — it produces no output, no exit code
//! and no evidence, and under `cargo test` it stops the whole suite rather than
//! failing one case. So **every case in this file runs inside
//! [`support::within`]**, which abandons a body that stalls and turns it into a
//! named red test.
//!
//! Every case, not only the ones whose subject is a hang. A case that merely
//! SETS UP a hostile fixture can stall in its setup — the never-drained-stdin
//! case in [`hostile_pipes`](../hostile_pipes.rs) builds a process that holds a
//! pipe's read end open, and a mis-built one wedges the case before its first
//! assertion. The bound costs one thread and removes the only failure mode that
//! reports nothing at all, so there is no case worth exempting.
//!
//! [`support::PATIENCE`] is the default. A case gets its own bound only where
//! the number is load-bearing, and then the comment beside it says why — the
//! 60 s on the flooding-backend case is deliberately far longer than the 500 ms
//! deadline it drives, because that gap is what proves the memory CAP rather
//! than the deadline is doing the work.
//!
//! # Platform
//!
//! Both. Every property here is POSIX rather than Darwin-specific, and this
//! file runs on macOS and Linux alike — the crate's four XNU calls are gated
//! into the daemon, which nothing in this file touches.
//!
//! **Write each fixture so that it proves the same thing on both.** A case
//! whose validity rests on a shell detail is not a test: the never-drained-stdin
//! case in [`hostile_pipes`](../hostile_pipes.rs) passed on macOS and hung on
//! Linux for one reason — `/bin/sh -c` EXECs the command on macOS and dash
//! FORKS it on Debian — and on the platform where it passed it was checking
//! nothing at all.

mod support;

use std::path::Path;
use std::time::Duration;

use keyless::State;
use keyless::store::keychain::KeychainStore;
use keyless::store::{Registry, Store};

use support::{
    DECOY_VALUE, PATIENCE, Stub, install_executable, run_with, scratch, stub_security, within,
    witness, witnessed,
};

/// A `security` stand-in that behaves badly in one specific way.
///
/// Installed through [`support::install_executable`] rather than written and
/// `chmod`ded here, and that is not a tidiness preference. Every case in this
/// file writes a stub and then reaches it through a spawned child, and they run
/// on many threads at once — which is precisely the arrangement in which a
/// `fork` on one thread copies the descriptor another thread is writing a stub
/// through, and `execve` then refuses the stub as busy. See that function for
/// the mechanism and why close-on-exec does not cover it.
fn hostile_security(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    install_executable(&dir.join(name), &format!("#!/bin/sh\n{body}"))
}

// -------------------------------------------------------------------------
// Ask: the keychain backend, which is the one enabled by default.
// -------------------------------------------------------------------------

#[test]
fn a_keychain_binary_that_never_answers_still_spawns_the_child() {
    within(
        PATIENCE,
        "a_keychain_binary_that_never_answers_still_spawns_the_child",
        || {
            // The adapter called `Command::output`, which has no deadline. A `security`
            // that sleeps therefore hung `keyless run` with no child, no stderr and no
            // exit code — measured, killed at 45 s. The two network backends already
            // routed through a deadline and degraded at 10 s under the same attack.
            let dir = scratch("keychain-hangs");
            let marker = dir.join("witness");
            let stub = hostile_security(&dir, "security-sleeps", "sleep 120\n");

            let registry = Registry::new(vec![Box::new(
                KeychainStore::new(stub, "keyless".to_owned())
                    .with_timeout(Duration::from_millis(400)),
            )]);

            let argv = witness(&marker, "DECOY", 42);
            let (outcome, notes) = run_with(&registry, &["DECOY"], &argv, &[]);

            assert_eq!(
                witnessed(&marker),
                "<unset>",
                "the child must run with an unmodified environment"
            );
            assert_eq!(
                outcome.exit_code, 42,
                "the child's exit code must come back"
            );
            assert_eq!(outcome.state, State::Degraded);
            assert!(notes.contains("DEGRADED"), "no banner: {notes}");
            // Only an expired deadline writes this. How long the run took also
            // counts how long this machine needed to start the two children.
            assert!(
                notes.contains("no answer within 400 ms"),
                "the deadline was not enforced: {notes}"
            );
        },
    );
}

#[test]
fn a_keychain_binary_that_streams_forever_is_bounded_in_memory_not_just_in_time() {
    within(
        Duration::from_secs(60),
        "a_keychain_binary_that_streams_forever_is_bounded_in_memory_not_just_in_time",
        || {
            // The same absent deadline, in its expensive form: a `security` that copies
            // `/dev/zero` to its stdout reached 2.7 GB resident in 12 s and was still
            // climbing at 40 s. `Command::output` reads to end of stream, and there is
            // no end.
            //
            // **A deadline alone does not fix this, and the first version of this test
            // proved it.** With the read still unbounded, a 500 ms deadline against
            // `dd if=/dev/zero` allocated and scrubbed enough that this test
            // intermittently blew past a THIRTY-SECOND wall clock on a loaded machine —
            // a green suite that failed once in several runs, for the exact defect it
            // was written to close. How long a flood runs and how much arrives in that
            // time are two different bounds, and only the second one is about memory.
            //
            // So the read is capped, and the giveaway that the cap is what is working
            // is this case's own bound: **60 seconds**, far longer than the 500 ms
            // lookup deadline. If this test ever fails on time again, the cap is gone.
            let dir = scratch("keychain-floods");
            let marker = dir.join("witness");
            let stub = hostile_security(
                &dir,
                "security-floods",
                "case \"$1\" in\n\
             \x20 find-generic-password) exec /bin/dd if=/dev/zero bs=65536 ;;\n\
             esac\n\
             exit 1\n",
            );

            let registry = Registry::new(vec![Box::new(
                KeychainStore::new(stub, "keyless".to_owned())
                    .with_timeout(Duration::from_millis(500)),
            )]);

            let argv = witness(&marker, "DECOY", 7);
            let (outcome, notes) = run_with(&registry, &["DECOY"], &argv, &[]);

            assert_eq!(witnessed(&marker), "<unset>");
            assert_eq!(outcome.exit_code, 7);
            assert_eq!(outcome.state, State::Degraded);
            assert!(
                notes.contains("no answer within 500 ms"),
                "the flood did not end at its deadline: {notes}"
            );
        },
    );
}

#[test]
fn a_backend_that_produces_more_than_the_cap_is_an_error_not_a_truncated_value() {
    within(
        Duration::from_secs(60),
        "a_backend_that_produces_more_than_the_cap_is_an_error_not_a_truncated_value",
        || {
            // The cap must not hand back a PREFIX. A truncated credential is a silently
            // wrong one: it injects, the child runs, and the remote end rejects it for
            // a reason nothing on this machine can explain.
            //
            // 12 MB, over the 8 MiB cap, from a stub that EXITS — so nothing here is a
            // timeout, and the error can only come from the cap itself.
            let dir = scratch("cap-not-truncation");
            let marker = dir.join("witness");
            let stub = hostile_security(
                &dir,
                "security-oversized",
                "case \"$1\" in\n\
             \x20 find-generic-password) exec /bin/dd if=/dev/zero bs=1048576 count=12 ;;\n\
             esac\n\
             exit 1\n",
            );

            let registry = Registry::new(vec![Box::new(
                KeychainStore::new(stub, "keyless".to_owned())
                    .with_timeout(Duration::from_secs(30)),
            )]);

            let argv = witness(&marker, "DECOY", 5);
            let (outcome, notes) = run_with(&registry, &["DECOY"], &argv, &[]);

            assert_eq!(witnessed(&marker), "<unset>", "nothing may be injected");
            assert_eq!(outcome.exit_code, 5, "the child's exit code must come back");
            assert_eq!(outcome.state, State::Degraded);
            assert!(
                notes.contains("more than"),
                "the reason must name the cap rather than a timeout: {notes}"
            );

            // The negative control: a value just UNDER the cap still resolves, so the
            // assertion above is about the cap and not about `dd` output being rejected
            // on some other ground.
            let under = hostile_security(
                &dir,
                "security-large-but-legal",
                "case \"$1\" in\n\
             \x20 find-generic-password) exec /usr/bin/head -c 1048576 /dev/zero ;;\n\
             esac\n\
             exit 1\n",
            );
            let store = KeychainStore::new(under, "keyless".to_owned())
                .with_timeout(Duration::from_secs(30));
            // NUL bytes are valid UTF-8, so a megabyte of them is a legal `Secret`.
            assert!(
                store.resolve("DECOY").is_ok(),
                "a 1 MB value is under the cap and must still resolve"
            );
        },
    );
}

#[test]
fn a_healthy_keychain_lookup_still_resolves_under_the_new_deadline() {
    within(
        PATIENCE,
        "a_healthy_keychain_lookup_still_resolves_under_the_new_deadline",
        || {
            // The negative control for the two above: a deadline that refused every
            // lookup would pass both of them and break the product.
            let dir = scratch("keychain-still-works");
            let marker = dir.join("witness");
            let stub = stub_security(&dir, &Stub::Returns(DECOY_VALUE));
            let registry = Registry::new(vec![Box::new(KeychainStore::new(
                stub,
                "keyless".to_owned(),
            ))]);

            let (outcome, _) = run_with(&registry, &["DECOY"], &witness(&marker, "DECOY", 0), &[]);
            assert_eq!(witnessed(&marker), DECOY_VALUE);
            assert_eq!(outcome.state, State::Injected);
        },
    );
}

// -------------------------------------------------------------------------
// Ask all six at once: what sequential resolution used to cost.
// -------------------------------------------------------------------------

#[test]
fn names_that_all_time_out_cost_one_deadline_and_not_one_each() {
    within(
        Duration::from_secs(60),
        "names_that_all_time_out_cost_one_deadline_and_not_one_each",
        || {
            // Sequential resolution made N unresolvable names cost N × the deadline.
            // Measured: three names, 36.03 s before the child ran. Thirty is five
            // minutes. The command does still run at the end of it, which is worse than
            // failing — nothing on screen says that waiting is the correct thing to do.
            //
            // # Why this is not a stopwatch
            //
            // The obvious check times the run and requires it to come in under some
            // number between one deadline and N of them. **There is no such number on
            // a machine that is busy.** A deadline is wall clock and does not stretch,
            // so the sequential cost stays exactly where it is while the concurrent
            // one grows with the contention until the two meet — and a threshold that
            // has to sit BETWEEN two behaviours cannot be widened out of trouble, only
            // replaced. This case timed six lookups against five seconds, and its own
            // cost sat close enough to that line for ordinary contention to cross it.
            //
            // So the stubs answer the question themselves. Each registers its arrival
            // and then waits for the other five, and only a rendezvous that COMPLETES
            // writes the witness. Six lookups that overlap complete it in the time six
            // shells take to start; six that take turns cannot complete it at all,
            // because the first is killed at its own deadline long before the second
            // is spawned. That is an EVENT, and an event reads the same on an idle
            // machine and a saturated one.
            //
            // It is also a stricter question than the stopwatch asked, deliberately:
            // a lookup pool that ran some of the names at a time would have come in
            // under five seconds and still cost more than one deadline. Nothing here
            // pools — `resolve_all` gives every binding its own thread — so the
            // rendezvous is the property, not an approximation of it.
            //
            // # Why the rendezvous has two phases and not one
            //
            // Counting arrivals once is not enough, and the mistake is worth keeping
            // written down because it looks correct and passes: a stub killed at its
            // deadline leaves its arrival marker behind, so six arrivals ONE AFTER
            // ANOTHER satisfy a count of six just as well as six at once. Measured
            // against a deliberately sequential resolution, a single-phase rendezvous
            // went green.
            //
            // The acknowledgement is what makes it a count of the LIVING. Writing one
            // requires having already seen all six arrive, which cannot happen before
            // the sixth is spawned — so six acknowledgements require six stubs that
            // were all still alive at that instant, which is the property. A run that
            // takes the names in turn, or in batches, gets at most one.
            let dir = scratch("sequential-resolution");
            let marker = dir.join("witness");
            let live = dir.join("live");
            let acked = dir.join("acked");
            std::fs::create_dir_all(&live).expect("the rendezvous needs a directory");
            std::fs::create_dir_all(&acked).expect("the rendezvous needs a directory");
            let together = dir.join("all-six-at-once");
            let stub = hostile_security(
                &dir,
                "security-rendezvous",
                &format!(
                    "case \"$1\" in\n\
                     \x20 list-keychains) echo '\"/tmp/stub.keychain-db\"'; exit 0 ;;\n\
                     esac\n\
                     : > '{live}'/$$\n\
                     n=0\n\
                     while [ \"$n\" -lt 6 ]; do\n\
                     \x20 set -- '{live}'/*\n\
                     \x20 n=$#\n\
                     \x20 [ \"$n\" -lt 6 ] && sleep 0.05\n\
                     done\n\
                     : > '{acked}'/$$\n\
                     n=0\n\
                     while [ \"$n\" -lt 6 ]; do\n\
                     \x20 set -- '{acked}'/*\n\
                     \x20 n=$#\n\
                     \x20 [ \"$n\" -lt 6 ] && sleep 0.05\n\
                     done\n\
                     : > '{together}'\n\
                     sleep 120\n",
                    live = live.display(),
                    acked = acked.display(),
                    together = together.display(),
                ),
            );

            // Long enough that six shells reach their first command inside it however
            // busy the machine is, which is a one-sided requirement rather than a
            // threshold — and short enough that the sequential shape this case exists
            // to catch costs six of them and still reports through the assertion
            // below rather than through the bound above.
            let registry = Registry::new(vec![Box::new(
                KeychainStore::new(stub, "keyless".to_owned()).with_timeout(Duration::from_secs(4)),
            )]);

            let argv = witness(&marker, "A", 12);
            let (outcome, notes) = run_with(&registry, &["A", "B", "C", "D", "E", "F"], &argv, &[]);

            assert_eq!(witnessed(&marker), "<unset>");
            assert_eq!(outcome.exit_code, 12);
            assert_eq!(outcome.unresolved.len(), 6);
            assert!(
                together.exists(),
                "the six lookups never overlapped, so they are being taken in turn \
                 and N names cost N deadlines again: {notes}"
            );
        },
    );
}
