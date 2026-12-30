//! A generation somebody is still logging into is not the sweep's to retire.
//!
//! A daemon's renewal loop sweeps the session root on every tick, and
//! `keylessd login` builds a fresh generation in that same root from another
//! process. Two `Generations` over one root stand in for the two processes: the
//! lock that tells them apart belongs to the open file, not to the process, so
//! it separates them exactly as it separates a daemon from an operator's login.

#![cfg(any(target_os = "macos", keyless_force_xnu))]

mod daemon_proton_support;
mod support;

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use keyless::daemon::login::{Coordinates, Owner, establish, sweep};
use keyless::secret::Secret;
use keyless::store::proton::KeyProvider;
use keyless::store::proton_session::Generations;

use daemon_proton_support::session_verbs::{LogoutAnswer, stub_with_session_verbs};
use daemon_proton_support::{LISTING, TOKEN_DECOY};
use support::backend::Backend;
use support::generations::{current_generation, publish_generation_aged};
use support::proton::{Listing, stub_pass_cli_listing};
use support::{PROTON_DECOY, scratch};

const HOUR: Duration = Duration::from_secs(3600);

/// The grace a daemon at the default 30-second timeout gives a candidate.
const GRACE: Duration = Duration::from_secs(63);

/// The labels a sweep running `later` from now would retire.
fn retired_at(generations: &Generations, later: Duration) -> Vec<String> {
    generations
        .candidates(SystemTime::now() + later, GRACE)
        .iter()
        .map(keyless::store::proton_session::Candidate::label)
        .collect()
}

/// A root whose current generation was published an hour ago — the ordinary
/// state between two renewals.
fn root_published_an_hour_ago(dir: &Path) -> PathBuf {
    let root = dir.join("session");
    publish_generation_aged(&root, HOUR);
    root
}

#[test]
fn a_sweep_leaves_the_generation_another_process_is_logging_into() {
    let dir = scratch("generation-in-progress-login");
    let root = root_published_an_hour_ago(&dir);
    let before = current_generation(&root).expect("a current generation");
    let inner = stub_pass_cli_listing(
        &dir,
        &Backend::Injects(PROTON_DECOY),
        &Listing::Json(LISTING),
    );
    let vendor = stub_with_session_verbs(
        &dir,
        &inner,
        Duration::from_secs(2),
        true,
        LogoutAnswer::Ok,
        None,
    );
    let coordinates = Coordinates {
        binary: vendor,
        session_dir: root.clone(),
        key_provider: KeyProvider::Fs,
        credentials_file: dir.join("proton.json"),
        token_entry: "AGENT_TOKEN".to_owned(),
        extra: BTreeMap::new(),
        timeout_ms: 30_000,
    };
    let meta = std::fs::metadata(&dir).expect("stat the scratch directory");
    let owner = Owner {
        uid: meta.uid(),
        gid: meta.gid(),
    };

    let done = AtomicBool::new(false);
    let established = std::thread::scope(|scope| {
        let daemon = scope.spawn(|| {
            let generations = Generations::at(root.clone());
            while !done.load(Ordering::SeqCst) {
                let _ = sweep(
                    &coordinates,
                    owner,
                    &generations,
                    GRACE,
                    None,
                    &mut std::io::sink(),
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let established = establish(
            &coordinates,
            owner,
            true,
            &Secret::new(TOKEN_DECOY.to_owned()),
            Vec::new(),
            &Generations::at(root.clone()),
            &mut std::io::sink(),
        );
        done.store(true, Ordering::SeqCst);
        daemon.join().expect("the sweeping side must not panic");
        established
    });

    let name = established.expect("the sweep took the generation the login was building");
    assert_ne!(name.to_string(), before);
    assert_eq!(current_generation(&root), Some(name.to_string()));
    assert!(
        root.join(name.as_str()).is_dir(),
        "`current` names a generation that is not on disk"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_generation_being_built_outlasts_any_grace_and_its_leftover_does_not() {
    let dir = scratch("generation-in-progress-lock");
    let root = root_published_an_hour_ago(&dir);
    let daemon = Generations::at(root.clone());

    let login = Generations::at(root.clone());
    let (building, _) = login.create(None).expect("create a generation");
    assert_eq!(
        retired_at(&daemon, HOUR),
        Vec::<String>::new(),
        "a generation somebody is still building was offered for retirement"
    );

    // The process building it is gone, and so is its lock: an ordinary
    // leftover. Without this half, a rule that never retires an unpublished
    // generation would pass, and every crashed login would stay on disk.
    drop(login);
    assert_eq!(retired_at(&daemon, HOUR), [building.to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_generation_nobody_holds_still_gets_its_grace_from_its_own_creation() {
    // The instant between a generation's directory appearing and its lock
    // being taken, held still: the directory is there and nobody holds it.
    let dir = scratch("generation-in-progress-unlocked");
    let root = root_published_an_hour_ago(&dir);
    let daemon = Generations::at(root.clone());
    let (fresh, _) = Generations::at(root.clone())
        .create(None)
        .expect("create a generation");

    assert_eq!(
        retired_at(&daemon, Duration::ZERO),
        Vec::<String>::new(),
        "a generation created a moment ago was judged by when `current` was published"
    );
    assert_eq!(retired_at(&daemon, HOUR), [fresh.to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_superseded_generation_is_retired_while_a_newer_one_is_being_built() {
    // The control: passing over the generation being built must not hold up
    // the one `current` superseded an hour ago, whose clock never read off it.
    let dir = scratch("generation-in-progress-superseded");
    let root = dir.join("session");
    let superseded = publish_generation_aged(&root, 2 * HOUR);
    publish_generation_aged(&root, HOUR);
    let login = Generations::at(root.clone());
    let _building = login.create(None).expect("create a generation");

    let name = superseded.file_name().expect("a generation name");
    assert_eq!(
        retired_at(&Generations::at(root), Duration::ZERO),
        [name.to_string_lossy().into_owned()]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
