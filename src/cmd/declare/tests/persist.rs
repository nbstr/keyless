//! One writer at a time, and a symlinked config written through.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::super::{DeclareRequest, declare};
use super::{Answer, BASE, DECOY, config_at, declared, run, scratch};
use crate::config::Config;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::{Registry, Store};

/// A store that takes a while to answer, so every writer is inside its
/// read-edit-write at once unless something makes them take turns.
struct Slow;

impl Store for Slow {
    fn id(&self) -> &str {
        "keychain"
    }
    fn resolve(&self, _name: &str) -> Result<Option<Secret>, StoreError> {
        std::thread::sleep(Duration::from_millis(60));
        Ok(Some(Secret::new(DECOY.to_owned())))
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

#[test]
fn concurrent_declarations_all_land() {
    // Without the lock, every writer reads the same file, waits on the store,
    // and renames its own copy over the others' — each exits 0, and only the
    // last name survives.
    const WRITERS: usize = 6;
    let dir = scratch("concurrent");
    let config = Arc::new(config_at(&dir, BASE));
    let landed = Arc::new(AtomicUsize::new(0));

    let handles: Vec<_> = (0..WRITERS)
        .map(|i| {
            let config = Arc::clone(&config);
            let landed = Arc::clone(&landed);
            std::thread::spawn(move || {
                let name = format!("NAME_{i}");
                let lookup = |_: &Config| Registry::new(vec![Box::new(Slow)]);
                let request = DeclareRequest {
                    config: &config,
                    name: &name,
                    store: "keychain",
                    coordinates: &[("account", Some("demo"))],
                    labels: &[],
                    retarget: false,
                    lookup: &lookup,
                };
                let outcome = declare(&request, &mut Vec::new(), &mut Vec::new()).expect("writers");
                if outcome.exit_code == 0 {
                    landed.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("writer thread");
    }

    assert_eq!(landed.load(Ordering::SeqCst), WRITERS);
    let missing: Vec<String> = (0..WRITERS)
        .map(|i| format!("NAME_{i}"))
        .filter(|name| declared(&config, name).is_none())
        .collect();
    assert!(
        missing.is_empty(),
        "every writer reported success and these are gone: {missing:?}"
    );
}

#[test]
fn a_symlinked_config_is_written_through_and_stays_a_link() {
    let dir = scratch("symlink");
    let real = config_at(&dir, BASE);
    let link = dir.join("linked.json");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    let ran = run(
        &link,
        "NEW_NAME",
        &[("account", Some("demo"))],
        &[],
        false,
        Answer::Value(DECOY),
    );
    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the write replaced the link with a plain file"
    );
    assert!(
        declared(&real, "NEW_NAME").is_some(),
        "the target was not written"
    );
}

#[test]
fn the_new_file_keeps_the_old_ones_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("mode");
    let config = config_at(&dir, BASE);
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let ran = run(
        &config,
        "NEW_NAME",
        &[("account", Some("demo"))],
        &[],
        false,
        Answer::Value(DECOY),
    );
    assert_eq!(ran.outcome.exit_code, 0, "{}", ran.notes);
    let mode = std::fs::metadata(&config)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the mode was not kept");
}
