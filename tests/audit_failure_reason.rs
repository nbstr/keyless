//! Why a read failed, from the audit rows alone.

#![cfg(any(target_os = "macos", keyless_force_xnu))]

mod support;

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use keyless::State;
use keyless::audit::AuditLog;
use keyless::cmd::run::{Binding, RunRequest, TtyPolicy, Unresolved, run_as};
use keyless::error::StoreError;
use keyless::secret::Secret;
use keyless::store::daemon::DaemonStore;
use keyless::store::{Registry, Store};

use support::audit_rows::rows_for;
use support::{DECOY_VALUE, daemon_config, policy_allowing_self, scratch, start_daemon};

/// A store that answers each name its own way.
struct EachItsWay;

impl Store for EachItsWay {
    fn id(&self) -> &str {
        "decoy-store"
    }
    fn resolve(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        let store = self.id().to_owned();
        match name {
            "HELD" => Ok(Some(Secret::new(DECOY_VALUE.to_owned()))),
            "NUL" => Ok(Some(Secret::new("decoy\0value".to_owned()))),
            "UNREACHABLE" => Err(StoreError::Unavailable {
                store,
                detail: "no answer in time".to_owned(),
            }),
            // A vendor quoting a value back in its own error.
            "QUOTES" => Err(StoreError::Backend {
                store,
                detail: format!("bad request near {DECOY_VALUE}"),
            }),
            "HALF" => Err(StoreError::Misconfigured {
                store,
                detail: "no vault".to_owned(),
            }),
            _ => Ok(None),
        }
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// One run's audit row, its stderr, and the state it ended in.
fn ran(
    dir: &Path,
    names: &[&str],
    unusable: &[&str],
    on_unresolved: Unresolved,
) -> (String, String, State) {
    let audit = dir.join("client.jsonl");
    let _ = std::fs::remove_file(&audit);
    let log = AuditLog::new(audit.clone());
    let registry = Registry::new(vec![Box::new(EachItsWay)]);
    let bindings: Vec<Binding> = names
        .iter()
        .map(|name| Binding::parse(name).expect("a parseable spec"))
        .collect();
    let unusable: Vec<String> = unusable.iter().map(|&spec| spec.to_owned()).collect();
    let argv = [OsString::from("/usr/bin/true")];
    let mut notes = Vec::new();
    let outcome = run_as(
        RunRequest {
            bindings: &bindings,
            unusable: &unusable,
            argv: &argv,
            registry: &registry,
            audit: Some(&log),
            warnings: &[],
            tty: TtyPolicy::Pipes,
        },
        on_unresolved,
        &mut notes,
    )
    .expect("a command was given");
    let raw = std::fs::read_to_string(&audit).expect("a row was written");
    // The anchor travels with the log, so a second run starts a second chain.
    let _ = std::fs::remove_file(keyless::audit::anchor::path_for(&audit));
    (
        raw,
        String::from_utf8_lossy(&notes).into_owned(),
        outcome.state,
    )
}

fn failures(raw: &str) -> Vec<(String, String, String)> {
    let row: serde_json::Value = serde_json::from_str(raw).expect("a row is JSON");
    row["failures"]
        .as_array()
        .map(|failures| {
            failures
                .iter()
                .map(|failure| {
                    let field = |key: &str| failure[key].as_str().unwrap_or_default().to_owned();
                    (field("name"), field("kind"), field("reason"))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_degraded_row_says_why_for_every_name_in_the_banners_words() {
    let dir = scratch("audit-why-degraded");
    let (raw, notes, state) = ran(
        &dir,
        &["UNREACHABLE", "HALF", "NUL"],
        &["=NOTHING"],
        Unresolved::Degrade,
    );
    assert_eq!(state, State::Degraded);
    let said = failures(&raw);
    let kinds: Vec<(&str, &str)> = said
        .iter()
        .map(|(name, kind, _)| (name.as_str(), kind.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("(unusable request)", "unusable-request"),
            ("UNREACHABLE", "unavailable"),
            ("HALF", "misconfigured"),
            ("NUL", "unusable-value"),
        ],
        "{raw}"
    );
    for (name, _, reason) in &said[1..] {
        assert!(
            notes.contains(&format!("{name}: {reason}")),
            "the row's reason is not what stderr said of `{name}`: {reason}\n{notes}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_value_a_store_quotes_back_is_masked_in_the_row() {
    let dir = scratch("audit-why-masked");
    let (raw, _, state) = ran(&dir, &["HELD", "QUOTES"], &[], Unresolved::Degrade);
    assert_eq!(state, State::Degraded);
    assert!(!raw.contains(DECOY_VALUE), "the row leaked a value: {raw}");
    let (name, kind, reason) = &failures(&raw)[0];
    assert_eq!((name.as_str(), kind.as_str()), ("QUOTES", "backend"));
    assert!(reason.ends_with("bad request near [keyless:HELD]"), "{raw}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_row_says_which_name_refused_it() {
    let dir = scratch("audit-why-refused");
    let (raw, _, state) = ran(&dir, &["HELD", "MISSING"], &[], Unresolved::Degrade);
    assert_eq!(state, State::Refused);
    let said = failures(&raw);
    assert_eq!(said.len(), 1, "a name that resolved has no failure: {raw}");
    assert_eq!(
        (said[0].0.as_str(), said[0].1.as_str()),
        ("MISSING", "not-found")
    );

    let (raw, _, state) = ran(&dir, &["UNREACHABLE"], &[], Unresolved::Refuse);
    assert_eq!(state, State::Refused);
    assert_eq!(failures(&raw)[0].1, "unavailable", "{raw}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_row_for_a_run_that_got_everything_has_no_new_field() {
    let dir = scratch("audit-why-injected");
    let (raw, _, state) = ran(&dir, &["HELD"], &[], Unresolved::Degrade);
    assert_eq!(state, State::Injected);
    let row: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&raw).expect("a row is JSON");
    let keys: std::collections::BTreeSet<&str> = row.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        std::collections::BTreeSet::from([
            "hash",
            "v",
            "ts",
            "ts_ms",
            "verb",
            "state",
            "cwd",
            "names",
            "unresolved",
            "argv",
            "argv_truncated",
            "exit_code",
            "identities",
            "prev",
        ])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `security` stand-in: serves `HELD`, and refuses every other name in words
/// that quote `HELD`'s value back.
fn quoting_store_stub(dir: &Path) -> std::path::PathBuf {
    let body = format!(
        "#!/bin/sh\n\
         case \"$1\" in\n\
         \x20 list-keychains) echo '\"/tmp/stub.keychain-db\"'; exit 0 ;;\n\
         esac\n\
         case \"$*\" in\n\
         \x20 *HELD*) printf '%s\\n' '{DECOY_VALUE}'; exit 0 ;;\n\
         esac\n\
         echo 'security: refused near {DECOY_VALUE}' >&2\n\
         exit 51\n"
    );
    support::install_executable(&dir.join("security-quoting"), &body)
}

#[test]
fn the_daemons_row_carries_the_stores_words_without_a_value_it_holds() {
    let dir = scratch("audit-why-daemon");
    let mut config = daemon_config(&dir);
    config.stores.file.enabled = false;
    config.stores.keychain.enabled = true;
    config.stores.keychain.binary = quoting_store_stub(&dir).into();
    let running = start_daemon(&config, policy_allowing_self());
    let store = DaemonStore::new(running.socket().to_path_buf(), Duration::from_secs(10));
    let held = store
        .resolve("HELD")
        .expect("the store answers")
        .expect("a value comes back");
    assert_eq!(held.expose(), DECOY_VALUE);
    assert!(store.resolve("REFUSED_NAME").is_err());
    drop(running);

    let raw = std::fs::read_to_string(&config.audit).expect("read the audit log");
    assert!(
        !raw.contains(DECOY_VALUE),
        "the daemon's log leaked a value it holds:\n{raw}"
    );
    let row = &rows_for(&raw, "REFUSED_NAME")[0];
    assert_eq!(row["decision"], "store-verdict");
    let reason = row["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("security: refused near [keyless:HELD]"),
        "{row}"
    );
    assert!(rows_for(&raw, "HELD")[0].get("reason").is_none());
    AuditLog::new(config.audit.to_path_buf())
        .verify()
        .expect("the chain verifies");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_daemons_row_says_why_a_store_was_silent() {
    let dir = scratch("audit-why-silent");
    let mut config = daemon_config(&dir);
    config.stores.file.enabled = false;
    config.stores.keychain.enabled = true;
    config.stores.keychain.binary = dir.join("no-such-binary").into();
    let running = start_daemon(&config, policy_allowing_self());
    let store = DaemonStore::new(running.socket().to_path_buf(), Duration::from_secs(10));
    assert!(store.resolve("SILENT_NAME").is_err());
    drop(running);
    let raw = std::fs::read_to_string(&config.audit).expect("read the audit log");
    let row = &rows_for(&raw, "SILENT_NAME")[0];
    assert_eq!(row["decision"], "store-silent");
    let reason = row["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("no-such-binary"), "{row}");
    let _ = std::fs::remove_dir_all(&dir);
}
