//! `declare` and `undeclare`, driven in-process against a fake store.
//!
//! The fake is the [`crate::store::Store`] seam, so these cases run the real
//! registry, the real document edit and the real write; only the vendor is
//! replaced. The binary end — the audit row, the flags — is `tests/cli_declare.rs`.

mod change;
mod flow;
mod persist;
mod retarget;
mod shape;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use super::{DeclareRequest, Outcome, declare};
use crate::config::Config;
use crate::error::StoreError;
use crate::secret::Secret;
use crate::store::{Registry, Store};

/// A value no output may ever contain.
pub(super) const DECOY: &str = "decoy-Dc17-never-printed-by-declare-0909";

/// How the fake store answers.
#[derive(Clone, Copy)]
pub(super) enum Answer {
    Value(&'static str),
    Absent,
    Fails,
}

struct Fake(Answer);

impl Store for Fake {
    fn id(&self) -> &str {
        "keychain"
    }
    fn resolve(&self, _name: &str) -> Result<Option<Secret>, StoreError> {
        match self.0 {
            Answer::Value(value) => Ok(Some(Secret::new(value.to_owned()))),
            Answer::Absent => Ok(None),
            Answer::Fails => Err(StoreError::Unavailable {
                store: "keychain".to_owned(),
                detail: "the stub store is down".to_owned(),
            }),
        }
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// A fresh directory for one case.
pub(super) fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "keyless-declare-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Write `body` as `<dir>/config.json` and return its path.
pub(super) fn config_at(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("config.json");
    std::fs::write(&path, body).expect("write config");
    path
}

/// What one `declare` call produced, and which routes the store was asked about.
pub(super) struct Ran {
    pub outcome: Outcome,
    pub out: String,
    pub notes: String,
    /// The declaration of the name, as each lookup's config carried it. Empty
    /// means the store was never asked.
    pub asked: Vec<Option<String>>,
}

/// Run `declare NAME --store keychain` with `coordinates`, against `answer`.
pub(super) fn run(
    config: &Path,
    name: &str,
    coordinates: &[(&'static str, Option<&str>)],
    labels: &[(&'static str, Option<&str>)],
    retarget: bool,
    answer: Answer,
) -> Ran {
    run_on(
        "keychain",
        config,
        name,
        coordinates,
        labels,
        retarget,
        answer,
    )
}

/// [`run`], naming the store.
pub(super) fn run_on(
    store: &str,
    config: &Path,
    name: &str,
    coordinates: &[(&'static str, Option<&str>)],
    labels: &[(&'static str, Option<&str>)],
    retarget: bool,
    answer: Answer,
) -> Ran {
    let asked: RefCell<Vec<Option<String>>> = RefCell::new(Vec::new());
    let lookup = |candidate: &Config| {
        asked.borrow_mut().push(
            candidate
                .secrets
                .get(name)
                .map(|route| serde_json::to_string(route).expect("route serialises")),
        );
        Registry::new(vec![Box::new(Fake(answer))])
    };
    let request = DeclareRequest {
        config,
        name,
        store,
        coordinates,
        labels,
        retarget,
        lookup: &lookup,
    };
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let outcome = declare(&request, &mut out, &mut notes).expect("in-memory writers");
    Ran {
        outcome,
        out: String::from_utf8(out).expect("utf-8"),
        notes: String::from_utf8(notes).expect("utf-8"),
        asked: asked.into_inner(),
    }
}

/// The parsed config on disk.
pub(super) fn on_disk(config: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(config).expect("read config"))
        .expect("the config is JSON")
}

/// `secrets.<name>` on disk.
pub(super) fn declared(config: &Path, name: &str) -> Option<serde_json::Value> {
    on_disk(config)
        .get("secrets")
        .and_then(|secrets| secrets.get(name))
        .cloned()
}

/// A config with one keychain name already declared, and two things a
/// round-trip through `Config` would delete: an unknown store section and an
/// unknown top-level key.
pub(super) const BASE: &str = r#"{
  "stores": { "keychain": { "service": "svc" }, "a-later-store": { "x": 1 } },
  "a-later-key": true,
  "secrets": {
    "EXISTING": { "store": "keychain", "account": "demo", "note": "kept" }
  }
}"#;
