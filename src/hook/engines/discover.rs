//! Where the Python engine is: `hooks/keyless_engine.py` under
//! `KEYLESS_PACK_DIR`, then under the setup receipt's `pack_dir`, and nowhere
//! else. [`super`] says why the list stops there.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{ENGINE_FILE, PACK_DIR_ENV, RECEIPT_KEY};
use crate::hook::env::Env;

/// Where a Python engine was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `KEYLESS_PACK_DIR`.
    Variable,
    /// The setup receipt's `pack_dir`.
    Receipt,
}

impl Source {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Source::Variable => PACK_DIR_ENV,
            Source::Receipt => "setup receipt",
        }
    }
}

/// The Python engine, and what led to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub path: PathBuf,
    pub source: Source,
}

/// The search for the Python engine: what it found and every path it tried.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Discovery {
    pub found: Option<Found>,
    pub looked: Vec<PathBuf>,
}

fn engine_under(dir: &Path) -> PathBuf {
    ENGINE_FILE
        .iter()
        .fold(dir.to_path_buf(), |at, part| at.join(part))
}

/// The receipt's `pack_dir`, when the receipt parses and holds one.
///
/// Read as a raw key rather than through `cmd::receipt::Receipt`, so a guard
/// never links the receipt type; a test pins the key's name, and
/// `cmd::receipt::Receipt::pack_dir` writes it.
#[must_use]
pub fn receipt_pack_dir(receipt: &Path) -> Option<PathBuf> {
    let bytes = std::fs::read(receipt).ok()?;
    match serde_json::from_slice::<Value>(&bytes)
        .ok()?
        .get(RECEIPT_KEY)?
    {
        Value::String(dir) if !dir.is_empty() => Some(PathBuf::from(dir)),
        _ => None,
    }
}

/// Find the Python engine: under `pack_dir` (the variable's value), then under
/// the receipt's `pack_dir`. A relative directory is skipped, never resolved
/// against the working directory.
#[must_use]
pub fn discover(pack_dir: Option<&OsStr>, receipt: &Path) -> Discovery {
    let mut discovery = Discovery::default();
    let candidates = [
        (
            pack_dir.filter(|d| !d.is_empty()).map(PathBuf::from),
            Source::Variable,
        ),
        (receipt_pack_dir(receipt), Source::Receipt),
    ];
    for (dir, source) in candidates {
        let Some(dir) = dir.filter(|d| d.is_absolute()) else {
            continue;
        };
        let path = engine_under(&dir);
        if path.is_file() {
            discovery.found = Some(Found { path, source });
            return discovery;
        }
        discovery.looked.push(path);
    }
    discovery
}

/// [`discover`] with this process's `KEYLESS_PACK_DIR` and the resolved
/// receipt.
#[must_use]
pub fn discover_for_process(env: &Env) -> Discovery {
    discover(
        std::env::var_os(PACK_DIR_ENV).as_deref(),
        &env.paths.receipt.path,
    )
}
