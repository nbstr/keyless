//! The names-only view a protected `Read` is redirected to, byte for byte the
//! Python module's `_render_dir`, `_prune` and `_write_view`.
//!
//! Every byte written is a literal from this file or a name `names_in`
//! validated whole against a bounded identifier pattern. There is no code path
//! on which a value reaches the view.

use std::cell::RefCell;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::super::{note_or_unknown, remedy};
use crate::audit::sha256;
use crate::hook::pyos::{self, Host, Raised};

/// A view older than this is pruned.
const RENDER_TTL: Duration = Duration::from_secs(6 * 3600);
/// At most this many entries are looked at per prune.
const RENDER_MAX: usize = 200;

/// `$KEYLESS_HOOKS_STATE`, else `$TMPDIR`, else `/tmp`, each only when set and
/// not empty, then `keyless-hook-views`.
fn render_dir() -> String {
    let base = ["KEYLESS_HOOKS_STATE", "TMPDIR"]
        .iter()
        .find_map(|name| std::env::var_os(name).filter(|v| !v.is_empty()))
        .map_or_else(|| "/tmp".to_owned(), |v| pyos::lossy(&v));
    pyos::join(&base, &["keyless-hook-views"])
}

/// Drop views older than the TTL. Bounded, and never fatal: housekeeping runs
/// beside a verdict and must never change one.
fn prune(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.take(RENDER_MAX) {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let stale = fs::metadata(&path)
            .and_then(|m| m.modified())
            .is_ok_and(|mtime| now.duration_since(mtime).is_ok_and(|age| age > RENDER_TTL));
        if stale {
            let _ = fs::remove_file(&path);
        }
    }
}

/// `os.makedirs(directory, mode=0o700, exist_ok=True)`: the parents with the
/// default mode, the leaf with `0o700`, and an existing directory is no error.
fn make_dirs(directory: &Path) -> std::io::Result<()> {
    if directory.is_dir() {
        return Ok(());
    }
    if let Some(parent) = directory.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    match DirBuilder::new().mode(0o700).create(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && directory.is_dir() => {
            Ok(())
        }
        other => other,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The view's text for `path`.
fn blob(path: &str, names: &[String], note: &str, host: &Host) -> Result<String, Raised> {
    let mut lines = vec![
        format!("# keyless: {path} holds credentials."),
        "# This is a NAMES-ONLY view. No value from that file appears below,".to_owned(),
        "# and no value from it is available to this session.".to_owned(),
        "#".to_owned(),
    ];
    if names.is_empty() {
        lines.push(format!(
            "# no names could be read from this file ({}).",
            note_or_unknown(note)
        ));
        lines.push("# its content is withheld in full.".to_owned());
    } else {
        let advice = remedy(names, "# ", host)?;
        lines.extend(advice.split('\n').map(str::to_owned));
        lines.push(String::new());
        lines.extend(names.iter().map(|n| format!("{n}=[keyless:redacted]")));
    }
    Ok(lines.join("\n") + "\n")
}

/// A view's path and bytes.
pub type View = (String, Vec<u8>);

thread_local! {
    /// Set while the shadow run of the Rust engine is deciding on this thread:
    /// a view is collected here instead of written, so the Python engine's view,
    /// which is the one the agent is pointed at, is never overwritten.
    static CAPTURED: RefCell<Option<Vec<View>>> = const { RefCell::new(None) };
}

/// Run `f` with every view it writes on this thread collected rather than
/// written, and return them, path and bytes, in the order they were made. The
/// path is the one the check reports, so the engine's message is unchanged.
pub fn capturing<T>(f: impl FnOnce() -> T) -> (T, Vec<View>) {
    let before = CAPTURED.with(|cell| cell.replace(Some(Vec::new())));
    let out = f();
    let views = CAPTURED
        .with(|cell| cell.replace(before))
        .unwrap_or_default();
    (out, views)
}

/// Collect `text` for `target` when this thread is capturing; `true` when it was.
fn captured(target: &str, text: &str) -> bool {
    CAPTURED.with(|cell| match cell.borrow_mut().as_mut() {
        Some(views) => {
            views.push((target.to_owned(), text.as_bytes().to_vec()));
            true
        }
        None => false,
    })
}

/// Write the names-only view of `path` and return where, or `None` when it
/// could not be written.
///
/// # Errors
///
/// Where Python's raises: see [`remedy`].
pub fn write_view(
    path: &str,
    names: &[String],
    note: &str,
    host: &Host,
) -> Result<Option<String>, Raised> {
    let text = blob(path, names, note, host)?;
    let directory = render_dir();
    let digest = hex(&sha256::digest(path.as_bytes()));
    let name = format!("{}.env", digest.get(..16).unwrap_or(&digest));
    let target = pyos::join(&directory, &[&name]);
    if captured(&target, &text) {
        return Ok(Some(target));
    }
    let Some(dir) = pyos::to_path(&directory) else {
        return Ok(None);
    };
    if make_dirs(&dir).is_err() {
        return Ok(None);
    }
    prune(&dir);
    let Some(target_path) = pyos::to_path(&target) else {
        return Ok(None);
    };
    let written = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&target_path)
        .and_then(|mut file| file.write_all(text.as_bytes()));
    if written.is_err() {
        return Ok(None);
    }
    Ok(Some(target))
}
