//! Getting the edited document onto disk: one writer at a time, never half a
//! file, and the previous bytes kept.
//!
//! # The three properties, and what each one costs to skip
//!
//! - **A lock around read-edit-write.** Many sessions can run this verb at
//!   once. Without the lock, two of them read the same file, each adds its own
//!   name, and the second rename deletes the first one's — exit 0 both times.
//! - **Write a sibling, then rename.** A crash or a full disk between
//!   truncating the file and finishing the write leaves a config the loader
//!   refuses, which makes EVERY name unreadable rather than just the one being
//!   declared. `rename(2)` within a directory is atomic: a reader sees the old
//!   file or the new one.
//! - **The previous bytes kept** at `<config>.bak`, replaced by each write.
//!   One level of undo, and the audit row carries the old declaration for
//!   anything further back.
//!
//! A config path that is a symlink — a dotfiles checkout, say — is written
//! THROUGH: the link stays a link and its target is what changes. Renaming over
//! the link itself would quietly turn it into a plain file and detach the
//! config from the repository it lived in.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Distinguishes two temporary files one process might make.
static NONCE: AtomicU64 = AtomicU64::new(0);

/// The file to actually write: the config path, with a symlink resolved.
///
/// # Errors
///
/// Any error but "not found" from resolving it. An absent file is written where
/// it was named.
pub fn target(config: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(config) {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(config.to_path_buf()),
        Err(error) => Err(error),
    }
}

/// The backup path for a target.
#[must_use]
pub fn backup_path(target: &Path) -> PathBuf {
    sibling(target, ".bak")
}

fn sibling(target: &Path, suffix: &str) -> PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// An exclusive lock on `<target>.lock`, released when dropped.
///
/// A separate file rather than the config itself, because the config is
/// replaced by rename: a lock held on the old inode says nothing to a process
/// that opens the new one.
pub struct Held(File);

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Take the lock, creating the directory and the lock file if needed.
///
/// # Errors
///
/// Creating either, or the lock call itself.
pub fn lock(target: &Path) -> io::Result<Held> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(sibling(target, ".lock"))?;
    file.lock()?;
    Ok(Held(file))
}

/// Replace `target` with `body`, keeping `previous` at the backup path.
///
/// Returns the backup path when there was a previous file to keep. The new
/// file takes the old one's permissions; a first file gets `0644`, the mode
/// `keyless init` has always produced, because it holds no value.
///
/// Requires the caller to hold [`lock`].
///
/// # Errors
///
/// Any write, sync or rename. On error the config is untouched: everything is
/// written to a sibling first, and the sibling is removed.
pub fn replace(target: &Path, previous: Option<&[u8]>, body: &[u8]) -> io::Result<Option<PathBuf>> {
    let mode = fs::metadata(target).map_or(0o644, |meta| {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o7777
    });

    let backup = match previous {
        Some(bytes) => {
            let backup = backup_path(target);
            write_then_rename(&backup, mode, bytes)?;
            Some(backup)
        }
        None => None,
    };
    write_then_rename(target, mode, body)?;
    Ok(backup)
}

fn write_then_rename(destination: &Path, mode: u32, body: &[u8]) -> io::Result<()> {
    let temp = sibling(
        destination,
        &format!(
            ".tmp.{}.{}",
            std::process::id(),
            NONCE.fetch_add(1, Ordering::Relaxed)
        ),
    );
    let written = (|| {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temp)?;
        // Set again after the open: the open's mode is filtered by the umask.
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(body)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, destination)
    })();
    // Unconditional: on success the rename already moved it and this is a
    // no-op; on failure it is the half-written sibling that must not pile up.
    let _ = fs::remove_file(&temp);
    written
}
