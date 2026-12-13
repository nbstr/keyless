//! The filesystem questions `os.path` and `glob` ask.

use std::path::{Path, PathBuf};

use super::{Host, lossy};

fn os_path(p: &str) -> Option<&Path> {
    // A path holding NUL is a `ValueError` in Python, which every caller here
    // treats as "no such file".
    (!p.contains('\0')).then(|| Path::new(p))
}

/// `os.path.lexists`.
#[must_use]
pub fn lexists(p: &str) -> bool {
    os_path(p).is_some_and(|p| std::fs::symlink_metadata(p).is_ok())
}

/// `os.path.isdir`.
#[must_use]
pub fn isdir(p: &str) -> bool {
    os_path(p).is_some_and(|p| std::fs::metadata(p).is_ok_and(|m| m.is_dir()))
}

/// `os.readlink`, as a string.
fn readlink(p: &str) -> Option<String> {
    os_path(p)
        .and_then(|p| std::fs::read_link(p).ok())
        .map(|t| lossy(t.as_os_str()))
}

fn is_symlink(p: &str) -> Option<bool> {
    let meta = std::fs::symlink_metadata(os_path(p)?).ok()?;
    Some(meta.file_type().is_symlink())
}

/// `posixpath.realpath(filename, strict=False)`, CPython 3.13 and later:
/// symlinks resolved one component at a time, a missing component kept as
/// written, a loop left unresolved where it closes.
#[must_use]
pub fn realpath(filename: &str, host: &Host) -> String {
    enum Part {
        Name(String),
        // The symlink whose target has just been resolved.
        Resolved(String),
    }
    let mut rest: Vec<Part> = filename
        .split('/')
        .rev()
        .map(|s| Part::Name(s.to_owned()))
        .collect();
    let mut path = if filename.starts_with('/') {
        "/".to_owned()
    } else {
        host.cwd.clone().unwrap_or_default()
    };
    let mut seen: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    while let Some(part) = rest.pop() {
        let name = match part {
            Part::Resolved(link) => {
                seen.insert(link, Some(path.clone()));
                continue;
            }
            Part::Name(name) => name,
        };
        if name.is_empty() || name == "." {
            continue;
        }
        if name == ".." {
            path = match path.rfind('/') {
                Some(0) | None => "/".to_owned(),
                Some(i) => path.get(..i).unwrap_or("/").to_owned(),
            };
            continue;
        }
        let newpath = if path == "/" {
            format!("/{name}")
        } else {
            format!("{path}/{name}")
        };
        match is_symlink(&newpath) {
            Some(true) => {}
            // Not a symlink, or the lstat failed: either way, keep it.
            Some(false) | None => {
                path = newpath;
                continue;
            }
        }
        if let Some(known) = seen.get(&newpath) {
            match known {
                Some(resolved) => {
                    path = resolved.clone();
                    continue;
                }
                None => {
                    // A loop: keep the link unresolved.
                    path = newpath;
                    continue;
                }
            }
        }
        let Some(target) = readlink(&newpath) else {
            path = newpath;
            continue;
        };
        if target.starts_with('/') {
            path = "/".to_owned();
        }
        seen.insert(newpath.clone(), None);
        rest.push(Part::Resolved(newpath));
        rest.extend(target.split('/').rev().map(|s| Part::Name(s.to_owned())));
    }
    path
}

/// The names in a directory, in the order the kernel lists them, as
/// `os.scandir` yields them; only directories when `dironly`. Nothing when the
/// directory cannot be listed.
#[must_use]
pub fn listdir(dir: &str, dironly: bool) -> Vec<String> {
    let dir = if dir.is_empty() { "." } else { dir };
    let Some(path) = os_path(dir) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        // `DirEntry.is_dir()` follows a symlink, as Python's does.
        if !dironly || std::fs::metadata(entry.path()).is_ok_and(|m| m.is_dir()) {
            out.push(lossy(&entry.file_name()));
        }
    }
    out
}

/// A path for a syscall, from a Python string.
#[must_use]
pub fn to_path(p: &str) -> Option<PathBuf> {
    os_path(p).map(Path::to_path_buf)
}
