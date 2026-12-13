//! `glob.glob(pathname)` with its defaults: not recursive, and a wildcard does
//! not match a name beginning with `.` unless the pattern's own component does.
//!
//! The order is the order the kernel lists each directory in, which is what
//! `os.scandir` gives Python, so the same directory yields the same list.

use super::fnmatch;
use super::fs::{isdir, lexists, listdir};
use super::path::{join, split};

fn has_magic(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

fn hidden(name: &str) -> bool {
    name.starts_with('.')
}

/// `glob._join`: either side empty is the other side.
fn glue(dirname: &str, basename: &str) -> String {
    if dirname.is_empty() || basename.is_empty() {
        if dirname.is_empty() {
            basename.to_owned()
        } else {
            dirname.to_owned()
        }
    } else {
        join(dirname, &[basename])
    }
}

fn glob1(dirname: &str, pattern: &str, dironly: bool) -> Vec<String> {
    let mut names = listdir(dirname, dironly);
    if !hidden(pattern) {
        names.retain(|name| !hidden(name));
    }
    fnmatch::filter(names, pattern)
}

fn glob0(dirname: &str, basename: &str) -> Vec<String> {
    let present = if basename.is_empty() {
        isdir(dirname)
    } else {
        lexists(&glue(dirname, basename))
    };
    if present {
        vec![basename.to_owned()]
    } else {
        Vec::new()
    }
}

fn iglob(pathname: &str, dironly: bool) -> Vec<String> {
    let (dirname, basename) = split(pathname);
    if !has_magic(pathname) {
        let present = if basename.is_empty() {
            isdir(&dirname)
        } else {
            lexists(pathname)
        };
        return if present {
            vec![pathname.to_owned()]
        } else {
            Vec::new()
        };
    }
    if dirname.is_empty() {
        return glob1("", &basename, dironly);
    }
    let dirs = if dirname != pathname && has_magic(&dirname) {
        iglob(&dirname, true)
    } else {
        vec![dirname]
    };
    let mut out = Vec::new();
    for dir in dirs {
        let names = if has_magic(&basename) {
            glob1(&dir, &basename, dironly)
        } else {
            glob0(&dir, &basename)
        };
        out.extend(names.iter().map(|name| join(&dir, &[name])));
    }
    out
}

/// `glob.glob(pathname)`.
#[must_use]
pub fn glob(pathname: &str) -> Vec<String> {
    iglob(pathname, false)
}
