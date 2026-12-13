//! `posixpath`'s string functions: nothing here touches the filesystem except
//! `expanduser`, which asks the password database as Python does.

use super::{Host, Raised, lossy};

/// `posixpath.isabs`.
#[must_use]
pub fn isabs(p: &str) -> bool {
    p.starts_with('/')
}

/// `posixpath.join(a, *p)`.
#[must_use]
pub fn join(a: &str, parts: &[&str]) -> String {
    let mut path = a.to_owned();
    for b in parts {
        if b.starts_with('/') {
            path = (*b).to_owned();
        } else if path.is_empty() || path.ends_with('/') {
            path.push_str(b);
        } else {
            path.push('/');
            path.push_str(b);
        }
    }
    path
}

/// `posixpath.split`.
#[must_use]
pub fn split(p: &str) -> (String, String) {
    let i = p.rfind('/').map_or(0, |i| i + 1);
    let (head, tail) = p.split_at(i);
    let head = if !head.is_empty() && head.bytes().any(|b| b != b'/') {
        head.trim_end_matches('/')
    } else {
        head
    };
    (head.to_owned(), tail.to_owned())
}

/// `posixpath.basename`.
#[must_use]
pub fn basename(p: &str) -> &str {
    p.rfind('/').map_or(p, |i| p.get(i + 1..).unwrap_or(""))
}

/// `posixpath.dirname`.
#[must_use]
pub fn dirname(p: &str) -> String {
    split(p).0
}

/// `posixpath.splitext`: `(root, ext)`, where a name's leading dots never
/// start an extension.
#[must_use]
pub fn splitext(p: &str) -> (&str, &str) {
    let sep = p.rfind('/');
    let Some(dot) = p.rfind('.') else {
        return (p, "");
    };
    if sep.is_some_and(|s| dot < s) {
        return (p, "");
    }
    let start = sep.map_or(0, |s| s + 1);
    let name = p.get(start..dot).unwrap_or("");
    if name.bytes().any(|b| b != b'.') {
        p.split_at(dot)
    } else {
        (p, "")
    }
}

/// `posixpath.normpath`, as CPython's `_path_normpath` computes it.
#[must_use]
pub fn normpath(p: &str) -> String {
    if p.is_empty() {
        return ".".to_owned();
    }
    let leading = p.bytes().take_while(|&b| b == b'/').count();
    let prefix = match leading {
        0 => "",
        2 => "//",
        _ => "/",
    };
    let mut comps: Vec<&str> = Vec::new();
    for comp in p.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (prefix.is_empty() && comps.is_empty()) || comps.last() == Some(&"..") {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let joined = comps.join("/");
    let out = format!("{prefix}{joined}");
    if out.is_empty() { ".".to_owned() } else { out }
}

/// The password database's home for the user `name`, or the calling uid's
/// when `name` is `None`.
fn passwd_dir(name: Option<&str>) -> Option<String> {
    let user = match name {
        Some(name) => nix::unistd::User::from_name(name),
        None => nix::unistd::User::from_uid(nix::unistd::getuid()),
    };
    match user {
        Ok(Some(user)) => Some(lossy(user.dir.as_os_str())),
        _ => None,
    }
}

/// `posixpath.expanduser`.
///
/// # Errors
///
/// `~name` whose name holds NUL: `pwd.getpwnam` raises `ValueError` there
/// rather than answering "no such user", and so does `expanduser`.
pub fn expanduser(path: &str, host: &Host) -> Result<String, Raised> {
    if !path.starts_with('~') {
        return Ok(path.to_owned());
    }
    let i = path
        .get(1..)
        .and_then(|r| r.find('/'))
        .map_or(path.len(), |i| i + 1);
    let userhome = if i == 1 {
        match &host.home_var {
            Some(home) => home.clone(),
            None => match passwd_dir(None) {
                Some(dir) => dir,
                None => return Ok(path.to_owned()),
            },
        }
    } else {
        let name = path.get(1..i).unwrap_or("");
        if name.contains('\0') {
            return Err(Raised("ValueError: embedded null byte"));
        }
        match passwd_dir(Some(name)) {
            Some(dir) => dir,
            None => return Ok(path.to_owned()),
        }
    };
    let userhome = userhome.trim_end_matches('/');
    let out = format!("{userhome}{}", path.get(i..).unwrap_or(""));
    Ok(if out.is_empty() { "/".to_owned() } else { out })
}
