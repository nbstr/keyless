//! One entry against the file system: does its script open, and does its
//! interpreter resolve.

use std::io;
use std::path::{Path, PathBuf};

use super::entries::{Entry, words};
use super::{HookEnv, MARKER};

/// A leading `~/` expanded against `home`, as the shell would expand it.
fn expand(word: &str, home: Option<&Path>) -> PathBuf {
    match (word.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(word),
    }
}

/// What one entry's script and interpreter came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The script is not there. `python3` exits 2 and every call is blocked.
    Missing { script: PathBuf },
    /// The path exists and cannot be opened as a file.
    Unreadable { script: PathBuf, reason: String },
    /// The script is fine and the interpreter is not on doctor's `PATH`.
    NoInterpreter {
        script: PathBuf,
        interpreter: String,
    },
    /// A relative script path, which resolves against the harness's own
    /// working directory and cannot be checked from here.
    Relative { script: PathBuf },
    /// No word of the command ends in the pack's file name, so which file it
    /// runs is not something a word split can say.
    Opaque,
    /// The script opens and the interpreter resolves on doctor's `PATH`.
    Present {
        script: PathBuf,
        interpreter: PathBuf,
    },
}

/// Judge one entry against the file system and `env`.
pub(super) fn judge(entry: &Entry, env: &HookEnv) -> Verdict {
    let words = words(&entry.command);
    let Some(script) = words.iter().find(|word| word.ends_with(MARKER)) else {
        return Verdict::Opaque;
    };
    let script = expand(script, env.home.as_deref());
    if script.is_relative() {
        return Verdict::Relative { script };
    }
    match std::fs::metadata(&script) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Verdict::Missing { script };
        }
        Err(error) => {
            return Verdict::Unreadable {
                script,
                reason: error.to_string(),
            };
        }
        Ok(meta) if !meta.is_file() => {
            return Verdict::Unreadable {
                script,
                reason: "it is not a regular file".to_owned(),
            };
        }
        Ok(_) => {}
    }
    if let Err(error) = std::fs::File::open(&script) {
        return Verdict::Unreadable {
            script,
            reason: error.to_string(),
        };
    }
    let interpreter = words.first().cloned().unwrap_or_default();
    match resolve(&interpreter, env) {
        Some(found) => Verdict::Present {
            script,
            interpreter: found,
        },
        None => Verdict::NoInterpreter {
            script,
            interpreter,
        },
    }
}

/// Where a shell would find `program`: itself when it names a path, otherwise
/// the first executable file of that name on `env.path`.
fn resolve(program: &str, env: &HookEnv) -> Option<PathBuf> {
    if program.is_empty() {
        return None;
    }
    if program.contains('/') {
        let path = expand(program, env.home.as_deref());
        return executable(&path).then_some(path);
    }
    let search = env.path.as_ref()?;
    std::env::split_paths(search)
        .map(|dir| {
            if dir.as_os_str().is_empty() {
                PathBuf::from(".").join(program)
            } else {
                dir.join(program)
            }
        })
        .find(|candidate| executable(candidate))
}

/// A regular file with an execute bit, which is what `execvp` will run.
fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// The checkout a `<checkout>/hooks/keyless_hook.py` script belongs to.
pub(super) fn checkout_of(script: &Path) -> Option<&Path> {
    script.parent()?.parent()
}

/// Whether `script` is the pack beside the source tree in `env`. `None` when
/// that tree is not known, because then nothing can be said either way.
pub(super) fn is_this_checkout(script: &Path, env: &HookEnv) -> Option<bool> {
    let ours = env.checkout.as_ref()?.join("hooks").join(MARKER);
    let canonical =
        |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Some(canonical(script) == canonical(&ours))
}

#[cfg(test)]
mod tests {
    use super::{Verdict, judge};
    use crate::cmd::doctor::hooks::HookEnv;
    use crate::cmd::doctor::hooks::entries::Entry;
    use crate::cmd::doctor::hooks::tests::{checkout, env_with_python, scratch};

    #[test]
    fn a_tilde_path_expands_against_home() {
        let dir = scratch("tilde");
        let mut env = env_with_python(&dir);
        checkout(&dir, "work");
        env.home = Some(dir.clone());
        let entry = Entry {
            event: "PreToolUse".to_owned(),
            command: "python3 ~/work/hooks/keyless_hook.py".to_owned(),
        };
        assert!(
            matches!(judge(&entry, &env), Verdict::Present { .. }),
            "{:?}",
            judge(&entry, &env)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_relative_script_is_not_judged() {
        let entry = Entry {
            event: "PreToolUse".to_owned(),
            command: "python3 hooks/keyless_hook.py".to_owned(),
        };
        assert!(
            matches!(judge(&entry, &HookEnv::unknown()), Verdict::Relative { .. }),
            "{:?}",
            judge(&entry, &HookEnv::unknown())
        );
    }
}
