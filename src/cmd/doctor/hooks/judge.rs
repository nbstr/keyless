//! One entry against the file system: does its script open, and does its
//! interpreter resolve.

use std::io;
use std::path::{Path, PathBuf};

use super::entries::{Entry, words};
use super::{HookEnv, MARKER};

/// A leading `~/`, `$HOME/` or `${HOME}/` expanded against `home`, as the
/// shell would expand it.
///
/// All three spellings are registered on real machines: this Mac's own
/// settings file names the pack as `${HOME}/…`, and left unexpanded it read as
/// a relative path that nothing could check.
///
/// debt: the word split does not remember quoting, so `'$HOME/x'` in single
///       quotes is expanded here though the shell would not expand it.
///       Upgrade trigger: a registration that single-quotes a `$HOME` path.
fn expand(word: &str, home: Option<&Path>) -> PathBuf {
    let rest = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|prefix| word.strip_prefix(prefix));
    match (rest, home) {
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
    /// The script opens, and the command is a shell program rather than one
    /// program and its arguments, so which program runs the script is decided
    /// when the shell runs it and was not checked.
    ShellProgram { script: PathBuf },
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
    if !is_simple(&entry.command, &words) {
        return Verdict::ShellProgram { script };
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

/// Whether `command` is one program and its arguments, so that its first word
/// is what runs.
///
/// A registration can be a small shell program instead: this Mac's own picks a
/// resident runner when one is installed and falls back to `python3`
/// (`w=…; [ -x "$w" ] || w=python3; exec "$w" …/keyless_hook.py`). Its first
/// word is an assignment, and looking that up on `PATH` reported a missing
/// interpreter for an entry that runs.
fn is_simple(command: &str, words: &[String]) -> bool {
    // Outside quotes only: a quoted path may hold any of these characters.
    let mut quote = None;
    let mut escaped = false;
    let mut operators = false;
    for c in command.chars() {
        match (quote, c) {
            _ if escaped => escaped = false,
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('"'), '\\') | (None, '\\') => escaped = true,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, ';' | '|' | '&' | '<' | '>' | '(' | ')' | '`' | '\n') => operators = true,
            (None, _) => {}
        }
    }
    let first = words.first().map_or("", String::as_str);
    !operators && !first.contains('=') && !first.contains('$')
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
            timeout: None,
        };
        assert!(
            matches!(judge(&entry, &env), Verdict::Present { .. }),
            "{:?}",
            judge(&entry, &env)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_home_variable_path_expands_against_home() {
        let dir = scratch("home-var");
        let mut env = env_with_python(&dir);
        checkout(&dir, "work");
        env.home = Some(dir.clone());
        for spelling in ["${HOME}", "$HOME"] {
            let entry = Entry {
                event: "PreToolUse".to_owned(),
                command: format!("python3 {spelling}/work/hooks/keyless_hook.py"),
                timeout: None,
            };
            assert!(
                matches!(judge(&entry, &env), Verdict::Present { .. }),
                "{spelling}: {:?}",
                judge(&entry, &env)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_shell_program_is_judged_by_its_script_alone() {
        let dir = scratch("shell-program");
        let mut env = env_with_python(&dir);
        checkout(&dir, "work");
        env.home = Some(dir.clone());
        // The shape this Mac registers: a resident runner when one exists,
        // `python3` otherwise. Its first word is an assignment, not a program.
        let entry = Entry {
            event: "PreToolUse".to_owned(),
            command: r#"w="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/tools/runner"; [ -x "$w" ] || w=python3; exec "$w" "${HOME}/work/hooks/keyless_hook.py""#.to_owned(),
            timeout: None,
        };
        assert!(
            matches!(judge(&entry, &env), Verdict::ShellProgram { .. }),
            "{:?}",
            judge(&entry, &env)
        );
        // A quoted path may hold shell punctuation and stays one simple command,
        // so its interpreter is still looked up.
        let punctuated = checkout(&dir, "a (b); c");
        let quoted = Entry {
            event: "PreToolUse".to_owned(),
            command: format!(
                "python3 '{}'",
                punctuated.join("hooks/keyless_hook.py").display()
            ),
            timeout: None,
        };
        assert!(
            matches!(judge(&quoted, &env), Verdict::Present { .. }),
            "{:?}",
            judge(&quoted, &env)
        );
        // With no operator at all, a first word that is an assignment or a
        // variable is still not the program that runs.
        for first in ["PYTHONSAFEPATH=1 python3", "$PY"] {
            let prefixed = Entry {
                event: "PreToolUse".to_owned(),
                command: format!("{first} ${{HOME}}/work/hooks/keyless_hook.py"),
                timeout: None,
            };
            assert!(
                matches!(judge(&prefixed, &env), Verdict::ShellProgram { .. }),
                "{first}: {:?}",
                judge(&prefixed, &env)
            );
        }
        // And its script is still judged: gone, it is still the block.
        std::fs::remove_dir_all(dir.join("work")).expect("move the checkout");
        assert!(
            matches!(judge(&entry, &env), Verdict::Missing { .. }),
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
            timeout: None,
        };
        assert!(
            matches!(judge(&entry, &HookEnv::unknown()), Verdict::Relative { .. }),
            "{:?}",
            judge(&entry, &HookEnv::unknown())
        );
    }
}
