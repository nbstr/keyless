//! Spawning the built `keyless` without reaching the files of whoever runs it.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Where a machine with no keyless state and no agent keeps both: a path under
/// this process's own temp name that nothing creates in advance.
fn nobodys_home() -> PathBuf {
    std::env::temp_dir().join(format!("keyless-tests-{}-nobody", std::process::id()))
}

/// The built `keyless`, resolving every path it chooses for itself to a
/// directory of this process's own.
///
/// `doctor`, `init` and `setup` read, and the last two write, the agent's
/// settings file and the guards' switch, neither of which `--config` or
/// `--audit` names. A child that inherits the caller's environment therefore
/// reports on the caller's machine: a registration pointing at another checkout
/// is a red row, and a red row is a failing test with nothing broken.
///
/// The audit log is one of those paths too, and `--no-audit` does not take it
/// away: it stops a run writing a row, while `doctor` still verifies the whole
/// chain of whichever log the paths resolve to.
///
/// `HOME` is left alone. The keychain adapter reads it to decide whether
/// spawning the stock `security` is safe, and no path below falls back to it.
/// A case whose subject is a home directory uses [`keyless_command_at`].
pub fn keyless_command() -> Command {
    let nobody = nobodys_home();
    let mut command = spawned_without_path_variables();
    command
        .env("KEYLESS_CLAUDE_DIR", nobody.join("claude"))
        .env("XDG_CONFIG_HOME", nobody.join("xdg-config"))
        .env("XDG_STATE_HOME", nobody.join("xdg-state"));
    command
}

/// The built `keyless` with `home` as its home and every path derived from it.
///
/// Moving `HOME` is not enough on its own: `KEYLESS_CLAUDE_DIR` and Claude
/// Code's own `CLAUDE_CONFIG_DIR` outrank it, so a caller who exports either
/// would have the child read, and `setup` write, the directory it names.
pub fn keyless_command_at(home: &Path) -> Command {
    let mut command = spawned_without_path_variables();
    command.env("HOME", home);
    command
}

/// The binary, with every variable the path rule reads removed but `HOME`.
///
/// The list is the product's own, so a variable the rule starts reading is
/// removed here without anybody remembering to.
fn spawned_without_path_variables() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keyless"));
    for name in keyless::paths::resolve::VARIABLES {
        if name != "HOME" {
            command.env_remove(name);
        }
    }
    command
}
