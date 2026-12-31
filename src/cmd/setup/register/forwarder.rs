//! A handler that reaches the Python pack through somebody's own script.
//!
//! Some estates register one handler per event and have that script run the
//! pack. The registered command names the script, not `keyless_hook.py`, so
//! only the script's text shows the pack is reached. That script is not
//! keyless's: setup and `keyless doctor` name the file and the line to change,
//! and nothing edits it, and uninstall never removes its registration
//! (ADR 0006, "Setup and migration").

use std::io::Read;
use std::path::{Path, PathBuf};

use super::pointer::PYTHON_MARKER;
use super::words::words;

/// How much of a script is read. An unreadable or enormous file is not
/// recognised as a forwarder, which fails toward adding the pointer beside it
/// (reported) rather than toward skipping a registration.
const READ_LIMIT: u64 = 200_000;

/// A script that runs the Python pack, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Forwarder {
    /// The script.
    pub(crate) file: PathBuf,
    /// The first line naming the pack, counted from 1.
    pub(crate) line: usize,
}

/// A word of a command as the file it names: `~/` and `$HOME/` expanded.
fn expand(word: &str, home: Option<&Path>) -> PathBuf {
    for prefix in ["~/", "$HOME/", "${HOME}/"] {
        if let (Some(rest), Some(home)) = (word.strip_prefix(prefix), home) {
            return home.join(rest);
        }
    }
    PathBuf::from(word)
}

/// The script `command` runs that names the Python pack, if one does.
pub(crate) fn forwarder(command: &str, home: Option<&Path>) -> Option<Forwarder> {
    words(command).iter().find_map(|word| {
        let file = expand(word, home);
        if !file.is_file() {
            return None;
        }
        let mut text = Vec::new();
        std::fs::File::open(&file)
            .ok()?
            .take(READ_LIMIT)
            .read_to_end(&mut text)
            .ok()?;
        let text = String::from_utf8_lossy(&text);
        let line = text
            .lines()
            .position(|line| line.contains(PYTHON_MARKER))?;
        Some(Forwarder {
            file,
            line: line + 1,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{Forwarder, forwarder};

    #[test]
    fn a_script_that_runs_the_pack_is_named_with_its_line() {
        let dir = std::env::temp_dir().join(format!("keyless-forwarder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let script = dir.join("pre.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\n# ours\npython3 \"$HOME/k/hooks/keyless_hook.py\"\n",
        )
        .expect("write");
        let other = dir.join("other.sh");
        std::fs::write(&other, "#!/bin/sh\nexit 0\n").expect("write");

        assert_eq!(
            forwarder(&format!("bash {}", script.display()), None),
            Some(Forwarder {
                file: script.clone(),
                line: 3
            })
        );
        assert_eq!(
            forwarder("bash ~/pre.sh", Some(&dir)),
            Some(Forwarder {
                file: script,
                line: 3
            })
        );
        assert_eq!(forwarder(&format!("bash {}", other.display()), None), None);
        assert_eq!(forwarder("bash /no/such/file.sh", None), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
