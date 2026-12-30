//! The PATHS section: every file this tool reads or writes, and what put it
//! there.
//!
//! The paths come from one rule, [`crate::paths::resolve`], which setup, the
//! switch verbs and both hook engines share. What this section adds is the
//! WHY: a guards' switch under `$XDG_CONFIG_HOME` or a settings file under
//! `$CLAUDE_CONFIG_DIR` is only surprising when nothing says which variable
//! moved it, and an install into a directory the harness never opens is
//! precisely the failure a reader needs to see named.

use std::io::{self, Write};

use crate::cmd::status::{Style, heading, note};
use crate::paths::{Located, Resolution};

/// What a source means, in the words this report uses.
fn chosen_by(source: &str) -> String {
    match source {
        "HOME" => "under $HOME".to_owned(),
        "passwd" => "under the home directory the password database names".to_owned(),
        "cwd" => "under the working directory, since no home directory is known".to_owned(),
        flag if flag.starts_with("--") => format!("set by {flag}"),
        variable => format!("set by ${variable}"),
    }
}

fn line(out: &mut dyn Write, style: Style, label: &str, located: &Located) -> io::Result<()> {
    note(
        out,
        style,
        &format!(
            "{label}: {}, {}",
            located.path.display(),
            chosen_by(&located.source)
        ),
    )
}

/// Write the section.
///
/// # Errors
///
/// Only a write failure on `out`.
pub(super) fn report_paths(
    resolved: &Resolution,
    style: Style,
    out: &mut dyn Write,
) -> io::Result<()> {
    heading(out, style, "PATHS")?;
    let settings = Located {
        path: resolved.claude_dir.path.join("settings.json"),
        source: resolved.claude_dir.source.clone(),
    };
    let decisions = Located {
        path: resolved.hooks_state.path.join("hook-decisions.jsonl"),
        source: resolved.hooks_state.source.clone(),
    };
    line(out, style, "config", &resolved.config)?;
    line(out, style, "audit", &resolved.audit)?;
    line(out, style, "switch", &resolved.hooks_config)?;
    line(out, style, "decisions", &decisions)?;
    line(out, style, "receipt", &resolved.receipt)?;
    line(out, style, "settings", &settings)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::report_paths;
    use crate::cmd::doctor::tests::flat;
    use crate::cmd::status::Style;
    use crate::paths::Resolution;

    fn report(env: &[(&str, &str)], flag: Option<&str>) -> String {
        let resolved = Resolution::from_lookup(
            |name| {
                env.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).into())
            },
            || Some(PathBuf::from("/pw")),
            flag.map(Path::new),
        );
        let mut out = Vec::new();
        report_paths(&resolved, Style::PLAIN, &mut out).expect("write");
        String::from_utf8(out).expect("utf-8")
    }

    #[test]
    fn every_path_is_named_with_what_chose_it() {
        let text = report(
            &[
                ("HOME", "/h"),
                ("XDG_CONFIG_HOME", "/x"),
                ("CLAUDE_CONFIG_DIR", "/cc"),
            ],
            None,
        );
        assert!(text.contains("PATHS"), "{text}");
        assert!(
            flat(&text).contains("/x/keyless/hooks.json, set by $XDG_CONFIG_HOME"),
            "{text}"
        );
        assert!(
            flat(&text).contains("/x/keyless/config.json, set by $XDG_CONFIG_HOME"),
            "{text}"
        );
        assert!(
            flat(&text).contains("/cc/settings.json, set by $CLAUDE_CONFIG_DIR"),
            "{text}"
        );
        assert!(
            flat(&text).contains("/h/.local/state/keyless/hook-decisions.jsonl, under $HOME"),
            "{text}"
        );
        assert!(
            flat(&text).contains("/h/.local/state/keyless/setup-receipt.json, under $HOME"),
            "{text}"
        );
    }

    #[test]
    fn the_flag_and_the_fallbacks_are_named_too() {
        let text = report(&[], Some("/f"));
        assert!(
            flat(&text).contains("/f/settings.json, set by --claude-dir"),
            "{text}"
        );
        assert!(
            flat(&text).contains("/pw/.config/keyless/config.json, under the home directory"),
            "{text}"
        );
    }
}
