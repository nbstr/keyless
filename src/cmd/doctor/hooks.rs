//! The `hook` rows under GUARDS for each `python3 … keyless_hook.py`
//! registration left in the agent's settings file. The binary's own pointers
//! get theirs from [`crate::cmd::setup::register`], through [`pointers`].
//!
//! # Why every one is red
//!
//! A registration of the form `python3 <checkout>/hooks/keyless_hook.py` fails
//! CLOSED. When the script is not at that path, `python3` exits 2, Claude Code
//! reads exit 2 from a `PreToolUse` hook as a block, and every tool call in every
//! session is refused until somebody edits the settings file by hand. A checkout
//! that moves, or a pull that deletes the pack, bricks the agent
//! (`docs/adr/0006-the-binary-is-the-only-artifact.md`, section Doctor). The
//! pack is being retired, so a script that is there today is one pull from
//! gone: every such entry is [`Mark::Broken`] and counts toward the exit code,
//! and the row names the path, the consequence and `keyless setup`, which
//! replaces it with the binary's pointer.
//!
//! # What a row can and cannot know
//!
//! - **The script.** Whether the named file exists and opens for reading is a
//!   measurement doctor makes on this machine, and the row says which: refusing
//!   every call now, or the day the file goes.
//! - **The interpreter.** Doctor looks the command's first word up on the `PATH`
//!   it was itself started with. The harness runs hooks under its own
//!   environment, which doctor cannot read: an app started outside a login shell
//!   often has a shorter `PATH`. So a `python3` found here is reported as found
//!   HERE, and one not found here is red because the shell would exit 127 and the
//!   harness lets the call through with no guard run.
//! - **The checkout.** A binary built from a source tree knows that tree
//!   ([`crate::freshness::source_dir`]). An entry naming a different checkout's
//!   script runs that checkout's pack rather than the one beside this binary, and
//!   the row says so. An installed release has no source tree, and then nothing
//!   is said, because nothing is known.
//!
//! Only commands naming `keyless_hook.py` are read. Every other hook in the file
//! is somebody else's and gets no row.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::cmd::setup::register::Row;
use crate::cmd::status::{Mark, Style, action, note, row};

use self::entries::entries;
use self::judge::{Verdict, checkout_of, is_this_checkout, judge};
use self::limit::{Limit, limit};

pub(super) mod engines;
mod entries;
mod judge;
mod limit;
pub(super) mod pointers;

/// The file name every Python registration of the pack runs.
const MARKER: &str = "keyless_hook.py";

/// The subject column, matching the `guards` row these rows sit under.
const SUBJECT_WIDTH: usize = 6;

/// What the rows need from the world beyond the settings file itself.
///
/// Injected for the reason [`super::DoctorRequest::freshness`] is: a report
/// that read the real `PATH`, `HOME` and source tree inside would make every
/// case a test of whoever ran it.
#[derive(Debug, Clone, Default)]
pub struct HookEnv {
    /// The `PATH` an interpreter is looked up on. `None` when unset.
    pub path: Option<OsString>,
    /// What a leading `~/` in a registered command expands to.
    pub home: Option<PathBuf>,
    /// The source tree this binary was built from, when it still exists.
    pub checkout: Option<PathBuf>,
    /// The binary a pointer should name: where `PATH` finds `keyless`, else
    /// this one. `None` skips the pointer rows.
    pub binary: Option<PathBuf>,
    /// Whether to run the pointers on a synthetic input. A probe spawns what
    /// the settings file names, so a report built in a test leaves it off.
    pub probe: bool,
    /// Which engine decides a call, and the shadow counters. `None` skips the
    /// engine rows.
    pub engines: Option<crate::hook::engines::status::EngineStatus>,
}

impl HookEnv {
    /// Nothing known: no `PATH`, no home, no checkout.
    #[must_use]
    pub fn unknown() -> Self {
        Self::default()
    }

    /// Read from this process and the build it came from.
    #[must_use]
    pub fn discover() -> Self {
        let checkout = crate::freshness::source_dir();
        let path = std::env::var_os("PATH");
        Self {
            binary: crate::cmd::setup::register::pointer_binary(
                path.as_deref(),
                std::env::current_exe().ok(),
            ),
            path,
            home: std::env::var_os("HOME").map(PathBuf::from),
            checkout: checkout.is_dir().then(|| checkout.to_path_buf()),
            probe: true,
            engines: Some(crate::hook::engines::status::status(
                &crate::hook::env::Env::from_process(),
            )),
        }
    }
}

/// The remedy for a Python entry whose script is there today.
fn migrate() -> String {
    format!(
        "{} setup   replaces it with the binary's pointer",
        crate::NAME
    )
}

/// The remedy for a script that python3 cannot run.
fn remedy(script: &Path) -> String {
    let restore = checkout_of(script).map_or_else(
        || script.display().to_string(),
        |dir| dir.display().to_string(),
    );
    format!(
        "{} setup   replaces the entry with the binary's pointer. Restoring the \
         checkout at {restore} only puts off the same failure",
        crate::NAME
    )
}

/// Seconds, as a person reads them: `8`, `0.5`.
fn seconds(ms: u64) -> String {
    if ms.is_multiple_of(1000) {
        (ms / 1000).to_string()
    } else {
        format!("{}.{:03}", ms / 1000, ms % 1000)
            .trim_end_matches('0')
            .to_owned()
    }
}

/// The `limit` row for one entry, when its limit is not the one setup
/// registers: the Python pack's entries and the binary's pointers alike, since
/// both carry it in `--registered-timeout` and `timeout`.
#[must_use]
pub fn limit_row(event: &str, command: &str, timeout: Option<f64>) -> Option<Row> {
    let entry = entries::Entry {
        event: event.to_owned(),
        command: command.to_owned(),
        timeout,
    };
    let setup_limit = seconds(crate::hook::deadline::SETUP_REGISTERED_MS);
    let (mark, state, detail, next) = match limit(&entry) {
        Limit::Current => return None,
        Limit::Outrun {
            deadline_ms,
            timeout_ms,
        } => (
            Mark::Broken,
            "broken",
            format!(
                "{event}: Claude Code stops waiting after {} s and lets the call through, \
                 before the guard refuses what it has not judged at {} s, so a slow call \
                 runs unjudged",
                seconds(timeout_ms),
                seconds(deadline_ms)
            ),
            format!(
                "re-run `{} setup`, which registers {setup_limit} s and tells the guard the same",
                crate::NAME,
            ),
        ),
        Limit::Old {
            registered_ms,
            deadline_ms,
            timeout_ms,
            flagged,
        } => {
            let named = if flagged {
                format!("its command names a {} s limit", seconds(registered_ms))
            } else {
                format!(
                    "its command names no limit, which is the old {} s one",
                    seconds(registered_ms)
                )
            };
            let waits = timeout_ms.map_or_else(String::new, |t| {
                format!(" (the entry's timeout is {} s)", seconds(t))
            });
            (
                Mark::NotSetUp,
                "stale",
                format!(
                    "{event}: {named}{waits}, so the guard refuses any call it cannot \
                     judge in {} s",
                    seconds(deadline_ms)
                ),
                format!(
                    "re-run `{} setup` to move it to {setup_limit} s",
                    crate::NAME
                ),
            )
        }
    };
    Some(Row {
        mark,
        subject: "limit",
        state,
        detail,
        action: Some(next),
    })
}

/// Print `row` in this section's columns. Returns 1 when it is a problem.
pub(super) fn print_row(row_: &Row, style: Style, out: &mut dyn Write) -> io::Result<i32> {
    row(
        out,
        style,
        row_.mark,
        row_.subject,
        SUBJECT_WIDTH,
        row_.state,
        &row_.detail,
    )?;
    if let Some(next) = &row_.action {
        action(out, style, next)?;
    }
    Ok(i32::from(row_.mark.is_problem()))
}

/// The `hook` rows for the settings file at `settings`. Returns how many are
/// problems.
///
/// No file and no Python registration both print nothing: the `guards` row
/// above already says whether anything is registered, and a row here over
/// nothing would be a claim nobody made.
pub(super) fn report_hooks(
    settings: &Path,
    env: &HookEnv,
    style: Style,
    out: &mut dyn Write,
) -> io::Result<i32> {
    let text = match std::fs::read_to_string(settings) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            row(
                out,
                style,
                Mark::Unproven,
                "hook",
                SUBJECT_WIDTH,
                "unproven",
                &format!(
                    "cannot read {}: {error}. No hook entry in it was checked",
                    settings.display()
                ),
            )?;
            return Ok(0);
        }
    };
    let found = match entries(&text) {
        Ok(found) => found,
        Err(error) => {
            row(
                out,
                style,
                Mark::Unproven,
                "hook",
                SUBJECT_WIDTH,
                "unproven",
                &format!(
                    "{} is not valid JSON ({error}). No hook entry in it was checked",
                    settings.display()
                ),
            )?;
            return Ok(0);
        }
    };

    let mut problems = 0;
    let mut looked_up = false;
    for entry in &found {
        let verdict = judge(entry, env);
        let event = &entry.event;
        let (mark, state, detail, next) = match &verdict {
            Verdict::Missing { script } => (
                Mark::Broken,
                "broken",
                format!(
                    "{event}: {} does not exist. python3 exits 2 on a missing script and \
                     Claude Code reads exit 2 as a block, so every tool call is blocked",
                    script.display()
                ),
                Some(remedy(script)),
            ),
            Verdict::Unreadable { script, reason } => (
                Mark::Broken,
                "broken",
                format!(
                    "{event}: {} cannot be read ({reason}). python3 exits 2 on a script \
                     it cannot open and Claude Code reads exit 2 as a block, so every \
                     tool call is blocked",
                    script.display()
                ),
                Some(format!(
                    "make it a readable file again, or {}",
                    remedy(script)
                )),
            ),
            Verdict::NoInterpreter {
                script,
                interpreter,
            } => {
                looked_up = true;
                (
                    Mark::Broken,
                    "broken",
                    format!(
                        "{event}: `{interpreter}` is not on this PATH, so the shell exits \
                         127, Claude Code lets the call through, and {} never runs",
                        script.display()
                    ),
                    Some(format!(
                        "install {interpreter}, or re-run `{} setup`",
                        crate::NAME
                    )),
                )
            }
            Verdict::Relative { script } => (
                Mark::Unproven,
                "unproven",
                format!(
                    "{event}: {} is relative, so it resolves against whatever directory \
                     the harness runs it from, and doctor cannot check it",
                    script.display()
                ),
                None,
            ),
            Verdict::Opaque => (
                Mark::Unproven,
                "unproven",
                format!(
                    "{event}: `{}` names {MARKER} but no word of it is the script, so \
                     which file it runs was not checked",
                    entry.command
                ),
                None,
            ),
            Verdict::ShellProgram { script } => (
                Mark::Broken,
                "broken",
                format!(
                    "{event}: a shell program runs the Python pack at {}. The pack is \
                     being retired, and the day the file goes every tool call is blocked",
                    script.display()
                ),
                Some(migrate()),
            ),
            Verdict::Present {
                script,
                interpreter,
            } => {
                looked_up = true;
                (
                    Mark::Broken,
                    "broken",
                    format!(
                        "{event}: {} runs the Python pack at {}. The pack is being \
                         retired; python3 exits 2 the day the file goes, and Claude Code \
                         reads exit 2 as a block on every tool call",
                        interpreter.display(),
                        script.display()
                    ),
                    Some(migrate()),
                )
            }
        };
        row(out, style, mark, "hook", SUBJECT_WIDTH, state, &detail)?;
        if let Some(text) = next {
            action(out, style, &text)?;
        }
        problems += i32::from(mark.is_problem());
        if let Some(limit) = limit_row(&entry.event, &entry.command, entry.timeout) {
            problems += print_row(&limit, style, out)?;
        }

        let script = match &verdict {
            Verdict::Missing { script }
            | Verdict::Unreadable { script, .. }
            | Verdict::NoInterpreter { script, .. }
            | Verdict::ShellProgram { script }
            | Verdict::Present { script, .. } => Some(script),
            Verdict::Relative { .. } | Verdict::Opaque => None,
        };
        if let Some(script) = script
            && is_this_checkout(script, env) == Some(false)
            && let Some(ours) = &env.checkout
        {
            note(
                out,
                style,
                &format!(
                    "another checkout: this binary was built from {}, and this entry \
                     runs the pack in {}",
                    ours.display(),
                    checkout_of(script).unwrap_or(script).display()
                ),
            )?;
        }
    }
    if looked_up {
        note(
            out,
            style,
            "the interpreter was looked up on the PATH doctor runs with. The harness \
             runs hooks under its own environment, which doctor cannot read, and one \
             started outside a login shell may resolve it differently or not at all",
        )?;
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::{HookEnv, report_hooks};
    use crate::cmd::doctor::tests::{flat, state_of};
    use crate::cmd::status::Style;
    use std::path::{Path, PathBuf};

    /// A fresh scratch directory for one case.
    pub(super) fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "keyless-doctor-hooks-{}-{tag}-{}",
            std::process::id(),
            // `ThreadId(19)` without its parentheses: an unquoted `(` in a
            // registered command is shell syntax, and the fixtures write paths
            // unquoted.
            format!("{:?}", std::thread::current().id()).replace(['(', ')'], "")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// A directory holding an executable `python3`, and an env whose PATH is
    /// exactly that directory — so no case depends on the machine's own python.
    pub(super) fn env_with_python(dir: &Path) -> HookEnv {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        let python = bin.join("python3");
        std::fs::write(&python, "#!/bin/sh\n").expect("python3");
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        HookEnv {
            path: Some(bin.into_os_string()),
            home: None,
            checkout: None,
            ..HookEnv::default()
        }
    }

    /// A checkout under `dir` whose `hooks/keyless_hook.py` exists.
    pub(super) fn checkout(dir: &Path, name: &str) -> PathBuf {
        let root = dir.join(name);
        std::fs::create_dir_all(root.join("hooks")).expect("hooks dir");
        std::fs::write(root.join("hooks").join("keyless_hook.py"), "pass\n").expect("script");
        root
    }

    /// A settings file registering `commands` under PreToolUse, one group each,
    /// as setup registers them now (a 60-second timeout, and the command naming
    /// it), plus one hook that is somebody else's.
    fn settings(dir: &Path, commands: &[String]) -> PathBuf {
        let groups: Vec<serde_json::Value> = commands
            .iter()
            .map(|command| {
                serde_json::json!({"hooks": [{"type": "command",
                    "command": format!("{command} --registered-timeout 60"), "timeout": 60}]})
            })
            .chain(std::iter::once(serde_json::json!({
                "hooks": [{"type": "command", "command": "python3 /nowhere/other_hook.py"}]
            })))
            .collect();
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            serde_json::json!({"hooks": {"PreToolUse": groups}}).to_string(),
        )
        .expect("settings");
        path
    }

    fn render(settings: &Path, env: &HookEnv) -> (String, i32) {
        let mut out = Vec::new();
        let problems = report_hooks(settings, env, Style::PLAIN, &mut out).expect("write");
        (String::from_utf8(out).expect("utf-8"), problems)
    }

    fn hook_rows(text: &str) -> usize {
        text.lines()
            .filter(|line| line.split_whitespace().nth(1) == Some("hook"))
            .count()
    }
    #[test]
    fn a_present_script_is_broken_because_the_pack_is_being_retired() {
        let dir = scratch("present");
        let env = env_with_python(&dir);
        let root = checkout(&dir, "repo");
        let script = root.join("hooks/keyless_hook.py");
        let file = settings(&dir, &[format!("python3 {}", script.display())]);

        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "hook"), "broken", "{text}");
        assert_eq!(problems, 1, "{text}");
        assert!(flat(&text).contains("runs the Python pack at"), "{text}");
        assert!(
            flat(&text).contains("keyless setup replaces it with the binary's pointer"),
            "{text}"
        );
        assert!(flat(&text).contains("PATH doctor runs with"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_script_is_broken_names_path_consequence_and_remedy() {
        let dir = scratch("missing");
        let env = env_with_python(&dir);
        let script = dir.join("moved/hooks/keyless_hook.py");
        let file = settings(&dir, &[format!("python3 {}", script.display())]);

        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "hook"), "broken", "{text}");
        assert_eq!(problems, 1, "{text}");
        let text = flat(&text);
        assert!(text.contains(&script.display().to_string()), "{text}");
        assert!(text.contains("every tool call is blocked"), "{text}");
        assert!(
            text.contains("keyless setup replaces the entry with the binary's pointer"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "Restoring the checkout at {}",
                dir.join("moved").display()
            )),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_script_is_broken() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("unreadable");
        let env = env_with_python(&dir);
        let root = checkout(&dir, "repo");
        let script = root.join("hooks/keyless_hook.py");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        if std::fs::File::open(&script).is_ok() {
            // Root reads a mode-000 file, so there is no unreadable file to
            // make here. The directory case below still covers the rule.
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let file = settings(&dir, &[format!("python3 {}", script.display())]);

        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "hook"), "broken", "{text}");
        assert_eq!(problems, 1, "{text}");
        assert!(flat(&text).contains("cannot be read"), "{text}");
        assert!(flat(&text).contains("every tool call is blocked"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_directory_where_the_script_should_be_is_broken() {
        let dir = scratch("directory");
        let env = env_with_python(&dir);
        let script = dir.join("repo/hooks/keyless_hook.py");
        std::fs::create_dir_all(&script).expect("a directory at the script path");
        let file = settings(&dir, &[format!("python3 {}", script.display())]);

        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "hook"), "broken", "{text}");
        assert_eq!(problems, 1, "{text}");
        assert!(flat(&text).contains("not a regular file"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_entry_gets_its_own_row_and_other_hooks_get_none() {
        let dir = scratch("multiple");
        let env = env_with_python(&dir);
        let present = checkout(&dir, "here").join("hooks/keyless_hook.py");
        let gone = dir.join("gone/hooks/keyless_hook.py");
        let file = settings(
            &dir,
            &[
                format!("python3 {}", present.display()),
                format!("python3 {}", gone.display()),
            ],
        );

        let (text, problems) = render(&file, &env);
        // Two keyless entries, two rows; the third hook in the file is not ours.
        assert_eq!(hook_rows(&text), 2, "{text}");
        assert_eq!(problems, 2, "{text}");
        assert!(!text.contains("other_hook.py"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_settings_file_with_only_other_hooks_prints_nothing() {
        let dir = scratch("foreign");
        let env = env_with_python(&dir);
        let file = settings(&dir, &[]);
        let (text, problems) = render(&file, &env);
        assert_eq!(text, "", "{text}");
        assert_eq!(problems, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_json_is_reported_and_never_a_crash() {
        let dir = scratch("malformed");
        let env = env_with_python(&dir);
        let file = dir.join("settings.json");
        std::fs::write(
            &file,
            "{\"hooks\": {\"PreToolUse\": [ python3 keyless_hook.py",
        )
        .expect("w");

        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "hook"), "unproven", "{text}");
        assert!(flat(&text).contains("is not valid JSON"), "{text}");
        assert_eq!(problems, 0, "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_absent_settings_file_prints_nothing() {
        let dir = scratch("absent");
        let (text, problems) = render(&dir.join("settings.json"), &HookEnv::unknown());
        assert_eq!(text, "");
        assert_eq!(problems, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_interpreter_missing_from_path_is_broken() {
        let dir = scratch("no-python");
        let script = checkout(&dir, "repo").join("hooks/keyless_hook.py");
        let file = settings(&dir, &[format!("python3 {}", script.display())]);
        let env = HookEnv {
            path: Some(dir.join("empty-bin").into_os_string()),
            home: None,
            checkout: None,
            ..HookEnv::default()
        };

        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "hook"), "broken", "{text}");
        assert_eq!(problems, 1, "{text}");
        assert!(
            flat(&text).contains("`python3` is not on this PATH"),
            "{text}"
        );
        assert!(flat(&text).contains("PATH doctor runs with"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_for_another_checkout_says_so_and_the_same_checkout_does_not() {
        let dir = scratch("stale");
        let mut env = env_with_python(&dir);
        let ours = checkout(&dir, "ours");
        let theirs = checkout(&dir, "theirs");
        env.checkout = Some(ours.clone());

        let elsewhere = settings(
            &dir,
            &[format!(
                "python3 {}",
                theirs.join("hooks/keyless_hook.py").display()
            )],
        );
        let (text, problems) = render(&elsewhere, &env);
        let text = flat(&text);
        assert!(text.contains("another checkout"), "{text}");
        assert!(text.contains(&ours.display().to_string()), "{text}");
        assert!(text.contains(&theirs.display().to_string()), "{text}");
        assert_eq!(
            problems, 1,
            "an entry running the Python pack is one problem: {text}"
        );

        let same = settings(
            &dir,
            &[format!(
                "python3 {}",
                ours.join("hooks/keyless_hook.py").display()
            )],
        );
        let (text, _) = render(&same, &env);
        assert!(!text.contains("another checkout"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_checkout_says_nothing_about_staleness() {
        let dir = scratch("no-checkout");
        let env = env_with_python(&dir);
        let theirs = checkout(&dir, "theirs");
        let file = settings(
            &dir,
            &[format!(
                "python3 {}",
                theirs.join("hooks/keyless_hook.py").display()
            )],
        );
        let (text, _) = render(&file, &env);
        assert!(!text.contains("another checkout"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_shell_program_entry_is_broken_and_never_a_missing_interpreter() {
        let dir = scratch("shell-row");
        let env = env_with_python(&dir);
        let script = checkout(&dir, "repo").join("hooks/keyless_hook.py");
        let file = settings(
            &dir,
            &[format!(
                r#"w="/nowhere/runner"; [ -x "$w" ] || w=python3; exec "$w" "{}""#,
                script.display()
            )],
        );
        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "hook"), "broken", "{text}");
        assert_eq!(problems, 1, "{text}");
        assert!(
            flat(&text).contains("a shell program runs the Python pack"),
            "{text}"
        );
        // Nothing was looked up, so the PATH caveat would describe nothing.
        assert!(!flat(&text).contains("PATH doctor runs with"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A settings file holding one PreToolUse handler exactly as given.
    fn raw(dir: &Path, handler: serde_json::Value) -> PathBuf {
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            serde_json::json!({"hooks": {"PreToolUse": [{"hooks": [handler]}]}}).to_string(),
        )
        .expect("settings");
        path
    }

    fn limit_rows(text: &str) -> usize {
        text.lines()
            .filter(|line| line.split_whitespace().nth(1) == Some("limit"))
            .count()
    }

    #[test]
    fn a_python_entry_at_setups_limit_has_no_limit_row() {
        let dir = scratch("limit-current");
        let env = env_with_python(&dir);
        let script = checkout(&dir, "repo").join("hooks/keyless_hook.py");
        let file = settings(&dir, &[format!("python3 {}", script.display())]);
        let (text, problems) = render(&file, &env);
        assert_eq!(limit_rows(&text), 0, "{text}");
        // The entry's own row, and nothing for its limit.
        assert_eq!(problems, 1, "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_old_ten_second_entry_needs_setup_and_says_when_it_refuses() {
        let dir = scratch("limit-old");
        let env = env_with_python(&dir);
        let script = checkout(&dir, "repo").join("hooks/keyless_hook.py");
        let file = raw(
            &dir,
            serde_json::json!({"type": "command",
                "command": format!("python3 {}", script.display()), "timeout": 10}),
        );
        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "limit"), "stale", "{text}");
        assert_eq!(problems, 2, "{text}");
        let text = flat(&text);
        assert!(
            text.contains("names no limit, which is the old 10 s one"),
            "{text}"
        );
        assert!(text.contains("the entry's timeout is 10 s"), "{text}");
        assert!(text.contains("cannot judge in 8 s"), "{text}");
        assert!(
            text.contains("re-run `keyless setup` to move it to 60 s"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_guard_that_would_refuse_after_the_timeout_is_broken() {
        let dir = scratch("limit-outrun");
        let env = env_with_python(&dir);
        let script = checkout(&dir, "repo").join("hooks/keyless_hook.py");
        let file = raw(
            &dir,
            serde_json::json!({"type": "command",
                "command": format!("python3 {} --registered-timeout 60", script.display()),
                "timeout": 10}),
        );
        let (text, problems) = render(&file, &env);
        assert_eq!(state_of(&text, "limit"), "broken", "{text}");
        assert_eq!(problems, 2, "{text}");
        let text = flat(&text);
        assert!(text.contains("stops waiting after 10 s"), "{text}");
        assert!(text.contains("at 48 s"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seconds_read_as_a_person_writes_them() {
        assert_eq!(super::seconds(8_000), "8");
        assert_eq!(super::seconds(48_000), "48");
        assert_eq!(super::seconds(400), "0.4");
        assert_eq!(super::seconds(2_250), "2.25");
    }

    #[test]
    fn a_quoted_path_with_a_space_is_one_word() {
        let dir = scratch("quoted");
        let env = env_with_python(&dir);
        let script = checkout(&dir, "my repo").join("hooks/keyless_hook.py");
        let file = settings(&dir, &[format!("python3 '{}'", script.display())]);
        let (text, problems) = render(&file, &env);
        // Found as one word: the row names the script, not a missing one.
        assert_eq!(state_of(&text, "hook"), "broken", "{text}");
        assert!(flat(&text).contains("runs the Python pack at"), "{text}");
        assert_eq!(problems, 1, "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
