//! KL-FILE's rules on a shell command, by name: the five views, the
//! non-reader list and what it delegates to, the pattern-token exemption and
//! its asymmetry, and the glob rules.

use serde_json::json;

use super::super::run;
use crate::hook::checks::test_support::{PROSE, Scratch, call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn bash(cmd: &str, cwd: &str) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, "Bash", &json!({"command": cmd}), cwd),
        &Config::default(),
    )
    .unwrap()
}

#[test]
fn a_shell_read_of_a_protected_file_is_refused_with_its_provenance() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    let (message, detail) = denied(bash("cat .env", &dir.path()));
    assert!(
        message.starts_with(
            "[KL-FILE] .env matched the protected pattern `.env`. Its content is a credential, \
             so this command (`cat`) is refused.\n\nHow that match was reached: `.env` matched \
             `.env` literally, as written. The operand was read out of the command as written, \
             as an argument of `cat`.\n\nThe names it declares — no values: (none readable: \
             not key/value shaped)\n\n"
        ),
        "{message}"
    );
    assert_eq!(detail["operand"], ".env");
    assert_eq!(detail["pattern"], ".env");
    assert_eq!(detail["head"], "cat");
    assert_eq!(detail["names"], 0);
    assert_eq!(detail["origin"], "literal");
    assert_eq!(detail["view"], "the command as written");
}

#[test]
fn a_shell_operand_is_refused_on_the_string_even_where_no_file_is() {
    let dir = Scratch::new();
    let (message, _) = denied(bash("cat .env", &dir.path()));
    assert!(message.contains("(none readable: unreadable)"), "{message}");
    // Another user's home is never looked up: protected, and unresolvable.
    let (message, _) = denied(bash("cat ~nobody/.env", &dir.path()));
    assert!(
        message.contains("(none readable: unresolvable path)"),
        "{message}"
    );
}

#[test]
fn an_empty_or_blank_command_has_no_opinion() {
    assert_eq!(bash("", "/"), None);
    assert_eq!(bash(" \t\n", "/"), None);
}

#[test]
fn a_non_reader_is_silent_until_it_runs_a_reader() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    assert_eq!(bash("ls .env", &dir.path()), None);
    let (message, detail) = denied(bash("find . -name .env -exec cat {} \\;", &dir.path()));
    assert_eq!(detail["head"], "cat");
    assert!(
        message.contains("this command (`cat`) is refused"),
        "{message}"
    );
    assert_eq!(bash("find . -name .env -exec ls {} \\;", &dir.path()), None);
    let (_, detail) = denied(bash(
        "find . -name .env -exec ls {} \\; -exec cat {} \\;",
        &dir.path(),
    ));
    assert_eq!(detail["head"], "cat", "every program it runs counts");
}

#[test]
fn each_view_of_the_command_is_scanned_and_named() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    let view = |cmd: &str| denied(bash(cmd, &dir.path())).1["view"].clone();
    assert_eq!(
        view("F=.e; cat ${F}nv"),
        "the command with its local variable assignments expanded"
    );
    assert_eq!(
        view("cat $(echo .env)"),
        "the command with its `$( … )` substitutions flattened"
    );
    assert_eq!(
        view("echo \"$(cat .env)\""),
        "the body of a `$( … )` command substitution"
    );
    assert_eq!(
        view("bash -c 'cat .e*'"),
        "the code handed to a shell (`-c` or `eval`)"
    );
}

#[test]
fn a_heredoc_body_is_text_and_not_a_command() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    assert_eq!(
        bash("git commit -F - <<'EOF'\ngrep TOKEN .env\nEOF", &dir.path()),
        None
    );
    // A quoted delimiter keeps the body's `$( … )` text; an unquoted one runs
    // it, and the shell then reads the file.
    assert_eq!(
        bash("git commit -F - <<'EOF'\nsee $(cat .env)\nEOF", &dir.path()),
        None
    );
    let (_, detail) = denied(bash(
        "git commit -F - <<EOF\nsee $(cat .env)\nEOF",
        &dir.path(),
    ));
    assert_eq!(
        detail["view"],
        "the body of a `$( … )` command substitution"
    );
}

#[test]
fn a_pattern_token_is_never_glob_expanded_but_its_literal_still_matches() {
    let dir = Scratch::new();
    dir.file(".npmrc", PROSE);
    // `.*` is grep's regex: expanding it would match `.npmrc`.
    assert_eq!(bash("grep -rn '.*' src/", &dir.path()), None);
    // The same string in a file position is a real read through a glob.
    let (_, detail) = denied(bash("cat .*", &dir.path()));
    assert_eq!(detail["origin"], "glob");
    // A literal protected path in the pattern position is still refused: a
    // mis-identified pattern stays a noise bug, never a leak.
    let (_, detail) = denied(bash("grep .npmrc notes", &dir.path()));
    assert_eq!(detail["operand"], ".npmrc");
}

#[test]
fn an_unmistakable_regex_drops_its_literal_fragments_too() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    assert_eq!(
        bash("grep -E 'mirror|vibe-agent\\.env' log", &dir.path()),
        None
    );
}

#[test]
fn a_remote_filesystem_head_expands_no_glob_but_matches_a_literal() {
    let dir = Scratch::new();
    dir.file(".npmrc", PROSE);
    assert_eq!(bash("ssh host ls .n*", &dir.path()), None);
    assert!(bash("ssh host cat .npmrc", &dir.path()).is_some());
    // A local interpreter's unquoted glob really names a file here.
    let (_, detail) = denied(bash("python3 .n*", &dir.path()));
    assert_eq!(detail["origin"], "glob");
}

#[test]
fn a_glob_the_shell_leaves_alone_is_not_expanded() {
    let dir = Scratch::new();
    dir.file(".npmrc", PROSE);
    assert_eq!(bash("./pq.sh '{path=~\".*webhook.*\"}'", &dir.path()), None);
    // A quoted glob reaches the script as a literal string, so `.n*` names
    // no file here; expanded, it would match `.npmrc`.
    assert_eq!(bash("./pq.sh '.n*'", &dir.path()), None);
}

#[test]
fn the_detail_clips_the_head_in_characters_as_python_slices() {
    let dir = Scratch::new();
    let (_, detail) = denied(bash(&format!("{} .env", "é".repeat(50)), &dir.path()));
    assert_eq!(detail["head"], "é".repeat(40));
}
