//! KL-HEREDOC's rules by name. `tests/hook_parity.rs` holds the port to the
//! Python check on every corpus case; these name each rule so a mutant that
//! breaks one fails here first. Decoys are assembled at run time.

use serde_json::{Value, json};

use super::{destination, redirect_len, run};
use crate::hook::checks::test_support::{Scratch, call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn vendor() -> String {
    format!("{}{}", "gh", "p_") + &"a1B2c3D4e5F6".repeat(3)
}

fn named() -> String {
    format!("API_{}=a1B2c3D4e5F6g7H8", "TOKEN")
}

fn bash_in(command: &str, cwd: &str, cfg: &Config) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, "Bash", &json!({"command": command}), cwd),
        cfg,
    )
    .unwrap()
}

fn bash(command: &str) -> Option<Opinion> {
    bash_in(command, "/", &Config::default())
}

fn warned(opinion: Option<Opinion>) -> (String, serde_json::Map<String, Value>) {
    match opinion {
        Some(Opinion::Warn { message, detail }) => (message, detail),
        other => panic!("expected a warn, got {other:?}"),
    }
}

#[test]
fn a_vendor_literal_redirected_into_any_file_is_refused() {
    for target in [".env", "app.ts"] {
        let cmd = format!("cat > {target} <<EOF\nX={}\nEOF", vendor());
        let (message, detail) = denied(bash(&cmd));
        assert!(message.starts_with(&format!(
            "[KL-HEREDOC] A credential-shaped literal is being written into {target} through a \
             here-document. Shape(s) matched: github_pat. Refused.\n\n"
        )));
        assert!(!message.contains(&vendor()));
        assert_eq!(detail["shapes"], json!(["github_pat"]));
    }
}

#[test]
fn a_name_keyed_literal_is_refused_where_the_reader_expands_and_noted_elsewhere() {
    let into_env = format!("cat > .env <<EOF\n{}\nEOF", named());
    let (_, detail) = denied(bash(&into_env));
    assert_eq!(detail["reader"], "expands");
    let into_source = format!("cat > app.ts <<EOF\n{}\nEOF", named());
    let (message, detail) = warned(bash(&into_source));
    assert!(message.contains("The command was NOT refused."));
    assert_eq!(detail["reader"], "opaque");
}

#[test]
fn a_heredoc_fed_to_stdin_is_a_note() {
    let cmd = format!("psql <<EOF\n{}\nEOF", vendor());
    let (message, detail) = warned(bash(&cmd));
    assert!(message.contains("being fed to a command's standard input"));
    assert_eq!(detail["destination"], "stdin");
}

#[test]
fn an_allowed_path_downgrades_the_refusal_from_every_directory() {
    let dir = Scratch::new();
    let cmd = format!("cat > .env.example <<EOF\nX={}\nEOF", vendor());
    let (message, detail) = warned(bash_in(&cmd, &dir.path(), &Config::default()));
    assert!(message.contains("in the `allowed` list"));
    assert_eq!(detail["allowed_by"], ".env.example");
    // After a `cd`, the call's own directory is one of the places it may run.
    let moved = format!(
        "cd {} || true; cat > .env.example <<EOF\nX={}\nEOF",
        dir.path(),
        vendor()
    );
    assert!(matches!(
        bash_in(&moved, &dir.path(), &Config::default()),
        Some(Opinion::Warn { .. })
    ));
}

#[test]
fn a_body_with_nothing_credential_shaped_is_silent() {
    assert!(bash("cat > notes.md <<EOF\nhello there\nEOF").is_none());
    assert!(bash("cat <<< 'here string'").is_none());
}

#[test]
fn the_first_deny_wins_over_an_earlier_note() {
    let cmd = format!("psql <<A\n{v}\nA\ncat > .env <<B\nX={v}\nB", v = vendor());
    assert!(matches!(bash(&cmd), Some(Opinion::Deny { .. })));
}

#[test]
fn only_a_stdout_redirect_names_the_destination() {
    assert_eq!(destination("cat > out.txt <<EOF"), "out.txt");
    assert_eq!(destination("cat <<EOF >>'my file.conf'"), "my file.conf");
    assert_eq!(destination("cat 1>f <<EOF"), "f");
    assert_eq!(destination("cat 2> err.log <<EOF"), "");
    assert_eq!(destination("cat >&2 <<EOF"), "");
    assert_eq!(destination("cat <<EOF >"), "");
    assert_eq!(redirect_len(">>&1"), None);
    assert_eq!(redirect_len(">>"), Some(2));
    assert_eq!(redirect_len(">x"), Some(1));
}
