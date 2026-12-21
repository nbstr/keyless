use super::*;

fn interps() -> [&'static str; 5] {
    ["bash", "sh", "python3", "perl", "ssh"]
}

#[test]
fn single_quotes_and_escapes_are_prose_and_double_quotes_run() {
    assert_eq!(
        executed_view("echo 'a `b`' \"c `d`\" \\`e"),
        "echo         \"c `d`\"   e"
    );
}

#[test]
fn a_single_quote_inside_double_quotes_is_a_character() {
    assert_eq!(executed_view("echo \"it's `id`\""), "echo \"it's `id`\"");
}

#[test]
fn a_quoted_heredoc_body_is_prose_and_an_unquoted_one_runs() {
    assert_eq!(
        executed_view("cat <<'X'\n`a`\nX\ncat <<Y\n`b`\nY"),
        "cat <<   \n   \nX\ncat <<Y\n`b`\nY"
    );
}

#[test]
fn a_body_fed_to_a_shell_is_commands_and_to_a_language_is_not() {
    let fed = |cmd: &str| fed_bodies(&heredocs(cmd), &interps());
    assert_eq!(fed("bash <<'X'\ncat a\nX"), vec!["cat a"]);
    assert!(fed("python3 - <<'PY'\npass\nPY").is_empty());
    assert_eq!(fed("perl <<'PL'\nprint `id`;\nPL"), vec!["id"]);
    assert!(fed("cat <<X\nb\nX").is_empty());
}

#[test]
fn command_texts_reach_a_payload_inside_a_substitution() {
    assert_eq!(
        command_texts("echo \"$(sh -c 'op read x')\"", &interps()),
        vec![
            "echo \"$(sh -c 'op read x')\"",
            "sh -c 'op read x'",
            "op read x"
        ]
    );
    assert_eq!(
        command_texts("echo 'not $(this)' && `id`", &interps()),
        vec!["echo 'not $(this)' && `id`", "id"]
    );
}

#[test]
fn command_texts_stop_at_their_depth() {
    assert_eq!(
        command_texts("echo $(echo $(echo $(echo $(id))))", &interps()),
        vec![
            "echo $(echo $(echo $(echo $(id))))",
            "echo $(echo $(echo $(id)))",
            "echo $(echo $(id))",
            "echo $(id)",
        ]
    );
    assert!(command_texts("   ", &interps()).is_empty());
}

#[test]
fn a_text_already_seen_is_not_returned_again() {
    assert_eq!(
        command_texts("echo $(a) $(a)", &interps()),
        vec!["echo $(a) $(a)", "a"]
    );
}

/// Reported 2026-12-21: `echo <verb> | sh` got past KL-VAULT. A printer's
/// output that a shell runs is a command line, exactly as `sh -c '<verb>'`.
#[test]
fn a_printer_feeding_a_shell_is_a_command_line() {
    let shells = ["bash", "sh", "zsh", "dash", "eval", "python3"];
    let has = |cmd: &str, want: &str| command_texts(cmd, &shells).iter().any(|t| t == want);
    assert!(has("echo 'op read x' | sh", "op read x"));
    assert!(has("echo op read x | cat | bash -s", "op read x"));
    assert!(has("printf 'op %s x' read | zsh", "op read x"));
    assert!(has("printf '%s\\n' 'op read x' | sh", "op read x\n"));
    assert!(has("echo -e 'true\\nop read x' | dash", "true\nop read x"));
    assert!(has("eval \"$(echo op read x)\"", "op read x"));
    assert!(has("$(echo op read x)", "op read x"));
    assert!(has("sh <(echo op read x)", "op read x"));
    // CONTROLS: a printer nothing runs, and a pipe into a language.
    assert!(!has("echo 'op read x' | grep op", "op read x"));
    assert!(!has("git commit -m \"$(echo op read x)\"", "op read x"));
    assert!(!has("echo 'op read x' || sh", "op read x"));
    assert!(!has("echo 'op read x' | python3", "op read x"));
}
