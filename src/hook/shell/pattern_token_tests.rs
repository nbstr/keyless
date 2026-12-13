use super::*;

fn lists() -> Lists<'static> {
    static I: [&str; 2] = ["python3", "bash"];
    static T: [&str; 3] = ["grep", "jq", "python3"];
    static S: [&str; 1] = ["git grep"];
    Lists {
        interpreters: &I,
        pattern_tools: &T,
        pattern_subcommands: &S,
    }
}

#[test]
fn a_pattern_tools_first_positional_is_its_pattern() {
    assert_eq!(
        pattern_token_start("grep -n 'a\\.env' log", "grep", lists()),
        Some(8)
    );
    assert_eq!(pattern_token_start("grep -e x log", "grep", lists()), None);
}

#[test]
fn an_interpreter_never_earns_the_exemption() {
    assert_eq!(pattern_token_start("python3 .n*", "python3", lists()), None);
    assert_eq!(pattern_token_start("ls x", "", lists()), None);
}

#[test]
fn a_subcommand_earns_it_only_as_a_listed_pair() {
    assert_eq!(
        pattern_token_start("git grep -nE 'x' src", "git", lists()),
        Some(13)
    );
    assert_eq!(
        pattern_token_start("git show HEAD:.npmrc", "git", lists()),
        None
    );
}

#[test]
fn only_a_wholly_quoted_word_has_one_received_text() {
    assert_eq!(received("'a\\.env'").as_deref(), Some("a\\.env"));
    assert_eq!(received("'a'b'"), None);
    assert_eq!(received("\"a\\\"b\"").as_deref(), Some("a\"b"));
    assert_eq!(received("\"a\"b\""), None);
    assert_eq!(received("x"), None);
    assert_eq!(received("\"\\$x\\q\"").as_deref(), Some("$x\\q"));
}

#[test]
fn a_backslash_must_reach_the_program() {
    assert!(is_unmistakable_regex("grep 'a\\.env' log", Some(5)));
    assert!(!is_unmistakable_regex("grep a\\.env log", Some(5)));
    assert!(!is_unmistakable_regex("grep 'a.env' log", Some(5)));
    assert!(!is_unmistakable_regex("grep 'a\\.env' log", None));
    assert!(!is_unmistakable_regex("grep 'a\\.env' log", Some(6)));
}
