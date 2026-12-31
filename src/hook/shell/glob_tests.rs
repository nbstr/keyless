use super::*;

#[test]
fn only_an_unquoted_unescaped_metacharacter_globs() {
    assert!(shell_globs(".e*"));
    assert!(shell_globs("a[b]"));
    assert!(!shell_globs("'.*'"));
    assert!(!shell_globs("\\.\\*"));
    assert!(!shell_globs("$'*'"));
    assert!(!shell_globs("\"a\\\"*\""));
    assert!(!shell_globs("'unterminated *"));
    assert!(shell_globs("'a'*"));
}

#[test]
fn a_quoted_glob_is_kept_for_a_program_that_globs_its_own_arguments() {
    assert!(!keeps_glob("'.e*'", &["cat"]));
    assert!(keeps_glob("'.e*'", &["", "find"]));
    assert!(keeps_glob("", &[]), "an unknown word is no evidence");
}

#[test]
fn a_local_shell_runs_code_only_with_c() {
    assert!(runs_local_shell_code("bash", &["bash", "-lc", "x"]));
    assert!(!runs_local_shell_code("bash", &["bash", "--rc", "x"]));
    assert!(runs_local_shell_code("eval", &[]));
    assert!(!runs_local_shell_code("ssh", &["-c"]));
}

#[test]
fn eval_unquotes_once_and_a_shell_hands_over_its_quoted_words() {
    assert_eq!(local_shell_payloads("eval 'cat .e*'", 2), vec!["cat .e*"]);
    assert_eq!(
        local_shell_payloads("bash -c 'sh -c \"cat .e*\"'", 2),
        vec!["sh -c \"cat .e*\"", "cat .e*"]
    );
    assert!(local_shell_payloads("bash pq.sh '.*'", 2).is_empty());
}

#[test]
fn a_local_shell_reads_dollar_quoted_code_decoded() {
    assert_eq!(
        local_shell_payloads("eval $'zz rd' 'b c'", 2),
        vec!["zz rd b c"]
    );
    assert_eq!(
        local_shell_payloads("bash -c $'zz\\nrd'", 2),
        vec!["zz\nrd"]
    );
}

#[test]
fn eval_and_a_shell_join_quoted_pieces() {
    assert_eq!(
        local_shell_payloads("eval 'e''nv'", 2),
        vec!["e''nv", "env"]
    );
    assert_eq!(local_shell_payloads("eval 'cat .e*'", 2), vec!["cat .e*"]);
    assert_eq!(
        local_shell_payloads("sh -c \"e\"'nv'", 2),
        vec!["env"],
        "a word of two quoted strings is no one string, and joins"
    );
    assert_eq!(
        local_shell_payloads("eval '' 'e''nv'", 1),
        vec![" e''nv", "'' env"],
        "a word that joins to nothing stays as written"
    );
}
