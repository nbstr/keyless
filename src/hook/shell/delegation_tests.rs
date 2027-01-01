use super::*;

#[test]
fn find_exec_names_the_program_it_runs() {
    assert_eq!(
        delegated_head(r"find . -name .env -exec sudo /bin/cat {} \;"),
        "cat"
    );
    assert_eq!(delegated_head("find . -okdir cat {} +"), "cat");
    assert_eq!(delegated_head("find . -name x"), "");
    assert_eq!(delegated_head("find . -exec"), "");
}

#[test]
fn every_exec_operand_counts_not_only_the_first() {
    assert_eq!(
        delegated_heads(r"find . -exec ls {} \; -exec cat {} \;"),
        vec!["ls", "cat"]
    );
    assert_eq!(
        delegated_heads(r"find . -exec cat {} \; -ok cat {} \;"),
        vec!["cat"],
        "each program once"
    );
}

#[test]
fn a_wrapper_value_after_exec_is_not_the_program() {
    assert_eq!(
        delegated_heads(r"find . -exec sudo -u x cat {} +"),
        vec!["cat"]
    );
    assert_eq!(
        delegated_heads(r"find . -exec sudo --frob x cat {} +"),
        vec!["x", "cat"],
        "an unknown option is read both ways"
    );
}

#[test]
fn the_command_after_an_operand_runs_to_its_terminator() {
    assert_eq!(
        delegated_ranges(&["find", ".", "-exec", "env", "\\;"], "find"),
        vec![(3, 4)]
    );
    for semicolon in ["\\;", "';'", "\";\"", ";"] {
        assert_eq!(
            delegated_ranges(
                &["find", "-ok", "op", "read", "x", semicolon, "-print"],
                "find"
            ),
            vec![(2, 5)],
            "{semicolon}"
        );
    }
    assert_eq!(
        delegated_ranges(&["find", "-execdir", "cat", "{}", "+"], "find"),
        vec![(2, 4)],
        "`{{}}` stays in the command, `+` ends it"
    );
    assert_eq!(
        delegated_ranges(&["find", "-exec", "echo", "+", "x"], "find"),
        vec![(2, 5)],
        "`+` ends nothing unless straight after `{{}}`"
    );
    assert_eq!(
        delegated_ranges(&["find", "-exec", "env"], "find"),
        vec![(2, 3)],
        "no terminator: to the end"
    );
}

#[test]
fn every_operand_yields_its_command_and_none_starts_one() {
    assert_eq!(
        delegated_ranges(
            &["find", "-exec", "ls", "{}", ";", "-exec", "env", ";"],
            "find"
        ),
        vec![(2, 4), (6, 7)]
    );
    assert!(delegated_ranges(&["-exec", "env", ";"], "find").is_empty());
    assert!(delegated_ranges(&["find", "-exec", ";"], "find").is_empty());
    assert!(delegated_ranges(&["find", ".", "-exec"], "find").is_empty());
    assert!(delegated_ranges(&["find", "-name", "x"], "find").is_empty());
}

#[test]
fn a_delegated_command_is_a_statement_of_its_own() {
    let cmd = r"cd x && find . -exec op read op://a/b \; -print";
    let spans = delegated_spans(cmd, 8, cmd.len());
    assert_eq!(
        spans.iter().map(|&(a, b)| &cmd[a..b]).collect::<Vec<_>>(),
        vec!["op read op://a/b"]
    );
    let stmts = crate::hook::shell::statements(cmd);
    assert!(stmts.contains(&"op read op://a/b"), "{stmts:?}");
    assert_eq!(
        crate::hook::shell::statements(r"find . -exec sudo --frob x env \;"),
        vec!["find . -exec sudo --frob x env", "sudo --frob x env"],
        "the trailing `\\;` is a separator to the statement walk"
    );
    assert_eq!(
        crate::hook::shell::statements("find . -name '-exec'"),
        vec!["find . -name '-exec'"],
        "a quoted operand name is a word, not the operand: nothing follows it"
    );
}

#[test]
fn fd_exec_operands_delegate_only_under_fd() {
    assert_eq!(
        delegated_ranges(&["fd", "-x", "op", "read", "x"], "fd"),
        vec![(2, 5)]
    );
    assert_eq!(
        delegated_ranges(
            &["fdfind", "--exec-batch", "env", "\\;", "-e", "py"],
            "fdfind"
        ),
        vec![(2, 3)]
    );
    assert!(delegated_ranges(&["bash", "-x", "script.sh"], "bash").is_empty());
    assert!(delegated_ranges(&["tar", "-X", "list", "-x"], "tar").is_empty());
    assert_eq!(delegated_heads("fd -X cat {}"), vec!["cat".to_owned()]);
    assert!(delegated_heads("bash -x cat").is_empty());
}
