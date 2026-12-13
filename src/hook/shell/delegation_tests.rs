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
