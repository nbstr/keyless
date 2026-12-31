//! Which directories each statement runs in. Expected answers are Python's
//! `cwdwalk.Walk(text, start).cwds`.

use super::cwds;
use crate::hook::pyos::Host;

fn host() -> Host {
    Host {
        home_var: Some("/h".into()),
        cwd: Some("/".into()),
    }
}

fn walk(text: &str) -> Vec<Vec<String>> {
    cwds(text, &["/s".to_owned()], &host()).unwrap()
}

fn dirs(list: &[&str]) -> Vec<String> {
    list.iter().map(|d| (*d).to_owned()).collect()
}

#[test]
fn a_cd_that_must_work_moves_the_next_statement_and_one_that_may_fail_keeps_both() {
    assert_eq!(walk("cd /x && cat a")[1], dirs(&["/x"]));
    assert_eq!(walk("cd /nope-kl; cat a")[1], dirs(&["/nope-kl", "/s"]));
    assert_eq!(walk("cd /x && a; b")[2], dirs(&["/x", "/s"]));
}

#[test]
fn a_negated_cd_keeps_where_the_shell_stood_whether_the_bang_leads_or_follows_a_wrapper() {
    assert_eq!(walk("! cd /x && cat a")[1], dirs(&["/x", "/s"]));
    assert_eq!(walk("time ! cd /x && cat a")[1], dirs(&["/x", "/s"]));
    assert_eq!(walk("time cd /x && cat a")[1], dirs(&["/x"]));
}

#[test]
fn what_cannot_be_named_or_ends_with_a_subshell_moves_nothing() {
    assert_eq!(walk("cd \"$X\"; cat a")[1], dirs(&["/s"]));
    assert_eq!(walk("( cd /x ); cat a")[1], dirs(&["/s"]));
    assert_eq!(walk("cd /x | cat a")[1], dirs(&["/s"]));
    assert_eq!(walk("cat a")[0], dirs(&["/s"]));
}

#[test]
fn home_back_and_the_stack_are_certain_moves() {
    assert_eq!(walk("cd; cat a")[1], dirs(&["/h"]));
    assert_eq!(walk("cd /x && cd - && cat a")[2], dirs(&["/s"]));
    assert_eq!(walk("pushd /x && popd && cat a")[2], dirs(&["/s"]));
    assert_eq!(walk("popd; cat a")[1], dirs(&["/s"]));
}

#[test]
fn a_chain_of_failing_cds_is_bounded() {
    let chain: Vec<String> = (0..12).map(|k| format!("cd /d{k}")).collect();
    let text = format!("{}; cat a", chain.join("; "));
    let last = walk(&text).pop().unwrap();
    // Python's answer: `_MAX_DIRS` entries less the one kept twice.
    assert_eq!(last.len(), 7, "{last:?}");
    assert_eq!(last.first().map(String::as_str), Some("/d11"));
    assert!(
        last.contains(&"/s".to_owned()),
        "where the call started is kept"
    );
}

#[test]
fn each_cd_that_may_fail_keeps_every_directory_before_it() {
    assert_eq!(
        walk("cd /a1-kl; cd /a2-kl; cat x")[2],
        dirs(&["/a2-kl", "/a1-kl", "/s"])
    );
}
