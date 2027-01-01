use super::super::statements_of;
use super::*;

fn loop_reads(text: &str) -> bool {
    let statements = statements_of(text, text);
    let index = statements
        .iter()
        .position(|s| s.head == "for" || s.head == "select")
        .unwrap();
    reads_its_list(index, &statements)
}

#[test]
fn a_loop_variable_is_the_word_after_for_or_select() {
    assert_eq!(loop_variable("for", "for n in a b").as_deref(), Some("n"));
    assert_eq!(
        loop_variable("select", "select _x1 in a").as_deref(),
        Some("_x1")
    );
    assert_eq!(loop_variable("for", "for n; do"), None);
    assert_eq!(loop_variable("for", "for 1n in a"), None);
    assert_eq!(loop_variable("while", "while n in a"), None);
}

#[test]
fn a_loop_reads_its_list_when_only_readers_use_the_variable() {
    assert!(loop_reads("for n in a b; do echo $n; done"));
    assert!(loop_reads("for n in a b; do cat \"${n}\"; done"));
    // `$nx` is another variable.
    assert!(loop_reads("for n in a b; do cp x $nx; done"));
}

#[test]
fn a_loop_writes_its_list_through_a_writer_of_the_variable() {
    assert!(!loop_reads("for f in a b; do echo {} > $f; done"));
    assert!(!loop_reads("for f in a b; do cp x \"$f\"; done"));
    assert!(!loop_reads(
        "for f in a b; do python3 -c 'open(1)' $f; done"
    ));
}
