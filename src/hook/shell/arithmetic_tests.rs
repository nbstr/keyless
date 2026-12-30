use super::*;

#[test]
fn arithmetic_ends_only_on_a_genuine_double_close() {
    assert_eq!(arithmetic_end("$((1+2)) x", 0), 8);
    assert_eq!(arithmetic_end("((a))", 0), 5);
    assert_eq!(
        arithmetic_end("$((x) y)", 0),
        0,
        "a subshell in a substitution"
    );
    assert_eq!(arithmetic_end("$((", 0), 0, "unterminated");
    assert_eq!(arithmetic_end("x $((1))", 2), 8);
    assert_eq!(arithmetic_end("x", 9), 0);
}
