use super::*;

#[test]
fn a_prefix_assignment_keeps_its_value_as_written() {
    assert_eq!(
        assignment_split("FOO=1", false),
        Some(("FOO".to_owned(), "1"))
    );
    assert_eq!(
        assignment_split("F='a b'", false),
        Some(("F".to_owned(), "'a b'"))
    );
    assert_eq!(assignment_split("", true), None);
}

#[test]
fn quotes_collapse_out_of_a_name_only_after_a_builtin() {
    assert_eq!(assignment_split("FOO\"\"_BAR=x", false), None);
    assert_eq!(
        assignment_split("FOO\"\"_BAR=x", true),
        Some(("FOO_BAR".to_owned(), "x"))
    );
    assert_eq!(
        assignment_split("F\\OO=x", true),
        Some(("FOO".to_owned(), "x"))
    );
    assert_eq!(assignment_split("=x", true), None);
    assert_eq!(assignment_split("1X=x", true), None);
}
