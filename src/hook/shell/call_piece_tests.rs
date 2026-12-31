use super::*;

#[test]
fn an_option_is_a_name_then_an_equals_sign_or_a_colon() {
    assert_eq!(option_match(" env = x"), Some(("env", 7)));
    assert_eq!(option_match("stdio: x"), Some(("stdio", 7)));
    assert_eq!(option_match("a == b"), None);
    assert_eq!(option_match("a => b"), None);
    assert_eq!(option_match("a::b"), None);
    assert_eq!(option_match(" + x"), None);
}

#[test]
fn a_python_string_prefix_is_no_word_of_the_command() {
    assert_eq!(strip_string_prefix("x + rb"), "x + ");
    assert_eq!(strip_string_prefix("f"), "");
    assert_eq!(strip_string_prefix("elf"), "elf");
    assert_eq!(strip_string_prefix("x + abr"), "x + abr");
}

#[test]
fn literals_join_and_anything_else_is_an_underscore() {
    let mut out = Vec::new();
    let mut piece = Piece::default();
    piece.literal("a ".to_owned(), Language::Python);
    piece.other.push_str(" + b");
    piece.end(&mut out, false);
    piece.other.push_str(" c");
    piece.end(&mut out, false);
    piece.other.push_str(" d=1");
    piece.end(&mut out, false);
    assert_eq!(
        out,
        [
            ("a _".to_owned(), None),
            (String::new(), Some("c".to_owned()))
        ]
    );
}

#[test]
fn a_callee_before_a_bracket_is_dropped() {
    let mut out = Vec::new();
    let mut piece = Piece::default();
    piece.other.push_str("x.f");
    piece.end(&mut out, true);
    assert!(out.is_empty());
}
