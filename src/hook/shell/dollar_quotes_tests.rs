use super::*;

fn q(word: &str) -> Option<String> {
    quoted_text(word)
}

#[test]
fn a_plain_quoted_word_keeps_its_inside() {
    assert_eq!(q("'a b'").as_deref(), Some("a b"));
    assert_eq!(q("\"x\"").as_deref(), Some("x"));
    assert_eq!(q("$\"hi\"").as_deref(), Some("hi"));
}

#[test]
fn an_ansi_c_word_has_its_escapes_decoded() {
    assert_eq!(q("$'a\\nb'").as_deref(), Some("a\nb"));
    assert_eq!(
        q("$'\\x41\\u00e9\\101\\cA\\q\\\\'").as_deref(),
        Some("AéA\u{1}\\q\\")
    );
    assert_eq!(
        q("$'\\U110000'").as_deref(),
        Some("\\U110000"),
        "past Unicode"
    );
}

#[test]
fn a_word_that_is_not_one_quoted_string_is_none() {
    assert_eq!(q("$'"), None);
    assert_eq!(q("plain"), None);
    assert_eq!(q("'a'b"), None);
}

#[test]
fn an_octal_escape_keeps_its_low_eight_bits() {
    assert_eq!(q("$'\\777'").as_deref(), Some("\u{ff}"));
}
