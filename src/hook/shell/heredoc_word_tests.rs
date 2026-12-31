use super::*;

fn word(cmd: &str) -> Option<(String, bool, usize)> {
    opener_word(&Chars::new(cmd), 0, false)
}

#[test]
fn a_delimiter_word_is_read_with_its_quotes_removed() {
    assert_eq!(word("<<EOF x"), Some(("EOF".to_owned(), false, 5)));
    assert_eq!(word("<<-  'E'O;"), Some(("EO".to_owned(), true, 9)));
    assert_eq!(word("<<\"E\\\"F\""), Some(("E\"F".to_owned(), true, 8)));
    assert_eq!(word("<<\\EOF"), Some(("EOF".to_owned(), true, 6)));
}

#[test]
fn an_operator_with_no_word_or_a_word_across_lines_opens_nothing() {
    assert_eq!(word("<<;"), None);
    assert_eq!(word("<<<x"), None);
    assert_eq!(word("<<'a\nb'"), None);
}

#[test]
fn a_bracketed_expansion_is_skipped_to_its_matching_close() {
    let t = Chars::new("${a:-${b}'}'} rest");
    assert_eq!(skip_bracketed(&t, 1), 13);
    let t = Chars::new("$[1<<x] y");
    assert_eq!(skip_bracketed(&t, 1), 7);
    let t = Chars::new("${never");
    assert_eq!(skip_bracketed(&t, 1), 2, "unclosed: one step on");
}

#[test]
fn a_body_ends_on_its_tag_alone_or_followed_by_a_closer() {
    assert!(ends_body("  EOF \t", "EOF"));
    assert!(ends_body("EOF)", "EOF"));
    assert!(ends_body("EOF`", "EOF"));
    assert!(!ends_body("EOFX", "EOF"));
    assert!(!ends_body("EO", "EOF"));
}

#[test]
fn a_line_is_found_around_an_offset() {
    let t = Chars::new("a\nbé c\nd");
    assert_eq!(line_at(&t, 3), "bé c");
    assert!(at(&t, 2, "bé"));
    assert_eq!(find(&t, 'd', 0), Some(7));
}
