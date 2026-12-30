use super::*;

#[test]
fn quotes_and_escapes_are_blanked_and_byte_length_kept() {
    let cmd = "a\\\\;b 'c;d' \"e\\\"f\" é";
    let view = strip_quoted(cmd);
    assert_eq!(view, "a  ;b '   ' \"    \" é");
    assert_eq!(view.len(), cmd.len());
}

#[test]
fn an_escaped_backslash_leaves_the_separator_after_it_real() {
    assert_eq!(&strip_quoted("x\\\\;y")[3..4], ";");
    assert_eq!(&strip_quoted("x\\;y")[2..3], " ");
}

#[test]
fn a_backslash_inside_single_quotes_escapes_nothing() {
    assert_eq!(strip_quoted("'a\\' ; b"), "'  ' ; b");
}

#[test]
fn a_blanked_multibyte_character_becomes_one_space_per_byte() {
    assert_eq!(strip_quoted("'é'"), "'  '");
}

#[test]
fn a_quoted_span_is_one_word_and_a_continuation_is_none() {
    let text = "cmd -c \"cat .env\" a\\\nb 'x y'z";
    assert_eq!(
        words(text),
        vec![(0, 3), (4, 6), (7, 17), (18, 22), (23, 29)]
    );
    assert_eq!(words("\\\nls"), vec![(2, 4)]);
}

#[test]
fn a_word_offset_is_a_byte_offset() {
    assert_eq!(words("é x"), vec![(0, 2), (3, 4)]);
    assert_eq!(
        words("a\u{1c}b"),
        vec![(0, 1), (2, 3)],
        "U+001C separates, as in Python"
    );
}

#[test]
fn unquote_removes_one_matching_pair() {
    assert_eq!(unquote("'a'"), "a");
    assert_eq!(unquote("\"a\""), "a");
    assert_eq!(unquote("'a\""), "'a\"");
    assert_eq!(unquote("\"a'"), "\"a'");
    assert_eq!(unquote("'"), "'");
    assert_eq!(unquote("''"), "");
    assert_eq!(tokens("a 'b c' \"d\""), vec!["a", "b c", "d"]);
    assert!(is_wholly_quoted("'a'b'"));
    assert!(!is_wholly_quoted("a'"));
}

#[test]
fn an_ansi_c_string_closes_at_its_first_unescaped_quote() {
    // `$'\''` is one quote character: the verb after it is a command.
    let cmd = "echo $'\\''; op read x; echo ''";
    assert_eq!(strip_quoted(cmd), "echo $'  '; op read x; echo ''");
    assert_eq!(strip_quoted("$'a b"), "$'   ");
}

#[test]
fn an_ansi_c_string_is_one_word_through_its_escaped_quote() {
    assert_eq!(
        raw_words("echo $'a\\' b' c"),
        vec!["echo", "$'a\\' b'", "c"]
    );
    assert_eq!(raw_words("x$'\\''y z"), vec!["x$'\\''y", "z"]);
}
