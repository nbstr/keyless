use super::*;

#[test]
fn quoting_is_removed_as_the_shell_removes_it() {
    assert_eq!(shell_value("'a b'").as_deref(), Some("a b"));
    assert_eq!(shell_value(r#""a\"b""#).as_deref(), Some("a\"b"));
    assert_eq!(shell_value(r"a\ b").as_deref(), Some("a b"));
    // Inside double quotes only `\`, `"`, `$`, `` ` `` and a newline escape.
    assert_eq!(shell_value(r#""a\$b\q""#).as_deref(), Some(r"a$b\q"));
    assert_eq!(shell_value("a\\\nb").as_deref(), Some("ab"));
}

#[test]
fn ansi_c_and_unterminated_quoting_are_not_decoded() {
    assert_eq!(shell_value("x$'y'"), None, "ANSI-C beside other text");
    assert_eq!(shell_value("'open"), None);
    assert_eq!(shell_value("\"open"), None);
    assert_eq!(shell_value("x\\"), None);
}

#[test]
fn echo_and_printf_produce_their_decoded_words() {
    assert_eq!(
        produced_program("echo -n 'import os'", "echo").as_deref(),
        Some("import os")
    );
    assert_eq!(
        produced_program(r"printf 'a\nb'", "printf").as_deref(),
        Some("a\nb")
    );
}

#[test]
fn a_redirect_or_another_head_produces_nothing_known() {
    assert_eq!(produced_program("echo x > f", "echo"), None);
    assert_eq!(produced_program("ls x", "ls"), None);
}

#[test]
fn a_whole_dollar_quoted_word_is_decoded() {
    assert_eq!(shell_value("$'x'").as_deref(), Some("x"));
    assert_eq!(shell_value("$'a\\nb'").as_deref(), Some("a\nb"));
    assert_eq!(shell_value("$\"hi $v\"").as_deref(), Some("hi $v"));
}
