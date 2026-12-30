use super::*;

fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

#[test]
fn a_string_loses_its_quotes_and_its_escapes() {
    assert_eq!(string_value(&chars(r"'a\tb'"), Language::Python), "a\tb");
    assert_eq!(string_value(&chars("'''a\nb'''"), Language::Python), "a\nb");
    assert_eq!(string_value(&chars("'''ab'''"), Language::Ruby), "''ab''");
    assert_eq!(string_value(&chars("'open"), Language::Js), "open");
    assert_eq!(string_value(&chars("'a\\\nb'"), Language::Js), "ab");
}

#[test]
fn a_quote_word_drops_its_opener_and_its_last_character() {
    assert_eq!(quote_word_end(&chars("qq {x}")), Some(3));
    assert_eq!(string_value(&chars("qw/a b/"), Language::Perl), "a b");
    assert_eq!(string_value(&chars("%w(a b)"), Language::Ruby), "a b");
    assert_eq!(quote_word_end(&chars("qx")), None);
}

#[test]
fn a_bracket_closes_at_its_depth_or_at_the_budget() {
    let view = chars("(a(b)c)d");
    assert_eq!(matching(&view, 0, 100), 7);
    assert_eq!(matching(&view, 0, 3), 3);
}

#[test]
fn a_call_without_parentheses_ends_at_a_separator_or_a_language_word() {
    let view = chars("x or y; z");
    assert!(ends_call(Language::Perl, &view, 1));
    assert!(!ends_call(Language::Python, &view, 1));
    assert!(ends_call(Language::Python, &view, 6));
    assert!(ends_call(Language::Js, &chars("a&&b"), 1));
}
