//! The reading of interpreter code: chunks, sinks, bindings and names, against
//! Python's `env_dump` helpers on the same text.

use super::{copy_name, has_sink, names, segments};

#[test]
fn segments_split_on_semicolons_and_newlines_only() {
    assert_eq!(segments("a;b\nc"), [(0, 1), (2, 3), (4, 5)]);
    assert_eq!(segments(""), [(0, 0)]);
    assert_eq!(segments("a && b"), [(0, 6)]);
}

#[test]
fn a_sink_is_any_listed_word_in_any_case() {
    assert!(has_sink("console.log(", ""));
    assert!(has_sink("PRINT(", ""));
    assert!(!has_sink("printer ", ""));
    // A name may not start with a digit, so `print` after `9` is its own word.
    assert!(has_sink("9print ", ""));
    // `$` is a name character, so `$print` is not `print`.
    assert!(!has_sink("$print ", ""));
}

#[test]
fn a_language_sink_counts_only_in_its_language() {
    assert!(has_sink("p ", "ruby"));
    assert!(has_sink("p ", "irb"));
    assert!(!has_sink("p ", "python3"));
    assert!(has_sink("say ", "perl"));
    assert!(!has_sink("say ", "ruby"));
}

#[test]
fn a_binding_names_what_it_binds() {
    assert_eq!(copy_name(" e = "), Some("e"));
    assert_eq!(copy_name("e\t= "), Some("e"));
    // `&` ends a binding only AFTER the operator.
    assert_eq!(copy_name("a && e = "), Some("e"));
    assert_eq!(copy_name("e = a && "), None);
    assert_eq!(copy_name("{ env: { ..."), Some("env"));
    assert_eq!(copy_name("x.e = "), Some("e"));
    assert_eq!(copy_name("$e = "), Some("$e"));
    assert_eq!(copy_name("9e = "), None);
}

#[test]
fn the_keyword_is_greedy_exactly_as_python_s_is() {
    assert_eq!(copy_name("myenv = "), Some("env"));
    assert_eq!(copy_name("letter = "), Some("ter"));
    assert_eq!(copy_name("constx = "), Some("x"));
    assert_eq!(copy_name("const e = "), Some("e"));
}

#[test]
fn a_comparison_or_namespace_is_no_binding() {
    assert_eq!(copy_name("e == "), None);
    assert_eq!(copy_name("e =~ "), None);
    assert_eq!(copy_name("e :: "), None);
    // The lookahead reads the first character after `=` only.
    assert_eq!(copy_name("e = = "), Some("e"));
    assert_eq!(copy_name("e =  =x "), Some("e"));
}

#[test]
fn a_name_stands_alone_only_between_non_name_characters() {
    assert!(names("print(e)", "e"));
    assert!(!names("print(ee)", "e"));
    assert!(!names("print($e)", "e"));
    assert!(!names("print(e$)", "e"));
    assert!(names("e", "e"));
}
