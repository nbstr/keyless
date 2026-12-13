use super::*;

#[test]
fn every_pattern_compiles() {
    for (name, pattern) in all() {
        assert!(pattern.as_ref().is_some(), "{name} does not compile");
    }
}

#[test]
fn pythons_dollar_matches_before_one_final_newline() {
    assert!(is_wrapper_arg("5"));
    assert!(is_wrapper_arg("1.5m"));
    assert!(is_wrapper_arg("5\n"));
    assert!(!is_wrapper_arg("5\n\n"));
    assert!(!is_wrapper_arg("5x"));
    assert_eq!(simple_assign("F=x\n"), Some(("F", "x")));
}

#[test]
fn isdigit_takes_superscripts_and_circled_digits_as_python_does() {
    for c in ['7', '٣', '²', '①', '₉'] {
        assert!(py_isdigit(c), "{c:?}");
    }
    for c in ['x', '½', 'Ⅳ', ' '] {
        assert!(!py_isdigit(c), "{c:?}");
    }
}

#[test]
fn a_digit_is_any_unicode_decimal_digit_as_in_python() {
    assert!(is_wrapper_arg("٣"));
    assert!(is_redirect("٣>x"));
}

#[test]
fn a_redirect_is_recognised_by_its_operator() {
    for tok in ["2>&1", ">", ">>log", "&>f", "<<<", "<&3", ">|f"] {
        assert!(is_redirect(tok), "{tok}");
    }
    assert!(!is_redirect("x>y"));
    assert_eq!(redirect_token_end("2>>f"), Some(3));
}

#[test]
fn an_assignment_prefix_ends_at_its_equals_sign() {
    assert_eq!(assign_prefix_end("FOO_1=x"), Some(6));
    assert!(!is_assignment("1X=2"));
    assert!(!is_assignment("F\"\"OO=1"));
}

#[test]
fn an_operand_is_one_run_of_path_characters() {
    assert_eq!(operands("cat .e*v 'x y'"), vec!["cat", ".e*v", "x", "y"]);
}

#[test]
fn a_simple_assignment_is_a_literal_in_one_quoting() {
    assert_eq!(simple_assign("F='.env'"), Some(("F", "'.env'")));
    assert_eq!(simple_assign("F=\"a b\""), Some(("F", "\"a b\"")));
    assert_eq!(simple_assign("F=\"$x\""), None);
    assert_eq!(simple_assign("F=a b"), None);
}

#[test]
fn a_parameter_expansion_is_not_a_group() {
    assert!(!has_group("cat ${F} x"));
    assert!(has_group("( cat x )"));
    assert!(has_group("${a(b)}"));
}

#[test]
fn a_double_quote_removes_a_backslash_only_before_five_characters() {
    assert_eq!(dq_unescape(r#"a\$b\"c\\d\.e"#), r#"a$b"c\d\.e"#);
}

#[test]
fn var_refs_name_both_forms() {
    assert_eq!(var_refs("$A ${B}x $1"), vec![("$A", "A"), ("${B}", "B")]);
    assert!(is_literal("a/b:c=d,e@f+%"));
    assert!(!is_literal("a b"));
    assert!(is_name("_x1"));
    assert!(!is_name("1x"));
}

#[test]
fn the_pattern_flag_guard_holds_wherever_the_pattern_matches() {
    let matching = [
        "-e x",
        "-ie x",
        "-f file",
        "-xf",
        "--regexp=x",
        "--file x",
        "--from-file=a",
        "a -e",
        "a\t-e\n",
        "a\u{1c}-ef x",
    ];
    for text in matching {
        assert!(has_pattern_flag(text), "the pattern itself: {text:?}");
        assert!(super::may_hold_pattern_flag(text), "the guard: {text:?}");
    }
    for text in ["git status --short", "ls -la", "a-e x", "-e1 x", ""] {
        assert!(!has_pattern_flag(text), "{text:?}");
    }
    assert!(!super::may_hold_pattern_flag("git status --short"));
}
