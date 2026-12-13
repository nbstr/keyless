use super::*;

#[test]
fn flattening_blanks_only_the_delimiters() {
    assert_eq!(
        flatten_substitutions("cat $(echo .env) `x`"),
        "cat   echo .env   x "
    );
    assert_eq!(flatten_substitutions("$$(x)"), "$  x ");
    assert_eq!(flatten_substitutions("é (x) `y`"), "é (x   y ");
    assert_eq!(
        flatten_substitutions("é (x)"),
        "é (x)",
        "nothing to flatten"
    );
    assert_eq!(flatten_substitutions("plain"), "plain");
}

#[test]
fn arithmetic_hides_its_words_but_not_a_substitution_inside_it() {
    assert_eq!(
        substitution_spans("a $(( $(b) + 1 )) `c` $(d"),
        vec![(8, 9, false), (19, 20, true), (24, 25, false)]
    );
    assert_eq!(substitution_spans("$((pass + 1))"), Vec::new());
    assert_eq!(substitution_spans("$( ) ``"), Vec::new());
}

#[test]
fn nested_substitutions_are_followed_to_their_depth() {
    assert_eq!(
        substitution_payloads("$(a $(b $(c)))", 2),
        vec!["a $(b $(c))", "b $(c)"]
    );
    assert_eq!(substitution_payloads("$(a)", 0), Vec::<&str>::new());
    assert_eq!(substitution_payloads("`a $(b)`", 2), vec!["a $(b)"]);
}
