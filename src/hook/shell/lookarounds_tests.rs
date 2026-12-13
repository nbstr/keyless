use super::*;

#[test]
fn a_keyword_cut_does_not_consume_the_space_the_next_keyword_needs() {
    assert_eq!(keyword_cuts("if then x"), vec![2, 7]);
}

#[test]
fn a_keyword_cuts_only_before_whitespace() {
    assert_eq!(keyword_cuts("do;x"), Vec::<usize>::new());
    assert_eq!(keyword_cuts("x; do"), Vec::<usize>::new());
    assert_eq!(keyword_cuts("undo x"), Vec::<usize>::new());
    assert_eq!(keyword_cuts(";do\u{1c}x"), vec![3]);
    assert_eq!(keyword_cuts("é do x"), vec![5]);
}

#[test]
fn a_failed_keyword_is_retried_one_character_on() {
    // `do` at 0 fails (followed by `;`), and the scan still finds `;if `.
    assert_eq!(keyword_cuts("do;if x"), vec![5]);
}

#[test]
fn a_bail_keyword_needs_a_boundary_on_both_sides() {
    assert!(has_bail_keyword("done;"));
    assert!(has_bail_keyword("x | for"));
    assert!(has_bail_keyword("x\nfi\n"));
    assert!(!has_bail_keyword("donex"));
    assert!(!has_bail_keyword("xfor y"));
}

#[test]
fn a_name_occurrence_needs_a_boundary_on_both_sides() {
    assert_eq!(
        name_occurrences("P=1 $P ${P} PA _P P", "P"),
        vec![0, 5, 9, 18]
    );
    assert_eq!(name_occurrences("aaa a", "a"), vec![4]);
    assert_eq!(name_occurrences("aa aa", "aa"), vec![0, 3]);
    assert_eq!(name_occurrences("éP", "P"), vec![2]);
}

#[test]
fn a_bare_reference_takes_the_longest_name() {
    let out = replace_var_refs("$P $Px ${P}x $Q", |k| (k == "P").then(|| "v".to_owned()));
    assert_eq!(out, "v $Px vx $Q");
    assert_eq!(var_ref_spans("a$P_1."), vec![(1, 5, "P_1".to_owned())]);
}

#[test]
fn an_escaped_double_quote_is_not_unescaped() {
    assert!(has_unescaped_dquote("\""));
    assert!(has_unescaped_dquote("a\"b"));
    assert!(!has_unescaped_dquote("a\\\"b"));
    assert!(!has_unescaped_dquote("ab"));
}

#[test]
fn a_heredoc_delimiter_closes_with_the_quote_it_opened_with() {
    assert_eq!(heredoc_opens("cat <<'EOF'"), vec![("EOF".to_owned(), true)]);
    assert_eq!(
        heredoc_opens("cat <<-\"X\" y"),
        vec![("X".to_owned(), true)]
    );
    assert_eq!(heredoc_opens("cat <<\"EOF'"), Vec::new());
    assert_eq!(
        heredoc_opens("cat <<EO\"F\""),
        vec![("EO".to_owned(), false)]
    );
    assert_eq!(
        heredoc_opens("cat <<\"A' <<B"),
        vec![("B".to_owned(), false)],
        "a start that does not close is skipped, and the scan goes on"
    );
}
