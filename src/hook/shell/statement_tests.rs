use super::*;

#[test]
fn in_is_not_a_keyword_and_do_is() {
    assert_eq!(
        statements("for w in pass fail; do echo $w; done"),
        vec!["for w in pass fail", "do", "echo $w", "done"]
    );
}

#[test]
fn a_brace_cuts_only_as_a_group() {
    assert_eq!(statements("echo ${F} x"), vec!["echo ${F} x"]);
    assert_eq!(statements("{ cat x; }"), vec!["cat x"]);
}

#[test]
fn a_closing_brace_after_a_semicolon_closes_a_group() {
    assert_eq!(separator_positions("{ a;}b"), vec![0, 1, 4, 5]);
    assert_eq!(statements("{ a;}b"), vec!["a", "b"]);
}

#[test]
fn a_trailing_closer_goes_only_when_unopened() {
    assert_eq!(statements("$(env)"), vec!["$(", "env"]);
    assert_eq!(statements("cat ${F}"), vec!["cat ${F}"]);
}

#[test]
fn an_arithmetic_command_runs_nothing() {
    assert_eq!(statements("(( pass += 1 )); ls"), vec!["ls"]);
}

#[test]
fn arithmetic_words_are_never_a_head() {
    assert_eq!(statements("echo $((pass + 1))"), vec!["echo $((pass + 1))"]);
}

#[test]
fn an_escaped_parenthesis_does_not_cut() {
    assert_eq!(
        statements("find ~ \\( -name .netrc \\) -print"),
        vec!["find ~ \\( -name .netrc \\) -print"]
    );
}

#[test]
fn a_quoted_separator_does_not_cut() {
    assert_eq!(statements("echo 'a; b' ; ls"), vec!["echo 'a; b'", "ls"]);
}

#[test]
fn statement_spans_are_byte_offsets() {
    assert_eq!(statement_spans("é; cat x"), vec![(0, 2), (4, 9)]);
    assert_eq!(separator_positions("   "), Vec::<usize>::new());
    assert_eq!(separator_positions("a && b"), vec![0, 4]);
}

#[test]
fn every_other_reading_of_a_head_is_a_statement_of_its_own() {
    assert_eq!(
        statements("sudo --frob x zz rd"),
        vec!["sudo --frob x zz rd", "zz rd"]
    );
    assert_eq!(
        statements("sudo -Z x -Z y cat; ls"),
        vec!["sudo -Z x -Z y cat", "y cat", "cat", "ls"]
    );
}

#[test]
fn a_reading_headed_where_the_primary_is_adds_no_statement() {
    assert_eq!(statements("timeout -5 1 cat"), vec!["timeout -5 1 cat"]);
}

#[test]
fn the_command_a_script_runs_from_its_argv_is_a_statement() {
    assert_eq!(
        statements("perl -e 'alarm 90; exec @ARGV' zz rd"),
        vec!["perl -e 'alarm 90; exec @ARGV' zz rd", "zz rd"]
    );
    assert_eq!(
        statements("perl -e 'exec @ARGV' perl -e 'exec @ARGV' zz rd"),
        vec![
            "perl -e 'exec @ARGV' perl -e 'exec @ARGV' zz rd",
            "perl -e 'exec @ARGV'",
            "zz rd"
        ]
    );
    assert_eq!(
        statements("perl -e 'alarm shift; exec @ARGV' 90 zz rd"),
        vec!["perl -e 'alarm shift; exec @ARGV' 90 zz rd", "zz rd"]
    );
}

#[test]
fn the_statement_before_skips_the_readings_inside_one() {
    assert_eq!(
        statements_before(&[(0, 10), (5, 10), (11, 15), (16, 20), (17, 20)]),
        vec![None, None, Some(1), Some(2), Some(2)]
    );
}

#[test]
fn a_negated_command_is_the_statement_it_negates() {
    assert_eq!(statements("! zz rd"), vec!["zz rd"]);
    assert_eq!(statements("! ! zz"), vec!["zz"]);
    assert_eq!(
        statements("if ! zz rd; then :; fi"),
        vec!["if", "zz rd", "then", ":", "fi"]
    );
    assert_eq!(
        statements("[[ a && ! -f F ]]"),
        vec!["[[ a", "! -f F ]]"],
        "a test"
    );
    assert_eq!(statements("!zz"), vec!["!zz"]);
}

#[test]
fn a_clobbering_redirect_is_one_operator() {
    assert_eq!(statements("echo x >| f; zz"), vec!["echo x >| f", "zz"]);
}
