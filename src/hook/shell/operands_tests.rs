use super::*;

fn interps() -> [&'static str; 3] {
    ["bash", "sh", "python3"]
}

#[test]
fn a_quoted_sentence_is_a_mention_unless_the_head_runs_it() {
    assert_eq!(
        file_operands("git commit -m \"fix .env load\"", "git", &interps()),
        vec!["git", "commit", "-m"]
    );
    assert_eq!(
        file_operands("bash -c \"cat .env\"", "bash", &interps()),
        vec!["bash", "-c", "cat", ".env"]
    );
    assert_eq!(
        file_operands("cat \"$HOME/.aws/credentials\"", "cat", &interps()),
        vec!["cat", "$HOME/.aws/credentials", "$HOME/.aws/credentials"]
    );
}

#[test]
fn spliced_quotes_collapse_into_one_operand() {
    assert_eq!(
        file_operands("cat .en''v", "cat", &interps()),
        vec!["cat", ".env"]
    );
}

#[test]
fn a_flag_attached_operand_splits_only_after_the_head_and_never_at_a_comparison() {
    assert_eq!(
        file_operands("dd if=.env of=x", "dd", &interps()),
        vec!["dd", "if=.env", ".env", "of=x", "x"]
    );
    assert_eq!(
        file_operands("X=.env docker up", "docker", &interps()),
        vec!["X=.env", "docker", "up"]
    );
    assert_eq!(
        file_operands("jq '.name==\"staging.env\"' f", "jq", &interps()),
        vec!["jq", ".name==staging.env", "f"]
    );
}

#[test]
fn an_operand_carries_the_byte_offset_of_its_word() {
    let got = file_operands_spanned("é cat x", "cat", &interps());
    assert_eq!(got.last(), Some(&("x".to_owned(), 7)));
}

#[test]
fn a_pattern_flag_leaves_no_positional_to_skip() {
    assert_eq!(
        positional_span("grep -n KEY .env", 0),
        Some(("KEY".to_owned(), 8))
    );
    assert_eq!(positional_span("grep -e KEY .env", 0), None);
    assert_eq!(positional_span("grep --file=p .env", 0), None);
    assert_eq!(
        positional_span("git grep -nE 'x' -- src", 1),
        Some(("x".to_owned(), 13))
    );
    assert_eq!(positional_span("ls", 0), None);
    assert_eq!(first_positional("ls"), "");
}

#[test]
fn a_positional_offset_counts_the_bytes_of_the_blanks_before_it() {
    assert_eq!(
        positional_span("grep\u{a0} x", 0),
        Some(("x".to_owned(), 7))
    );
}
