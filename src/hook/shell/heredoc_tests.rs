use super::*;

#[test]
fn stacked_heredocs_are_read_in_order_and_close_on_a_stripped_line() {
    let docs = heredocs("cat <<A <<'B'\na1\nA\nb1\n  B  \nnext");
    assert_eq!(docs.len(), 2);
    assert_eq!(
        (docs[0].tag.as_str(), docs[0].quoted, docs[0].body.as_str()),
        ("A", false, "a1")
    );
    assert_eq!(
        (docs[1].tag.as_str(), docs[1].quoted, docs[1].body.as_str()),
        ("B", true, "b1")
    );
    assert_eq!(docs[0].opener, "cat <<A <<'B'");
    assert_eq!(docs[1].spans, vec![(19, 21)]);
}

#[test]
fn an_unterminated_heredoc_keeps_its_body() {
    let docs = heredocs("bash <<EOF\nnever closed");
    assert_eq!(docs[0].body, "never closed");
}

#[test]
fn only_the_body_is_blanked() {
    assert_eq!(
        strip_heredocs("cat <<EOF\nsecret\nEOF\ncat x"),
        "cat <<EOF\n      \nEOF\ncat x"
    );
    assert_eq!(strip_heredocs("cat <<EOF\né\nEOF"), "cat <<EOF\n  \nEOF");
    assert_eq!(strip_heredocs("no heredoc"), "no heredoc");
}

#[test]
fn the_both_stripped_view_blanks_bodies_and_quotes() {
    assert_eq!(
        stripped("cat <<EOF 'q'\n'x'\nEOF"),
        "cat <<EOF ' '\n   \nEOF"
    );
}
