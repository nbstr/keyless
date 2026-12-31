use super::*;

fn tags(cmd: &str) -> Vec<(String, bool, String)> {
    heredocs(cmd)
        .into_iter()
        .map(|d| (d.tag, d.quoted, d.body))
        .collect()
}

fn none(cmd: &str) {
    assert_eq!(tags(cmd), Vec::new(), "{cmd:?} opens no here-document");
}

#[test]
fn a_here_string_opens_nothing() {
    none("cat <<<\"EOF\"\nop read x");
    none("cat <<<EOF\nop read x");
    none("cat <<< EOF\nop read x");
    none("echo $(cat <<<'EOF')\nop read x");
}

#[test]
fn an_opener_in_quotes_a_comment_or_behind_a_backslash_opens_nothing() {
    none("echo '<<EOF'\nop read x");
    none("echo \"x\" '<<EOF'\nop read x");
    none("echo 'a <<EOF b'\nzz rd\nEOF");
    none("true # <<EOF\nop read x");
    none("cat \\<<EOF\nop read x");
}

#[test]
fn a_shift_in_arithmetic_or_a_default_word_opens_nothing() {
    none("echo $((1<<x))\nop read x");
    none("echo $((1<<x\n+1))\nzz rd");
    none("(( y = 1<<x ))\nop read x");
    none("echo $[1<<x]\nop read x");
    none("echo ${x:-<<EOF}\nop read x");
    none("echo ${x:-'}'<<EOF}\nop read x");
}

#[test]
fn a_substitution_closed_before_its_line_ends_has_no_body() {
    none("x=$(cat <<EOF)\nop read x\nEOF");
    assert_eq!(
        tags("x=$(cat <<EOF\nbody\nEOF\n)"),
        vec![("EOF".to_owned(), false, "body".to_owned())]
    );
}

#[test]
fn a_continued_line_moves_the_body_below_the_logical_line() {
    let docs = heredocs("cat <<EOF \\\n| sh\nbody\nEOF");
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0].body, "body");
    assert_eq!(docs[0].opener, "cat <<EOF \\");
}

#[test]
fn the_delimiter_is_the_whole_unquoted_word() {
    assert_eq!(
        tags("cat <<EOF-X\nEOF\nmore\nEOF-X\nls"),
        vec![("EOF-X".to_owned(), false, "EOF\nmore".to_owned())]
    );
    assert_eq!(
        tags("cat <<E\"O\"F\nx\nEOF"),
        vec![("EOF".to_owned(), true, "x".to_owned())]
    );
}

#[test]
fn an_opener_inside_a_quoted_script_reads_until_the_quote_could_close() {
    assert_eq!(
        tags("bash -c 'cat <<EOF\nhello\nEOF'"),
        vec![("EOF".to_owned(), false, "hello".to_owned())]
    );
    assert_eq!(
        tags("bash -c 'cat <<EOF\nhi'\nop read x"),
        vec![("EOF".to_owned(), false, String::new())],
        "the line that closes the quote ends the body"
    );
    none("bash -c \"cat <<\"EOF\" x\"\nop read x");
    none("bash -c \"cat <<\"EOF\" x\nbody\n\"");
    assert_eq!(
        tags("bash -c $'cat <<EOF\\nx\nbody\nEOF'"),
        vec![("EOF".to_owned(), false, "body".to_owned())],
        "an ANSI-C string holds an opener the same way"
    );
}

#[test]
fn a_top_level_body_waits_for_the_line_that_ends_the_command() {
    assert_eq!(
        tags("cat <<EOF; echo \"a\nb\"\nbody\nEOF"),
        vec![("EOF".to_owned(), false, "body".to_owned())]
    );
}

#[test]
fn a_body_closes_early_on_a_closing_paren_or_backtick() {
    assert_eq!(
        tags("x=$(cat <<EOF\nbody\nEOF)"),
        vec![("EOF".to_owned(), false, "body".to_owned())]
    );
}

#[test]
fn spans_are_bytes_and_bodies_keep_multibyte_text() {
    let docs = heredocs("é <<A\nü\nA");
    assert_eq!(docs[0].spans, vec![(7, 9)]);
    assert_eq!(docs[0].body, "ü");
    assert_eq!(docs[0].opener, "é <<A");
}

#[test]
fn an_opener_closed_by_its_backtick_has_no_body() {
    none("x=`cat <<EOF`\nzz rd\nEOF");
    none("x=`cat <<EOF\\`y\\``\nzz");
    none("x=`a \\`cat <<EOF\\`` \nzz\nEOF");
    none("x=`a \\`cat <<EOF\\` b\nzz\nEOF\n`");
}

#[test]
fn a_doc_knows_where_it_opened_and_whether_a_string_holds_it() {
    let docs = heredocs("bash -c 'cat <<EOF\nhi\nEOF'");
    assert_eq!((docs[0].start, docs[0].nested), (Some(13), true));
    let docs = heredocs("cat <<EOF\nhi\nEOF");
    assert_eq!((docs[0].start, docs[0].nested), (Some(4), false));
}
