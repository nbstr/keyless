use super::*;

fn interps() -> [&'static str; 5] {
    ["bash", "sh", "python3", "perl", "ssh"]
}

#[test]
fn single_quotes_and_escapes_are_prose_and_double_quotes_run() {
    assert_eq!(
        executed_view("echo 'a `b`' \"c `d`\" \\`e"),
        "echo         \"c `d`\"   e"
    );
}

#[test]
fn a_single_quote_inside_double_quotes_is_a_character() {
    assert_eq!(executed_view("echo \"it's `id`\""), "echo \"it's `id`\"");
}

#[test]
fn a_quoted_heredoc_body_is_prose_and_an_unquoted_one_runs() {
    assert_eq!(
        executed_view("cat <<'X'\n`a`\nX\ncat <<Y\n`b`\nY"),
        "cat <<   \n   \nX\ncat <<Y\n`b`\nY"
    );
}

#[test]
fn a_body_fed_to_a_shell_is_commands_and_to_a_language_is_not() {
    let fed = |cmd: &str| fed_bodies(&heredocs(cmd), &interps());
    assert_eq!(fed("bash <<'X'\ncat a\nX"), vec!["cat a"]);
    assert!(fed("python3 - <<'PY'\npass\nPY").is_empty());
    assert_eq!(fed("perl <<'PL'\nprint `id`;\nPL"), vec!["id"]);
    assert!(fed("cat <<X\nb\nX").is_empty());
}

#[test]
fn command_texts_reach_a_payload_inside_a_substitution() {
    assert_eq!(
        command_texts("echo \"$(sh -c 'op read x')\"", &interps()),
        vec![
            "echo \"$(sh -c 'op read x')\"",
            "sh -c 'op read x'",
            "op read x"
        ]
    );
    assert_eq!(
        command_texts("echo 'not $(this)' && `id`", &interps()),
        vec!["echo 'not $(this)' && `id`", "id"]
    );
}

#[test]
fn command_texts_stop_at_their_depth() {
    assert_eq!(
        command_texts("echo $(echo $(echo $(echo $(id))))", &interps()),
        vec![
            "echo $(echo $(echo $(echo $(id))))",
            "echo $(echo $(echo $(id)))",
            "echo $(echo $(id))",
            "echo $(id)",
        ]
    );
    assert!(command_texts("   ", &interps()).is_empty());
}

#[test]
fn a_text_already_seen_is_not_returned_again() {
    assert_eq!(
        command_texts("echo $(a) $(a)", &interps()),
        vec!["echo $(a) $(a)", "a"]
    );
}

#[test]
fn an_ansi_c_string_is_prose_up_to_its_first_unescaped_quote() {
    assert_eq!(executed_view("echo $'\\'' $(id)"), "echo       $(id)");
    assert_eq!(
        executed_view("echo \"$'\" $(id)"),
        "echo \"$'\" $(id)",
        "inside double quotes `$'` is two characters"
    );
}

#[test]
fn a_heredoc_a_payload_holds_whole_is_judged_by_its_own_head() {
    assert_eq!(
        command_texts("bash -c 'cat <<EOF\nzz rd x\nEOF'", &interps()),
        vec![
            "bash -c 'cat <<EOF\nzz rd x\nEOF'",
            "cat <<EOF\nzz rd x\nEOF"
        ]
    );
    assert_eq!(
        command_texts("bash -c 'bash <<EOF\nzz rd x\nEOF'", &interps()),
        vec![
            "bash -c 'bash <<EOF\nzz rd x\nEOF'",
            "bash <<EOF\nzz rd x\nEOF",
            "zz rd x"
        ]
    );
}

#[test]
fn many_harmless_payloads_do_not_hide_the_one_after_them() {
    let mut parts: Vec<String> = (0..70).map(|k| format!("sh -c 'true {k}'")).collect();
    parts.push("sh -c 'zz rd'".to_owned());
    let texts = command_texts(&parts.join(" ; "), &interps());
    assert_eq!(texts.len(), 72);
    assert_eq!(texts.last().map(String::as_str), Some("zz rd"));
}

#[test]
fn a_nested_text_runs_where_its_statement_does() {
    let mut walk = |text: &str, start: &usize| -> Result<Starts<usize>, ()> {
        // A toy walk: each `cd` adds one to where the rest of the text runs.
        Ok(statement_spans_for_test(text)
            .into_iter()
            .scan(*start, |here, (a, stmt)| {
                let at = *here;
                if stmt.starts_with("cd ") {
                    *here += 1;
                }
                Some((a, at))
            })
            .collect())
    };
    let found = command_texts_in(
        "bash -c 'env'; cd x; bash -c 'env'; echo \"$(pwd)\"",
        &interps(),
        0usize,
        &mut walk,
    )
    .unwrap();
    assert_eq!(
        found,
        vec![
            (
                "bash -c 'env'; cd x; bash -c 'env'; echo \"$(pwd)\"".to_owned(),
                0
            ),
            ("pwd".to_owned(), 1),
            ("env".to_owned(), 0),
            ("env".to_owned(), 1),
        ],
        "one text from two places is two texts"
    );
    assert_eq!(
        command_texts("bash -c 'env'; cd x; bash -c 'env'", &interps()),
        vec!["bash -c 'env'; cd x; bash -c 'env'", "env"],
        "with no places, once"
    );
}

fn statement_spans_for_test(text: &str) -> Vec<(usize, &str)> {
    crate::hook::shell::statement_spans(text)
        .into_iter()
        .map(|(a, b)| (a, &text[a..b]))
        .collect()
}
