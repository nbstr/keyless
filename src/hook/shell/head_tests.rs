use super::*;

fn head(word: &str, end: usize) -> Head {
    Head {
        end,
        name: word.to_owned(),
    }
}

#[test]
fn wrappers_flags_assignments_and_their_arguments_are_absorbed() {
    let w = walk_head("env FOO=1 timeout 5 cat f");
    assert_eq!(w.head, Some(head("cat", 23)));
    assert_eq!(w.last_wrapper, Some(head("timeout", 17)));
    assert_eq!(head_of("timeout 5 op read x"), "op");
    assert_eq!(head_of("nice 10 cat f"), "cat");
}

#[test]
fn a_wrapper_options_value_is_never_the_head() {
    assert_eq!(head_of("sudo -u x env FOO=1 timeout 5 cat f"), "cat");
    assert_eq!(head_of("timeout -s KILL 5 op read x"), "op");
    assert_eq!(head_of("env -u NAME op read x"), "op");
    assert_eq!(head_of("xargs -I {} op read x"), "op");
    assert_eq!(head_of("stdbuf -o L op read x"), "op");
    assert_eq!(head_of("sudo --user=x op read x"), "op");
}

#[test]
fn a_quoted_assignment_after_a_wrapper_is_an_argument() {
    assert_eq!(head_of("env \"TOKEN=x\" cmd"), "cmd");
    assert_eq!(head_of("\"TOKEN=x\" cmd"), "TOKEN=x", "not after a wrapper");
}

#[test]
fn a_bare_redirect_takes_its_operand_with_it() {
    assert_eq!(head_of("env > /tmp/e"), "");
    assert_eq!(head_of("2>/dev/null cat f"), "cat");
    assert_eq!(head_of("> out cat f"), "cat");
}

#[test]
fn a_wrappers_positional_is_not_the_command() {
    assert_eq!(head_of("script -q /dev/null op read x"), "op");
    assert_eq!(head_of("chroot /srv op read x"), "op");
    assert_eq!(head_of("flock /tmp/l op read x"), "op");
}

#[test]
fn a_command_string_option_takes_its_value_as_a_string() {
    assert_eq!(head_of("script -c 'op read x' log"), "");
    assert_eq!(head_of("su -c 'op read x' root"), "");
}

#[test]
fn a_runner_wraps_only_with_its_subcommand_and_separator() {
    assert_eq!(head_of("cq run --kind k -- op read x"), "op");
    assert_eq!(head_of("cq run op read x"), "cq");
    assert_eq!(head_of("cq status"), "cq");
    assert_eq!(head_of("cq exec -- op read x"), "cq");
}

#[test]
fn a_path_a_backslash_and_a_continuation_name_one_program() {
    assert_eq!(head_of("ca\\\nt f"), "cat");
    assert_eq!(head_of("\\cat f"), "cat");
    assert_eq!(head_of("/usr/bin/cat f"), "cat");
    assert_eq!(head_of("'cat' f"), "cat");
}

#[test]
fn a_lone_wrapper_is_its_own_command() {
    assert_eq!(head_or_wrapper("sudo env"), Some(head("env", 8)));
    assert_eq!(head_or_wrapper("FOO=1"), None);
    assert_eq!(head_or_wrapper("   "), None);
    assert_eq!(head_of(""), "");
}

#[test]
fn a_wrapper_left_alone_by_any_reading_is_the_answer() {
    // `--frob` either takes `NAME` (and `env` dumps) or is a flag (and `NAME`
    // runs): the check asking this must see the dump.
    assert_eq!(head_or_wrapper("env --frob NAME"), Some(head("env", 3)));
    assert_eq!(head_or_wrapper("env NAME"), Some(head("NAME", 8)));
}

#[test]
fn the_rest_after_the_head_keeps_flags_and_quotes() {
    assert_eq!(rest_after_head("timeout 5 op read 'x'  "), "read 'x'");
    assert_eq!(rest_after_head("FOO=1"), "");
}

#[test]
fn readings_are_none_for_a_blank_statement_and_primary_first() {
    assert!(head_readings("  ").is_empty());
    let names: Vec<Option<String>> = head_readings("sudo --frob x op read")
        .into_iter()
        .map(|r| r.head.map(|w| w.name))
        .collect();
    assert_eq!(names, vec![Some("x".to_owned()), Some("op".to_owned())]);
}

#[test]
fn option_values_are_the_words_an_option_or_a_positional_consumed() {
    let stmt = "env -u NAME";
    assert_eq!(option_values(stmt).into_iter().collect::<Vec<_>>(), vec![7]);
    assert_eq!(
        option_values("timeout -s KILL 5 cmd")
            .into_iter()
            .collect::<Vec<_>>(),
        vec![11, 16]
    );
    assert!(option_values("").is_empty());
}

#[test]
fn command_strings_are_unquoted_and_watch_joins_its_words() {
    assert_eq!(
        wrapper_command_strings("su -c 'op read x' root"),
        vec!["op read x"]
    );
    assert_eq!(
        wrapper_command_strings("env -S'op read x'"),
        vec!["op read x"]
    );
    assert_eq!(
        wrapper_command_strings("script --command='op read x' log"),
        vec!["op read x"]
    );
    assert_eq!(
        wrapper_command_strings("watch -n 1 'op' read \"x y\""),
        vec!["op read x y"]
    );
    assert_eq!(
        wrapper_command_strings("flock /tmp/l -c 'op read x'"),
        vec!["op read x"]
    );
    assert!(wrapper_command_strings("ls -c x").is_empty());
}

#[test]
fn of_nested_watches_only_the_outermost_joins() {
    assert_eq!(
        wrapper_command_strings("watch watch ls -l"),
        vec!["watch ls -l"]
    );
}

#[test]
fn a_bang_after_time_is_the_shells_own_and_after_another_wrapper_a_program() {
    assert_eq!(head_of("time ! zz rd"), "zz");
    assert_eq!(head_of("env ! zz"), "!");
    assert_eq!(head_of("time env ! zz"), "!", "the bang follows env");
    assert_eq!(
        head_of("!zz rd"),
        "!zz",
        "a history reference, not a negation"
    );
}

#[test]
fn a_command_string_in_ansi_c_quotes_is_decoded() {
    assert_eq!(
        wrapper_command_strings("su -c $'zz\\nrd' root"),
        vec!["zz\nrd"]
    );
}
