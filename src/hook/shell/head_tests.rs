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
fn a_wrapper_flags_own_value_is_read_as_the_head_as_python_reads_it() {
    // Parity with the Python engine, which takes `sudo -u x`'s `x` for the
    // command. Tracked as a Python bug, to be fixed in both engines at once.
    assert_eq!(head_of("sudo -u x env FOO=1 timeout 5 cat f"), "x");
}

#[test]
fn a_bare_redirect_takes_its_operand_with_it() {
    assert_eq!(head_of("env > /tmp/e"), "");
    assert_eq!(head_of("2>/dev/null cat f"), "cat");
    assert_eq!(head_of("> out cat f"), "cat");
}

#[test]
fn scripts_log_file_is_not_the_command() {
    assert_eq!(head_of("script -q /dev/null op read x"), "op");
}

#[test]
fn script_c_hands_its_command_over_as_a_string() {
    assert_eq!(head_of("script -c 'op read x' log"), "");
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
fn the_rest_after_the_head_keeps_flags_and_quotes() {
    assert_eq!(rest_after_head("timeout 5 op read 'x'  "), "read 'x'");
    assert_eq!(rest_after_head("FOO=1"), "");
}
