use super::*;

#[test]
fn script_hands_over_its_command_string() {
    assert_eq!(
        script_command("script -qc 'op read x' /dev/null"),
        "op read x"
    );
    assert_eq!(script_command("script --command='ls' f"), "ls");
    assert_eq!(script_command("sudo script -c ls"), "ls");
    assert_eq!(script_command("echo script -c x"), "");
    assert_eq!(script_command("script -q log"), "");
}

#[test]
fn find_exec_names_the_program_it_runs() {
    assert_eq!(
        delegated_head("find . -name .env -exec sudo /bin/cat {} \\;"),
        "cat"
    );
    assert_eq!(delegated_head("find . -okdir cat {} +"), "cat");
    assert_eq!(delegated_head("find . -name x"), "");
    assert_eq!(delegated_head("find . -exec"), "");
}
