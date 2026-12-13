use super::*;

#[test]
fn a_code_flag_counts_bundled_long_or_as_a_subcommand() {
    assert!(runs_inline_code("python3", &["python3", "-Ic", "x"]));
    assert!(runs_inline_code("node", &["node", "--eval=x"]));
    assert!(runs_inline_code("node", &["node", "-pe", "x"]));
    assert!(runs_inline_code("deno", &["deno", "eval", "x"]));
    assert!(runs_inline_code("python3", &["python3", "<<<", "x"]));
}

#[test]
fn without_a_code_flag_a_foreign_interpreter_runs_a_script() {
    assert!(!runs_inline_code("python3", &["python3", "x.py", "'-c'"]));
    assert!(!runs_inline_code("python3", &["python3", "--color", "x"]));
    assert!(
        !runs_inline_code("deno", &["deno", "-e"]),
        "deno has no code letter"
    );
}

#[test]
fn a_shell_always_runs_its_quoted_words() {
    assert!(runs_inline_code("bash", &[]));
    assert!(is_foreign("ruby"));
    assert!(!is_foreign("bash"));
}
