//! Expected answers are Python's `executed.flatten_run_substitutions(text)`.

use super::flatten_run_substitutions;

#[test]
fn only_a_substitution_the_shell_runs_loses_its_delimiters() {
    for (text, expected) in [
        ("cat $(echo .env)", "cat   echo .env "),
        ("echo '$(cat .env)'", "echo '$(cat .env)'"),
        ("cat `echo .env`", "cat  echo .env "),
        ("a $(b $(c d))", "a   b   c d  "),
        ("echo \"$(x)\"", "echo \"  x \""),
        ("plain", "plain"),
    ] {
        assert_eq!(flatten_run_substitutions(text), expected, "{text:?}");
    }
}
