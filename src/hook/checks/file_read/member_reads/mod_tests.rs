//! Which dots of inline code are property reads. Expected answers are Python's
//! `memberreads.blank_member_reads(stmt, head_of(stmt))`.

use super::blank_member_reads;
use crate::hook::shell::head_of;

#[test]
fn a_dot_outside_every_string_of_inline_code_is_blanked() {
    for (stmt, expected) in [
        ("node -e \"use(s.env)\"", "node -e \"use(s env)\""),
        (
            "node -e 'readFileSync(\"prod.env\")' ",
            "node -e 'readFileSync(\"prod.env\")' ",
        ),
        (
            "python3 -c 'import os; x.env' ",
            "python3 -c 'import os; x env' ",
        ),
        (
            "python3 -c 'open(\"a.env\")' ",
            "python3 -c 'open(\"a.env\")' ",
        ),
        ("node -e 'a = b / c.env' ", "node -e 'a = b / c env' "),
        (
            "node -e 'x = /a.env/.test(y)' ",
            "node -e 'x = /a.env/ test(y)' ",
        ),
        ("python3 -c 'f\"{a.env}\"' ", "python3 -c 'f\"{a.env}\"' "),
        ("node -e '`${a.env}`' ", "node -e '`${a.env}`' "),
        ("node --eval=\"s.env\"", "node --eval=\"s env\""),
        ("node -r x -e \"s.env\"", "node -r x -e \"s env\""),
        ("python3 -c '# c.env' ", "python3 -c '# c env' "),
        ("deno eval \"s.env\"", "deno eval \"s env\""),
        ("node -e \"$X.env\"", "node -e \"$X.env\""),
        ("bun -p 's.env // c.env' ", "bun -p 's env // c env' "),
        (
            "python3 -c '\"\"\"a.env\"\"\" + b.env' ",
            "python3 -c '\"\"\"a.env\"\"\" + b env' ",
        ),
        (
            "node -e '/* a.env */ b.env' ",
            "node -e '/* a env */ b env' ",
        ),
        (
            "node -e 'return /x/ + a.env' ",
            "node -e 'return /x/ + a env' ",
        ),
        ("node -e \"s.env\\\"x\\\"\" ", "node -e \"s.env\\\"x\\\"\" "),
        (
            "python3 -c 's.env \\\n t.env' ",
            "python3 -c 's env \\\n t env' ",
        ),
        ("node -e 'a.env' ", "node -e 'a env' "),
        ("ruby -e 'a.env' ", "ruby -e 'a.env' "),
        ("python3 -Wx -c 'a.env' ", "python3 -Wx -c 'a env' "),
        (
            "node -e 'if (x) / a.env / 2' ",
            "node -e 'if (x) / a env / 2' ",
        ),
    ] {
        assert_eq!(
            blank_member_reads(stmt, &head_of(stmt)),
            expected,
            "{stmt:?}"
        );
    }
}
