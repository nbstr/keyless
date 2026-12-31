//! Which program a statement hands its interpreter, and how a shell word and a
//! piped `echo` reach it.

use super::{Program, program_of};
use crate::hook::shell::heredocs;
use crate::hook::shell::program_source::source_of;
use crate::hook::shell::{produced_program, shell_value};

fn texts(stmt: &str) -> (bool, bool, bool, Vec<String>) {
    let head = crate::hook::shell::head_of(stmt);
    let s = source_of(stmt, &head, None).unwrap();
    (s.known, s.inplace, s.stdin, s.texts)
}

#[test]
fn inline_code_is_recovered_per_language() {
    assert_eq!(texts("python3 -c 'print(1)' a b").3, vec!["print(1)"]);
    assert_eq!(texts("python3 -Bc \"x = 1\"").3, vec!["x = 1"]);
    assert_eq!(texts("perl -ne 'print' f").3, vec!["print"]);
    assert_eq!(texts("perl -e 'a' -e 'b'").3, vec!["a", "b"]);
    assert_eq!(texts("node --eval='x()'").3, vec!["x()"]);
    assert_eq!(texts("node -p 'x'").3, vec!["x"]);
    assert_eq!(texts("deno eval 'x'").3, vec!["x"]);
    assert_eq!(texts("php -r 'echo 1;'").3, vec!["echo 1;"]);
    assert_eq!(texts("python3 <<< 'print(2)'").3, vec!["print(2)"]);
    assert_eq!(texts("python3 -W ignore -c 'y'").3, vec!["y"]);
}

#[test]
fn what_cannot_be_recovered_is_unknown() {
    for stmt in [
        "python3 script.py",
        "python3 -m json.tool f",
        "python3 < prog.py",
        "deno run x.ts",
        "python3 -c",
        "python3 -c $'a'b",
    ] {
        assert!(!texts(stmt).0, "{stmt}");
    }
    let (known, inplace, ..) = texts("perl -i -pe 's/a/b/' f");
    assert!(known && inplace);
    let (known, _, stdin, _) = texts("python3 -");
    assert!(known && stdin);
    assert!(source_of("cat x", "cat", None).is_none());
}

#[test]
fn a_here_document_is_the_program() {
    let cmd = "python3 - <<'EOF'\nprint(3)\nEOF";
    let docs = heredocs(cmd);
    let stmt = "python3 - <<'EOF'";
    let p = program_of(stmt, "python3", docs.first()).unwrap();
    assert_eq!(p.source.texts, vec!["print(3)"]);
    assert!(!program_of(stmt, "python3", None).unwrap().source.known);
}

#[test]
fn a_shell_word_is_unquoted_as_the_shell_does() {
    assert_eq!(
        shell_value("'a b'\"c\\\"d\"e\\ f"),
        Some("a bc\"de f".into())
    );
    assert_eq!(shell_value("$'a\\nb'"), Some("a\nb".into()));
    assert_eq!(shell_value("$\"x\""), Some("x".into()));
    assert_eq!(shell_value("x$'a'"), None);
    assert_eq!(shell_value("'open"), None);
    assert_eq!(shell_value("\"open"), None);
    assert_eq!(shell_value("end\\"), None);
    assert_eq!(shell_value("$HOME/x"), Some("$HOME/x".into()));
}

#[test]
fn an_echo_feeds_its_words_to_a_pipe() {
    assert_eq!(
        produced_program("echo -n 'a' \"b\"", "echo"),
        Some("a b".into())
    );
    assert_eq!(
        produced_program("printf 'x\\ny'", "printf"),
        Some("x\ny".into())
    );
    assert_eq!(produced_program("echo a > f", "echo"), None);
    assert_eq!(produced_program("cat f", "cat"), None);
}

#[test]
fn an_unknown_in_place_or_stdin_program_writes() {
    let names = |_: &str| false;
    for stmt in ["python3 x.py", "perl -i -pe 1 f", "python3 -"] {
        let head = crate::hook::shell::head_of(stmt);
        let p: Program = program_of(stmt, &head, None).unwrap();
        assert!(p.writes(&names), "{stmt}");
    }
    let fed = program_of("python3 -", "python3", None)
        .unwrap()
        .fed(Some("print(1)".into()));
    assert!(!fed.stdin());
    assert!(
        !program_of("perl -e 'print'", "perl", None)
            .unwrap()
            .writes(&names)
    );
    let unfed = program_of("python3 -", "python3", None).unwrap().fed(None);
    assert!(!unfed.source.known);
}

#[test]
fn candidates_are_the_program_words_with_quotes_blanked() {
    let p = program_of("node -e 'f(\"/a/b.json\")'", "node", None).unwrap();
    assert!(
        p.candidates().iter().any(|c| c == "/a/b.json"),
        "{:?}",
        p.candidates()
    );
    assert_eq!(p.spelled(), "f(\"/a/b.json\")");
}
