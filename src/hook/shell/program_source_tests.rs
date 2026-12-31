use super::*;

fn source(stmt: &str, head: &str) -> Source {
    source_of(stmt, head, None).unwrap()
}

#[test]
fn inline_code_is_the_program() {
    let s = source("python3 -c 'print(1)'", "python3");
    assert_eq!(
        (s.texts, s.known, s.stdin),
        (vec!["print(1)".to_owned()], true, false)
    );
    assert_eq!(source("node --eval=x", "node").texts, ["x"]);
    assert_eq!(source("deno eval 'x'", "deno").texts, ["x"]);
    assert_eq!(source("php -r 'x'", "php").texts, ["x"]);
}

#[test]
fn perl_and_ruby_keep_reading_their_switches_after_the_code() {
    let s = source("perl -ne 'p' -i f", "perl");
    assert_eq!((s.texts, s.inplace), (vec!["p".to_owned()], true));
    assert_eq!(source("perl -e 'a' -l0 -e 'b'", "perl").texts, ["a", "b"]);
    assert_eq!(source("ruby -0777 -e 'x'", "ruby").texts, ["x"]);
}

#[test]
fn a_script_a_module_or_a_file_on_stdin_is_unknown() {
    for (stmt, head) in [
        ("python3 -m mod", "python3"),
        ("deno run x.ts", "deno"),
        ("python3 x.py", "python3"),
        ("python3 - < f.py", "python3"),
        ("python3 -c", "python3"),
    ] {
        let s = source(stmt, head);
        assert!(!s.known && s.texts.is_empty(), "{stmt}");
    }
}

#[test]
fn a_here_string_is_the_program_and_nothing_reads_stdin() {
    assert_eq!(source("python3 <<< 'code'", "python3").texts, ["code"]);
    let s = source("python3", "python3");
    assert!(s.known && s.stdin && s.texts.is_empty());
    assert_eq!(source_of("ls -c x", "ls", None), None);
}

#[test]
fn a_pipe_completes_a_program_read_from_stdin() {
    let fed = source("python3", "python3").fed(Some("code".to_owned()));
    assert_eq!((fed.texts, fed.stdin), (vec!["code".to_owned()], false));
    assert!(!source("python3", "python3").fed(None).known);
    assert_eq!(source("python3 -c x", "python3").fed(None).texts, ["x"]);
}

#[test]
fn redirect_words_have_a_kind_and_an_attached_operand() {
    assert_eq!(redirect_kind("2>f"), Some((">", "f")));
    assert_eq!(redirect_kind("<<<x"), Some(("<<<", "x")));
    assert_eq!(redirect_kind("<<"), Some(("<<", "")));
    assert_eq!(redirect_kind("<&3"), Some(("<", "3")));
    assert_eq!(redirect_kind(">"), Some((">", "")));
    assert_eq!(redirect_kind("x"), None);
}
