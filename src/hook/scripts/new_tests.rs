//! #197's script readers: output names, genuine heads and argument-only
//! statements. Expected answers are Python's `output_names.py`,
//! `genuine_heads.py` and `scripts._arguments`.

use super::super::arguments::{arguments, pattern};
use super::super::heads::Heads;
use super::super::outputs::{attached_outputs, compiled_outputs, copies};
use super::super::written::Stmt;
use crate::hook::shell::{head_of, statement_spans, stripped};

#[test]
fn an_output_attached_to_a_longer_word_is_named() {
    assert_eq!(attached_outputs("of=/tmp/x.sh"), ["/tmp/x.sh"]);
    assert_eq!(attached_outputs("--output=x.sh"), ["x.sh"]);
    assert_eq!(attached_outputs("--output-file=x.sh"), ["x.sh"]);
    assert_eq!(attached_outputs("-ox.sh"), ["x.sh"]);
    assert_eq!(attached_outputs("-sSox.sh"), ["x.sh"]);
    assert!(attached_outputs("--outputx=y").is_empty());
    assert!(attached_outputs("plain").is_empty());
}

#[test]
fn a_compiler_names_its_native_program_unless_it_writes_text() {
    fn names<'a>(stmt: &'a str, head: &str) -> Vec<&'a str> {
        let mut v: Vec<&str> = compiled_outputs(stmt, head).into_iter().collect();
        v.sort_unstable();
        v
    }
    assert_eq!(names("cc -o run main.c", "cc"), ["run"]);
    assert_eq!(names("cc -orun main.c", "cc"), ["-orun"]);
    assert!(names("cc -E -o out.i main.c", "cc").is_empty());
    assert!(names("go vet -o x", "go").is_empty());
    assert!(names("go test -o x", "go").is_empty());
    assert_eq!(names("go build -o x", "go"), ["x"]);
    assert!(
        names("cc -o run main.c", "").is_empty(),
        "a compiler that may be another"
    );
}

#[test]
fn a_copy_names_both_readings_of_its_destination() {
    let host = crate::hook::pyos::Host {
        home_var: Some("/h".into()),
        cwd: Some("/".into()),
    };
    let made = copies("cp x.sh d", "cp", "/w", &host).unwrap().unwrap();
    assert_eq!(
        made,
        [
            ("x.sh".to_owned(), "/w/d".to_owned()),
            ("x.sh".to_owned(), "/w/d/x.sh".to_owned())
        ]
    );
    let made = copies("install -t /bin x.sh", "install", "/w", &host)
        .unwrap()
        .unwrap();
    assert!(made.contains(&("x.sh".to_owned(), "/bin/x.sh".to_owned())));
    assert!(
        copies("cp a -t b -t c -t d", "cp", "/w", &host)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_tool_is_genuine_only_bare_or_from_a_system_directory_and_unreplaced() {
    let heads = Heads::new("", "", std::iter::empty());
    assert_eq!(heads.genuine("cc -o x y.c"), "cc");
    assert_eq!(heads.genuine("/usr/bin/cc -o x"), "cc");
    assert_eq!(heads.genuine("./cc -o x"), "");
    assert_eq!(heads.genuine("sudo cc -o x"), "");
    // Python's `genuine` on each: a head behind a wrapper, in any of the
    // walk's readings, may be another tool.
    assert_eq!(heads.genuine("sudo --frobnicate x cc"), "");
    assert_eq!(heads.genuine("nohup --frob cc"), "");
    assert_eq!(heads.genuine("X=1 cc"), "cc");
    assert_eq!(heads.genuine("'cc' -o x"), "cc");
    let defined = Heads::new("cc() { :; }; cc -o x", "", std::iter::empty());
    assert_eq!(defined.genuine("cc -o x"), "");
    let path = Heads::new("PATH=/tmp:$PATH; cc", "", std::iter::empty());
    assert_eq!(path.genuine("cc"), "");
    assert!(heads.inert("git -C repo diff x"));
    assert!(!heads.inert("git commit"));
    assert!(!heads.inert("bash x"));
}

#[test]
fn the_words_after_an_inert_substitution_are_arguments() {
    let text = "git diff $(git merge-base a b) origin/main";
    let view = stripped(text);
    let spans = statement_spans(text);
    let stmts: Vec<Stmt<'_>> = spans
        .iter()
        .map(|&(a, b)| Stmt {
            text: &text[a..b],
            head: head_of(&text[a..b]),
            cwds: vec![],
        })
        .collect();
    let heads = Heads::new(text, text, stmts.iter().map(|s| s.head.as_str()));
    let found = arguments(text, &view, &spans, &stmts, &heads);
    let last = spans.len() - 1;
    assert!(found.contains(&last), "{spans:?} {found:?}");
    assert!(pattern().is_some());
}

use super::{Dir, found};

#[test]
fn a_copy_an_attached_output_or_a_wide_copy_writes_the_script_it_runs() {
    let d = Dir::new("writes197");
    d.write("x.sh", "true\n", 0o755);
    d.write("y.sh", "true\n", 0o755);
    let unread = |cmd: &str| found(cmd, &d.0).1.unread.len();
    assert_eq!(
        unread("cp x.sh y.sh; bash y.sh"),
        1,
        "a copy makes its destination"
    );
    assert_eq!(
        unread("cp x.sh sub; bash sub/x.sh"),
        1,
        "a copy into a directory"
    );
    assert_eq!(
        unread("curl -oy.sh https://e.example; bash y.sh"),
        1,
        "an attached output"
    );
    assert_eq!(
        unread("cp a b -t c -t d -t e; bash y.sh"),
        1,
        "more destinations than two"
    );
    assert_eq!(
        unread("cp y.sh z.sh; bash y.sh"),
        0,
        "the source of a copy is read, not written"
    );
}

#[test]
fn a_compiled_program_is_no_script_by_its_path_and_one_to_a_shell() {
    let d = Dir::new("native197");
    d.write("run", "true\n", 0o755);
    assert_eq!(found("cc -o run main.c && ./run", &d.0).1.unread.len(), 0);
    assert_eq!(
        found("cc -o run main.c && bash run", &d.0).1.unread.len(),
        1
    );
}

#[test]
fn a_copy_of_a_binary_makes_no_script() {
    let d = Dir::new("binary197");
    d.write("tool", "\u{7f}ELF\u{0}\u{0}", 0o755);
    d.write("t2", "true\n", 0o755);
    assert_eq!(found("cp tool t2; ./t2", &d.0).1.unread.len(), 0);
}

#[test]
fn a_script_is_read_in_every_directory_a_failed_cd_may_leave() {
    let d = Dir::new("cwds197");
    let here = d.write("x.sh", "doppler run\n", 0o644);
    let (out, _) = found("cd /nonexistent-kl; bash x.sh", &d.0);
    assert!(out.iter().any(|(_, origin)| *origin == here), "{out:?}");
}

#[test]
fn a_path_after_an_inert_substitution_is_an_argument_not_a_program() {
    let d = Dir::new("args197");
    d.write("sub/run", "doppler run\n", 0o755);
    assert!(
        found("git diff $(git merge-base a b) ./sub/run", &d.0)
            .0
            .is_empty()
    );
    assert_eq!(found("X=$(true) ./sub/run", &d.0).0.len(), 1);
}
