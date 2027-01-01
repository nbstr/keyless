//! Whether a statement writes the path it names, operator by operator.

use super::{Statement, is_reader, redirect_targets, statements_of, views};
use crate::hook::pyos::Host;

const F: &str = "/p/f.json";

fn host() -> Host {
    Host {
        home_var: Some("/h".into()),
        cwd: Some("/p".into()),
    }
}

/// Does the (only) statement of `cmd` write `f.json` in `/p`?
fn writes(cmd: &str) -> bool {
    let stmts = statements_of(cmd, cmd);
    let interpreters = ["bash", "sh", "python3", "perl", "node", "ruby"];
    let host = host();
    let protected = |p: &str| p == F;
    stmts.iter().any(|stmt| {
        stmt.operands(&interpreters).iter().any(|(cand, start)| {
            let path = crate::hook::secretpaths::resolve(cand, "/p", &host).unwrap();
            path.as_deref() == Some(F)
                && stmt
                    .writes(cand, *start, path.as_deref(), "/p", &protected, &host)
                    .unwrap()
        })
    })
}

#[test]
fn a_redirect_writes_whatever_the_program() {
    for cmd in [
        "echo x > f.json",
        "cat a >> f.json",
        "cat a &>f.json",
        "cat a 2>f.json",
        "cat a >|f.json",
    ] {
        assert!(writes(cmd), "{cmd}");
    }
    assert!(!writes("cat < f.json"));
    assert_eq!(redirect_targets("a >x 2> 'y' >>z"), vec!["x", "y", "z"]);
}

#[test]
fn a_redirect_onto_a_substitution_writes_every_file_named() {
    let stmt = Statement::new("echo x > $(echo f.json)", "echo", None);
    assert!(stmt.computed);
    assert!(writes("echo x > \"$(echo f.json)\""));
}

#[test]
fn readers_read() {
    for cmd in [
        "cat f.json",
        "jq . f.json",
        "grep x f.json",
        "git diff f.json",
        "git show HEAD:f.json",
        "find . -name f.json",
        "wc -l f.json",
    ] {
        assert!(!writes(cmd), "{cmd}");
    }
    assert!(is_reader("find", "find . -name x"));
    assert!(!is_reader("find", "find . -delete"));
    assert!(!is_reader("find", "find . -exec rm {} ;"));
    assert!(!is_reader("git", "git checkout f"));
    assert!(writes("git checkout -- f.json"));
    assert!(writes("rm f.json"), "a program nobody has read writes");
}

#[test]
fn a_copier_writes_its_destination_and_reads_its_sources() {
    assert!(!writes("cp f.json /tmp/x"));
    assert!(writes("cp /tmp/x f.json"));
    assert!(writes("cp f.json /tmp/a f.json"));
    assert!(
        writes("cp -t /tmp f.json"),
        "a target directory moves the destination"
    );
    assert!(writes("rsync --remove-source-files f.json /tmp/"));
    assert!(writes("cp f.json --exclude x"), "a flag after the source");
    assert!(writes("cp f.json"), "one positional");
    assert!(!writes("install -m 600 f.json /tmp/x"));
}

#[test]
fn dd_writes_of_and_reads_if() {
    assert!(!writes("dd if=f.json of=/tmp/x"));
    assert!(writes("dd if=/tmp/x of=f.json"));
}

#[test]
fn sed_writes_in_place_through_its_script_or_from_a_file() {
    assert!(!writes("sed -n p f.json"));
    assert!(!writes("sed 's/a/b/' f.json"));
    assert!(writes("sed -i 's/a/b/' f.json"));
    assert!(writes("sed -i.bak 's/a/b/' f.json"));
    assert!(writes("sed --in-place 's/a/b/' f.json"));
    assert!(writes("sed -f s.sed f.json"));
    assert!(writes("sed -n 'w /p/f.json' /tmp/x"));
    assert!(writes("sed -e 'w f.json' /tmp/x"));
}

#[test]
fn awk_writes_in_place_from_a_file_or_through_its_program() {
    assert!(!writes("awk '{print $1}' f.json"));
    assert!(writes("awk -i inplace '{print}' f.json"));
    assert!(writes("awk '{print > FILENAME}' f.json"));
    assert!(writes("awk '{system(\"x\")}' f.json"));
    assert!(writes("gawk -f p.awk f.json"));
}

#[test]
fn output_operands_are_written() {
    assert!(!writes("sort f.json"));
    assert!(writes("sort -o f.json f.json"));
    assert!(writes("sort --output=f.json x"));
    assert!(
        writes("sort f.json -o"),
        "an output flag with nothing after it"
    );
    assert!(!writes("python3 -m json.tool f.json"));
    assert!(writes("python3 -m json.tool /tmp/x f.json"));
    assert!(
        writes("python3 -m json.tool f.json f.json"),
        "its own output file"
    );
    assert!(writes("python3 -m json.tool f.json /tmp/x /tmp/y"));
    assert!(!writes("plutil -p f.json"));
    assert!(!writes("plutil -lint -s f.json"));
    assert!(writes("plutil -convert json f.json"));
    assert!(writes("plutil -p -o x f.json"));
}

#[test]
fn an_interpreter_writes_only_when_its_program_does() {
    assert!(!writes("perl -ne 'print' f.json"));
    assert!(writes("perl -e 'unlink $ARGV[0]' f.json"));
    assert!(writes("ruby -i -pe 'x' f.json"));
    assert!(writes("python3 x.py f.json"), "a script nobody has read");
    assert!(
        !writes("echo 'print 1' | perl - f.json"),
        "a program an echo feeds"
    );
    assert!(
        writes("cat p.pl | perl - f.json"),
        "a program piped from a file"
    );
}

#[test]
fn views_resolve_assignments_and_flatten_substitutions() {
    let base = "F=f.json; echo x > $F";
    let v = views(base, base, &["bash"]);
    assert!(
        v.iter().any(|(t, _)| t.contains("echo x > f.json")),
        "{v:?}"
    );
    let sub = "cat $(echo f.json)";
    let v = views(sub, sub, &["bash"]);
    assert!(v.iter().any(|(t, _)| t == "cat   echo f.json "), "{v:?}");
}
