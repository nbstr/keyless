//! The differential test: every row of `fixtures.json` was answered by the
//! Python pack's own `python.writes` and `ast.parse` (CPython 3.14), and this
//! port must give the same answer. Rows: every Python program the parity
//! corpora feed an interpreter, an adversarial set over every rule and table
//! entry, a syntax set of programs CPython accepts and rejects, and seeded
//! one-edit variants of the first two. The namer below is pure — no filesystem
//! — and the generator, `hooks/tests/export_python_reader.py`, runs the same one
//! in Python: `python3 -I hooks/tests/export_python_reader.py` rewrites every
//! answer from CPython and the pack, and re-reads the corpus programs.

use super::*;
use crate::hook::pyos::{normpath, strip};

const HOME: &str = "/Users/you";
const CWD: &str = "/work/proj";

/// The absolute path a string names, or `None` when it cannot resolve.
fn resolve(value: &str) -> Option<String> {
    let v = strip(value);
    if v.is_empty() {
        return Some(String::new());
    }
    let v = if v == "~" || v.starts_with("~/") {
        format!("{HOME}{}", &v[1..])
    } else if v.starts_with('~') || v.contains('$') {
        return None;
    } else {
        v.to_owned()
    };
    let v = if v.starts_with('/') {
        v
    } else {
        format!("{CWD}/{v}")
    };
    Some(normpath(&v))
}

/// Does a string denote `path`, a directory above it, or a file below it?
fn namer(path: &str) -> impl Fn(&str) -> bool + '_ {
    move |value| {
        let v = strip(value);
        if v.is_empty() {
            return false;
        }
        match resolve(v) {
            None => v.starts_with(['~', '$', '/']) || v.contains('/'),
            Some(found) => {
                found == path
                    || path.starts_with(&format!("{}/", found.trim_end_matches('/')))
                    || found.starts_with(&format!("{path}/"))
            }
        }
    }
}

/// Programs CPython parses that this port declines to read, each for a reason
/// in the module doc: it answers "does not parse", so they WRITE, where Python
/// may say they do not. Every one is the fail-closed side; nothing else in the
/// fixture differs.
const DECLINED: [&str; 7] = [
    "f\"\\N{BULLET}{x}\"",
    "'\\ud800'",
    "from __future__ import barry_as_FLUFL",
    "x = 1\nfrom __future__ import barry_as_FLUFL",
    "x = ｏｐｅｎ",
    "ｏｐｅｎ('x', 'w')",
    "café = 1",
];

fn rows() -> Vec<serde_json::Value> {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("fixtures.json")).unwrap();
    assert_eq!(
        fixture["regenerate"], "python3 -I hooks/tests/export_python_reader.py",
        "the fixture names the command that regenerates it"
    );
    fixture["rows"].as_array().unwrap().clone()
}

#[test]
fn every_fixture_row_parses_as_cpython_does() {
    let mut wrong = Vec::new();
    let rows = rows();
    for row in &rows {
        let program = row["program"].as_str().unwrap();
        let expected = row["parses"].as_bool().unwrap() && !DECLINED.contains(&program);
        if parser::parse(program).is_ok() != expected {
            wrong.push(format!("parses={expected}: {program:?}"));
        }
    }
    assert!(rows.len() > 4500, "the fixture lost rows: {}", rows.len());
    for declined in DECLINED {
        assert!(
            rows.iter()
                .any(|r| r["program"] == declined && r["parses"] == true),
            "{declined:?}"
        );
    }
    assert!(
        wrong.is_empty(),
        "{} of {} rows:\n{}",
        wrong.len(),
        rows.len(),
        wrong.join("\n")
    );
}

#[test]
fn every_fixture_row_writes_as_the_python_pack_answers() {
    let mut wrong = Vec::new();
    let mut checked = 0;
    for row in rows() {
        let program = row["program"].as_str().unwrap();
        for check in row["checks"].as_array().unwrap() {
            let path = check[0].as_str().unwrap();
            let expected = check[1].as_bool().unwrap() || DECLINED.contains(&program);
            checked += 1;
            if writes(program, &namer(path)) != expected {
                wrong.push(format!("writes={expected} for {path}: {program:?}"));
            }
        }
    }
    assert!(checked > 15000, "the fixture lost checks: {checked}");
    assert!(
        wrong.is_empty(),
        "{} of {checked} checks:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_test_namer_is_the_generators() {
    let n = namer("/Users/you/.claude/settings.json");
    assert!(n("~/.claude/settings.json"));
    assert!(n("~/.claude"), "a directory above");
    assert!(n("/Users/you/.claude/settings.json/x"), "a file below");
    assert!(n("$HOME/x"), "unresolvable and path-shaped");
    assert!(n("$HOME"), "unresolvable, and starts with `$`");
    assert!(!n("a$b"), "unresolvable, not path-shaped");
    assert!(!n("  "));
    assert!(!n("/tmp/x"));
    assert!(n("~user/x"));
    assert!(
        namer("/work/proj/out.txt")("out.txt"),
        "relative to the cwd"
    );
}

#[test]
fn a_program_that_does_not_parse_writes() {
    assert!(writes("print 'x'", &|_| false));
    assert!(writes("x = (", &|_| false));
    assert!(!writes("print('x')", &|_| false));
}

#[test]
fn an_ambiguity_writes_whatever_the_namer_says() {
    assert!(writes("import subprocess\nsubprocess.run(x)", &|_| false));
    // Imported and never touched: no ambiguity.
    assert!(!writes("import subprocess", &|_| false));
    assert!(writes("eval('1')", &|_| false));
    assert!(writes("from os import *", &|_| false));
}
