//! Make rules and package manifests, read for the lines a runner executes.
//! Expected answers are Python's `manifests.py`.

use super::super::make::{parse_make, rule_line};
use super::*;

#[test]
fn a_make_rule_line_is_read_as_the_python_pattern_reads_it() {
    assert_eq!(rule_line("all: a b"), Some(("all", " a b", None)));
    assert_eq!(rule_line("all:: a"), Some(("all", " a", None)));
    assert_eq!(
        rule_line("t: a ; echo hi"),
        Some(("t", " a ", Some(" echo hi")))
    );
    assert_eq!(rule_line("A := b"), None);
    assert_eq!(rule_line("A ?= b"), None);
    assert_eq!(rule_line("a ::= b"), None);
    assert_eq!(rule_line("a: b=c"), None);
    assert_eq!(rule_line("#x: y"), None);
    assert_eq!(rule_line(":x"), None);
}

#[test]
fn a_makefile_parses_to_rules_and_its_default_target() {
    let (rules, first) = parse_make(
        ".PHONY: all\nall: build\n\t@echo $$HOME\n\nbuild: ; infisical run -- x\nV = 1\n\tnot a recipe\n",
    );
    assert_eq!(first.as_deref(), Some("all"));
    assert_eq!(rules["all"].prereqs, ["build"]);
    assert_eq!(rules["all"].recipe, ["echo $HOME"]);
    assert_eq!(rules["build"].recipe, ["infisical run -- x"]);
}

// ── scripts_in, against real files ──────────────────────────────────────────

#[test]
fn a_package_script_and_a_make_target_are_read_out_of_their_manifests() {
    let d = Dir::new("manifests");
    let pkg = d.write(
        "package.json",
        r#"{"scripts": {"predeploy": "echo pre", "deploy": "op run -- x", "other": "op read y"}}"#,
        0o644,
    );
    let (out, _) = found("npm run deploy", &d.0);
    assert_eq!(
        out,
        [
            ("echo pre".to_owned(), format!("{pkg}#scripts.predeploy")),
            ("op run -- x".to_owned(), format!("{pkg}#scripts.deploy")),
        ]
    );
    assert_eq!(found("pnpm other", &d.0).0.len(), 1);
    assert!(found("npm install", &d.0).0.is_empty());
    let mk = d.write(
        "makefile",
        "all: a\n\techo all\na:\n\t@op read z\nb:\n\tdoppler run\n",
        0o644,
    );
    let (out, _) = found("make", &d.0);
    assert_eq!(
        out,
        [("echo all\nop read z".to_owned(), format!("{mk}#all,a"))]
    );
    let (out, _) = found("make b", &d.0);
    assert_eq!(out, [("doppler run".to_owned(), format!("{mk}#b"))]);
}
