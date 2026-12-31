//! The Rust shell grammar (`src/hook/shell/`) against the Python one, call for
//! call.
//!
//! The parity harness compares whole verdicts, so it never reaches a grammar
//! function no ported check calls yet, and two wrong answers can cancel inside
//! one check. This harness compares the functions themselves, on every input
//! `hooks/tests/export_grammar.py` recorded with Python's answer:
//!
//! - `battery.jsonl`: every distinct call the Python battery and the generated
//!   parity corpus make into the grammar, traced while they run;
//! - `generated.jsonl`: seeded grammar edge cases, each through every function;
//! - `lookarounds.jsonl`: the five lookaround regexes the port rewrote, as
//!   Python's `re` runs them;
//! - `chars.json`: the code points Python's `isspace` and `re`'s `\d` accept.
//!
//! Python's offsets are code points and the port's are bytes, and a Python view
//! blanks a character with one space where the port blanks it with one per
//! byte; `hook_grammar_support::units` bridges exactly those two and nothing
//! else. Every other difference fails, with the first ones printed in full.
//!
//! A difference Python and the port are allowed while a fix is ported is listed
//! in `differences.json` against its issue, and the list is enforced both ways:
//! an unlisted disagreement fails, and so does a listed call that agrees (see
//! `hook_grammar_support::differences`).
//!
//! A corpus that shrank fails too: each source must hold at least the floor
//! below, and every ported function must be called, because a pass over a
//! corpus that lost its calls reads exactly like agreement.

#[path = "hook_grammar_support/mod.rs"]
mod support;

use std::collections::BTreeSet;

use support::differences;

use keyless::hook::shell::lookarounds::{
    has_bail_keyword, has_unescaped_dquote, heredoc_opens, keyword_cuts, name_occurrences,
    var_ref_spans,
};
use keyless::hook::shell::patterns::{SPACE, py_isdigit};
use keyless::hook::shell::text::py_space;
use serde_json::{Value, json};
use support::units::{byte_of, char_of};

/// Every function the port answers for, by the corpus's name.
const FUNCTIONS: &[&str] = &[
    "strip_quoted",
    "heredocs",
    "strip_heredocs",
    "stripped",
    "separator_positions",
    "statement_spans",
    "statements",
    "words",
    "unquote",
    "tokens",
    "assignment_split",
    "is_wrapper",
    "walk_head",
    "head_of",
    "head_or_wrapper",
    "candidate_operands",
    "file_operands",
    "file_operands_spanned",
    "flatten_substitutions",
    "substitution_payloads",
    "arithmetic_end",
    "substitution_spans",
    "interpreter_payloads",
    "first_positional",
    "positional_span",
    "delegated_head",
    "delegated_heads",
    "head_readings",
    "option_values",
    "wrapper_command_strings",
    "rest_after_head",
    "expand_local_assignments",
    "expansion",
    "runs_local_shell_code",
    "shell_globs",
    "keeps_glob",
    "local_shell_payloads",
    "is_foreign",
    "runs_inline_code",
    "executed_view",
    "fed_bodies",
    "command_texts",
    "literal_bindings",
    "only_reads_elsewhere",
    "resolve",
    "pattern_token_start",
    "received",
    "is_unmistakable_regex",
];

fn agree(file: &str, floor: usize, every_function: bool) {
    let defaults = support::defaults();
    let report = support::compare(file, &defaults);
    let rendered = report.render(file);
    println!("{rendered}");
    if let Some(dir) = std::env::var_os("KEYLESS_GRAMMAR_DIFFERENCES_OUT") {
        let entries: Vec<_> = report
            .disagreements
            .iter()
            .map(|d| differences::entry(file, d))
            .collect();
        let out = std::path::Path::new(&dir).join(format!("{file}.json"));
        std::fs::write(&out, serde_json::to_string_pretty(&entries).unwrap()).unwrap();
        println!("wrote {} disagreements to {}", entries.len(), out.display());
        return;
    }
    let listed = differences::listed(file);
    let found: BTreeSet<String> = report
        .disagreements
        .iter()
        .map(|d| differences::key(file, &d.function, d.text.as_deref(), &d.rest))
        .collect();
    let unlisted: Vec<&String> = found.difference(&listed).collect();
    let healed: Vec<&String> = listed.difference(&found).collect();
    println!(
        "{file}: {} disagreements, all listed against {}",
        found.len(),
        differences::ISSUE
    );
    assert!(
        unlisted.is_empty(),
        "the Rust grammar disagrees with Python on {} calls in {file} that \
         tests/hook_grammar/differences.json does not list\n{rendered}",
        unlisted.len()
    );
    assert!(
        healed.is_empty(),
        "{} calls tests/hook_grammar/differences.json lists for {file} no longer disagree, \
         or are no longer in the corpus; remove them:\n{}",
        healed.len(),
        healed
            .iter()
            .take(12)
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        report.total() >= floor,
        "{file} holds {} calls, under its floor of {floor}: a corpus that lost its calls \
         reads exactly like agreement",
        report.total()
    );
    let missing: Vec<&&str> = FUNCTIONS
        .iter()
        .filter(|f| !report.calls.contains_key(**f))
        .collect();
    if every_function {
        assert!(missing.is_empty(), "{file} never calls {missing:?}");
    }
    let unknown: Vec<&String> = report
        .calls
        .keys()
        .filter(|f| !FUNCTIONS.contains(&f.as_str()))
        .collect();
    assert!(
        unknown.is_empty(),
        "{file} calls functions with no port: {unknown:?}"
    );
}

#[test]
fn every_call_the_battery_makes_agrees_with_python() {
    // `_arithmetic_end` is not traced (it is called once per character of every
    // view), so the battery is not required to call every function.
    agree("battery.jsonl", 40_000, false);
}

#[test]
fn every_generated_grammar_case_agrees_with_python() {
    agree("generated.jsonl", 60_000, true);
}

fn str_arg(v: &Value, i: usize) -> &str {
    v["args"][i].as_str().expect("a string argument")
}

fn chars_out(text: &str, bytes: Vec<usize>) -> Value {
    Value::from(
        bytes
            .into_iter()
            .map(|b| char_of(text, b).expect("a boundary"))
            .collect::<Vec<_>>(),
    )
}

/// Each rewritten lookaround, against Python's `re`, on every input it sees in
/// the two corpora and on strings drawn from its own alphabet.
#[test]
fn every_rewritten_lookaround_agrees_with_pythons_re() {
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    let mut bad = Vec::new();
    for line in support::read("lookarounds.jsonl").lines() {
        let v: Value = serde_json::from_str(line).expect("a lookaround line parses");
        let probe = v["fn"].as_str().expect("a probe name");
        let text = str_arg(&v, 0);
        let rust = match probe {
            "keyword_cut" => chars_out(text, keyword_cuts(text)),
            "keyword_bail" => json!(has_bail_keyword(text)),
            "name_occurrences" => chars_out(text, name_occurrences(text, str_arg(&v, 1))),
            "var_refs" => Value::from(
                var_ref_spans(text)
                    .into_iter()
                    .map(|(a, b, name)| {
                        json!([char_of(text, a).unwrap(), char_of(text, b).unwrap(), name])
                    })
                    .collect::<Vec<_>>(),
            ),
            "unescaped_dquote" => json!(has_unescaped_dquote(text)),
            "heredoc_open" => Value::from(
                heredoc_opens(text)
                    .into_iter()
                    .map(|m| {
                        json!([
                            char_of(text, m.start).unwrap(),
                            char_of(text, m.end).unwrap(),
                            m.quote.map(String::from).unwrap_or_default(),
                            m.tag
                        ])
                    })
                    .collect::<Vec<_>>(),
            ),
            other => panic!("GRAMMAR CORPUS CORRUPT: no probe {other}"),
        };
        *seen.entry(probe.to_owned()).or_default() += 1;
        if rust != v["out"] {
            bad.push(format!(
                "{probe} {:?}: python {} rust {rust}",
                v["args"], v["out"]
            ));
        }
    }
    println!("lookarounds: {seen:?}");
    assert!(
        bad.is_empty(),
        "{} disagree:\n{}",
        bad.len(),
        bad[..bad.len().min(12)].join("\n")
    );
    for probe in [
        "keyword_cut",
        "keyword_bail",
        "name_occurrences",
        "var_refs",
        "unescaped_dquote",
        "heredoc_open",
    ] {
        let n = seen.get(probe).copied().unwrap_or(0);
        assert!(n >= 3_000, "{probe} was run on {n} inputs, under 3000");
    }
}

/// `py_space` and the `[\s\x1C-\x1F]` class are Python's `isspace` exactly,
/// `py_isdigit` is Python's `isdigit`, `regex`'s `\d` is Python's `\d`, and every
/// `\d` character is `char::is_numeric`, over every code point.
#[test]
fn whitespace_and_digits_are_pythons_over_every_code_point() {
    let v: Value = serde_json::from_str(&support::read("chars.json")).expect("chars.json parses");
    let of = |k: &str| -> BTreeSet<u32> {
        v[k].as_array()
            .expect("a list")
            .iter()
            .map(|x| x.as_u64().expect("a code point") as u32)
            .collect()
    };
    let python_space = of("isspace");
    let python_digit = of("re_digit");
    let python_isdigit = of("isdigit");
    let space_re = regex::Regex::new(&format!("^[{SPACE}]$")).unwrap();
    let digit_re = regex::Regex::new(r"^\d$").unwrap();
    let mut buf = [0u8; 4];
    for cp in 0..=0x10_FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        let s = c.encode_utf8(&mut buf);
        assert_eq!(
            py_space(c),
            python_space.contains(&cp),
            "py_space U+{cp:04X}"
        );
        assert_eq!(
            space_re.is_match(s),
            python_space.contains(&cp),
            "SPACE U+{cp:04X}"
        );
        assert_eq!(
            digit_re.is_match(s),
            python_digit.contains(&cp),
            "\\d U+{cp:04X}"
        );
        assert_eq!(
            py_isdigit(c),
            python_isdigit.contains(&cp),
            "isdigit U+{cp:04X}"
        );
        // `is_wrapper_arg` skips its pattern unless the first character is
        // numeric, which is exact only if every `\d` character is.
        if python_digit.contains(&cp) {
            assert!(c.is_numeric(), "\\d U+{cp:04X} is not char::is_numeric");
        }
    }
    assert!(python_space.contains(&0x1c) && python_digit.len() > 600);
    assert!(python_isdigit.len() > python_digit.len());
}

/// The wrapper grammar the head walk reads is Python's `wrappers.GRAMMAR`, row
/// for row and field for field: a row the harness never exercised still
/// cannot drift.
#[test]
fn the_wrapper_grammar_is_pythons_row_for_row() {
    let python: Value =
        serde_json::from_str(&support::read("wrappers.json")).expect("wrappers.json parses");
    let mismatches = support::wrappers::compare(&python);
    assert!(
        mismatches.is_empty(),
        "the Rust wrapper table differs from Python's:\n{}",
        mismatches.join("\n")
    );
}

/// The two unit conversions are each other's inverse on every boundary, so the
/// bridge cannot itself turn a disagreement into an agreement.
#[test]
fn the_unit_bridge_round_trips() {
    for s in ["", "abc", "é.env", "日本 x", "a\u{1c}b", "\u{10348}z"] {
        for (k, (b, _)) in s.char_indices().enumerate() {
            assert_eq!(byte_of(s, k as i64), Some(b));
            assert_eq!(char_of(s, b), Some(k as i64));
        }
        let n = s.chars().count() as i64;
        assert_eq!(byte_of(s, n), Some(s.len()));
        assert_eq!(char_of(s, s.len()), Some(n));
    }
    assert_eq!(
        char_of("é", 1),
        None,
        "an offset inside a character is never rounded"
    );
    assert_eq!(
        support::units::py_view("é;x", "  ;x"),
        Some(" ;x".to_owned())
    );
    assert_eq!(support::units::py_view("é;x", "  ;y"), None);
}
