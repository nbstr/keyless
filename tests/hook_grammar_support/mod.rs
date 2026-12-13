//! Loading the grammar corpora and comparing every call in them.

pub mod differences;
pub mod dispatch;
pub mod units;
pub mod wrappers;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use serde_json::Value;

use dispatch::Defaults;

pub fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("hook_grammar")
}

pub fn read(name: &str) -> String {
    let path = corpus_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "GRAMMAR CORPUS MISSING: {}: {e}; run python3 hooks/tests/export_grammar.py",
            path.display()
        )
    })
}

fn set(v: &Value, what: &str) -> HashSet<String> {
    v.get("set")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("GRAMMAR CORPUS CORRUPT: {what} is not a set"))
        .iter()
        .map(|x| x.as_str().expect("a set entry is a string").to_owned())
        .collect()
}

pub fn defaults() -> Defaults {
    let lists: Value = serde_json::from_str(&read("lists.json")).expect("lists.json parses");
    let cfg = lists["lists"]["cfg"].clone();
    let list = |k: &str| -> HashSet<String> {
        cfg[k]
            .as_array()
            .unwrap_or_else(|| panic!("GRAMMAR CORPUS CORRUPT: cfg.{k}"))
            .iter()
            .map(|x| x.as_str().expect("a string").to_owned())
            .collect()
    };
    Defaults {
        interpreters: set(&lists["interpreters"], "interpreters"),
        pattern_tools: list("pattern_tools"),
        pattern_subcommands: list("pattern_subcommands"),
    }
}

/// One call that did not agree.
pub struct Disagreement {
    pub function: String,
    pub text: Option<String>,
    pub rest: Value,
    pub python: Value,
    pub rust: Result<Value, String>,
}

/// What a pass over one corpus found.
#[derive(Default)]
pub struct Report {
    pub calls: BTreeMap<String, usize>,
    pub texts: usize,
    pub disagreements: Vec<Disagreement>,
}

impl Report {
    pub fn total(&self) -> usize {
        self.calls.values().sum()
    }

    /// The counts per function, and the first disagreements in full.
    pub fn render(&self, source: &str) -> String {
        let mut out = format!(
            "{source}: {} calls over {} texts, {} disagree\n",
            self.total(),
            self.texts,
            self.disagreements.len()
        );
        for (f, n) in &self.calls {
            out.push_str(&format!("  {f:<26} {n:>7}\n"));
        }
        for d in self.disagreements.iter().take(12) {
            out.push_str(&format!(
                "\nDISAGREE {}\n  text:   {:?}\n  args:   {}\n  python: {}\n  rust:   {:?}\n",
                d.function, d.text, d.rest, d.python, d.rust
            ));
        }
        out
    }
}

/// Run every call in a grouped corpus file through the Rust grammar.
pub fn compare(file: &str, defaults: &Defaults) -> Report {
    let mut report = Report::default();
    for (n, line) in read(file).lines().enumerate() {
        let entry: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("GRAMMAR CORPUS CORRUPT: {file}:{}: {e}", n + 1));
        let text = entry["text"].as_str();
        report.texts += 1;
        let calls = entry["calls"]
            .as_array()
            .unwrap_or_else(|| panic!("GRAMMAR CORPUS CORRUPT: {file}:{} has no calls", n + 1));
        for call in calls {
            let function = call[0].as_str().expect("a function name").to_owned();
            let rest = call[1].as_array().expect("an argument list").clone();
            let python = call[2].clone();
            let rust = dispatch::call(&function, text, &rest, defaults);
            *report.calls.entry(function.clone()).or_default() += 1;
            if rust.as_ref() != Ok(&python) {
                report.disagreements.push(Disagreement {
                    function,
                    text: text.map(str::to_owned),
                    rest: Value::from(rest),
                    python,
                    rust,
                });
            }
        }
    }
    report
}
