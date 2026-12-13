//! The differential harness for the ported path modules: every call the
//! parity corpora make, and generated calls, answered by both languages.

#![allow(dead_code)]

pub mod generate;
pub mod python;
pub mod recorded;
pub mod replay;

use std::collections::BTreeMap;

use serde_json::Value;

/// One call both languages answered differently.
#[derive(Debug, Clone)]
pub struct Disagreement {
    pub where_: String,
    pub function: String,
    pub args: Value,
    pub python: Value,
    pub rust: Value,
}

/// What a run compared.
#[derive(Debug, Default)]
pub struct Tally {
    pub per_function: BTreeMap<String, usize>,
    pub disagreements: Vec<Disagreement>,
    /// Calls the recorder could not write as JSON (a path that is not UTF-8).
    pub unrepresentable: usize,
}

impl Tally {
    pub fn total(&self) -> usize {
        self.per_function.values().sum()
    }

    /// Compare one call. `python` is `{"result": …}` or `{"raised": …}`.
    pub fn compare(
        &mut self,
        where_: &str,
        function: &str,
        args: &Value,
        python: &Value,
        rust: Option<Value>,
    ) {
        *self.per_function.entry(function.to_owned()).or_default() += 1;
        let rust = rust.unwrap_or_else(|| Value::String(format!("no port of `{function}`")));
        if &rust != python {
            self.disagreements.push(Disagreement {
                where_: where_.to_owned(),
                function: function.to_owned(),
                args: args.clone(),
                python: python.clone(),
                rust,
            });
        }
    }

    pub fn report(&self) -> String {
        let mut out = String::new();
        for (name, count) in &self.per_function {
            out.push_str(&format!("  {name:<34} {count}\n"));
        }
        out.push_str(&format!(
            "  {:<34} {}\n  disagreements: {}\n",
            "TOTAL",
            self.total(),
            self.disagreements.len()
        ));
        for d in self.disagreements.iter().take(25) {
            out.push_str(&format!(
                "  DIFF {} {}({})\n    python: {}\n    rust:   {}\n",
                d.where_, d.function, d.args, d.python, d.rust
            ));
        }
        out
    }
}
