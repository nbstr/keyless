//! The Rust wrapper table against `tests/hook_grammar/wrappers.json`, Python's
//! `wrappers.GRAMMAR` as `export_grammar.py` wrote it.

use std::collections::BTreeMap;

use keyless::hook::shell::wrappers::{GRAMMAR, Grammar, Kind};
use serde_json::Value;

/// `{option: kind}` of the Rust row, every option it names, in Python's words.
fn short_kinds(g: &Grammar) -> BTreeMap<String, String> {
    let s = &g.short;
    [s.flags, s.values, s.optional, s.strings, s.ambiguous]
        .concat()
        .chars()
        .map(|c| (c.to_string(), g.short_kind(c).python().to_owned()))
        .collect()
}

fn long_kinds(g: &Grammar) -> BTreeMap<String, String> {
    let l = &g.long;
    [l.flags, l.values, l.optional, l.strings]
        .concat()
        .into_iter()
        .map(|name| (name.to_owned(), g.long_kind(name).python().to_owned()))
        .collect()
}

fn kinds_of(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .expect("GRAMMAR CORPUS CORRUPT: an option table is not an object")
        .iter()
        .map(|(k, kind)| {
            let kind = kind.as_str().expect("a kind is a string").to_owned();
            (k.clone(), kind)
        })
        .collect()
}

/// Every difference between the two tables, one line each.
pub fn compare(python: &Value) -> Vec<String> {
    let rows = python
        .as_object()
        .expect("GRAMMAR CORPUS CORRUPT: wrappers.json is not an object");
    let mut out = Vec::new();
    let rust_names: Vec<&str> = GRAMMAR.iter().map(|g| g.wrapper).collect();
    for name in rows.keys() {
        if !rust_names.contains(&name.as_str()) {
            out.push(format!("{name}: in Python, not in Rust"));
        }
    }
    for g in GRAMMAR {
        let Some(row) = rows.get(g.wrapper) else {
            out.push(format!("{}: in Rust, not in Python", g.wrapper));
            continue;
        };
        let mut field = |what: &str, rust: Value| {
            if row[what] != rust {
                out.push(format!(
                    "{}.{what}: Python {} Rust {rust}",
                    g.wrapper, row[what]
                ));
            }
        };
        field("positionals", Value::from(g.positionals));
        field("shape", g.shape.map_or(Value::Null, Value::from));
        field("strings_after", Value::from(g.strings_after));
        field("drops_positional", Value::from(g.drops_positional));
        field("numeric_option", Value::from(g.numeric_option));
        field("args_are_string", Value::from(g.args_are_string));
        if kinds_of(&row["short"]) != short_kinds(g) {
            out.push(format!(
                "{}.short: Python {:?} Rust {:?}",
                g.wrapper,
                kinds_of(&row["short"]),
                short_kinds(g)
            ));
        }
        if kinds_of(&row["long"]) != long_kinds(g) {
            out.push(format!(
                "{}.long: Python {:?} Rust {:?}",
                g.wrapper,
                kinds_of(&row["long"]),
                long_kinds(g)
            ));
        }
    }
    // An option the table does not name must read as unknown, as Python's
    // `dict.get(…, UNKNOWN)` answers.
    if let Some(g) = GRAMMAR.first()
        && (g.short_kind('\u{1F600}') != Kind::Unknown || g.long_kind("") != Kind::Unknown)
    {
        out.push("an option no row names is not read as unknown".to_owned());
    }
    out
}
