//! A JSON document as Python's `json.loads` reads it, for the checks that judge
//! a file's content: keyless's `config.json` and a Claude Code settings file.
//!
//! `serde_json` cannot stand in, because the answers turn on three things it
//! does not report the way Python does: a key repeated in one object (Python
//! hands every pair to `object_pairs_hook`), `NaN` and `Infinity` (Python
//! accepts them and hands them to `parse_constant`), and the int/float split
//! (`1` and `1.0` are different types to `_same`). So the document is parsed
//! here, by Python's grammar: whitespace is ` \t\n\r`, a control character in a
//! string is an error, a leading BOM is an error, and nesting past
//! [`MAX_DEPTH`] is Python's `RecursionError`.
//!
//! debt: a lone UTF-16 surrogate escape (`"\ud800"`), which Python keeps in a
//!       `str`, becomes U+FFFD here, and an integer past 64 bits is held as
//!       its digits. Both still compare equal to themselves, so only a write
//!       turning one such spelling into another reads differently.
//!       Upgrade trigger: a parity case or a real config holding either.

/// What a repeated key does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dups {
    /// `object_pairs_hook` that raises: the document does not parse.
    Refuse,
    /// The plain `dict`: the last value wins, at the first key's place.
    LastWins,
    /// `object_pairs_hook=list`: every pair is kept.
    Keep,
}

/// How deep a document may nest before Python's parser runs out of stack.
pub const MAX_DEPTH: usize = 990;

/// One JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// An integer, as its canonical decimal digits.
    Int(String),
    Float(f64),
    Str(String),
    Array(Vec<Json>),
    /// Pairs in document order; under [`Dups::Keep`] a key may repeat.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// `doc.get(key)`: the value of the last pair with this key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(pairs) => pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// `json.dumps(value, sort_keys=True, separators=(",", ":"))`, as a key:
    /// equal exactly when Python's canonical dumps are equal.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(digits) => out.push_str(digits),
            Json::Float(f) => out.push_str(&format!("{f:?}")),
            Json::Str(s) => out.push_str(&serde_json::Value::String(s.clone()).to_string()),
            Json::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Json::Object(pairs) => {
                let mut sorted: Vec<&(String, Json)> = pairs.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::Value::String(k.clone()).to_string());
                    out.push(':');
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

mod parser;

pub use parser::parse;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#[path = "tests.rs"]
mod tests;
