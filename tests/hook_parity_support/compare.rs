//! What "the same" means between two engines' observations of one case.
//!
//! Four facets, each compared on its own so a listed difference can excuse one
//! without excusing the others:
//!
//! - `exit`: the exit status class the host reads.
//! - `stdout`: parsed as JSON, every string byte-equal. Whitespace between
//!   tokens is not compared, because Python separates tokens with spaces and
//!   `serde_json` does not. Output that is not JSON is compared byte for byte.
//! - `rows`: the decision-log rows the call appended, less their timestamp.
//! - `views`: the name and bytes of every names-only view the call wrote.

use super::engine::{Observation, Stdout};

/// One of the four things compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Facet {
    Exit,
    Stdout,
    Rows,
    Views,
}

impl Facet {
    pub const ALL: [Facet; 4] = [Facet::Exit, Facet::Stdout, Facet::Rows, Facet::Views];

    pub fn name(self) -> &'static str {
        match self {
            Facet::Exit => "exit",
            Facet::Stdout => "stdout",
            Facet::Rows => "rows",
            Facet::Views => "views",
        }
    }

    pub fn parse(text: &str) -> Option<Facet> {
        Facet::ALL.into_iter().find(|f| f.name() == text)
    }
}

/// One facet on which two observations disagree.
#[derive(Debug, Clone)]
pub struct Mismatch {
    pub facet: Facet,
    pub left: String,
    pub right: String,
}

fn stdout_text(s: &Stdout) -> String {
    match s {
        Stdout::Empty => "<empty>".into(),
        Stdout::Json(v) => v.to_string(),
        Stdout::Raw(r) => format!("<not json> {r}"),
    }
}

fn clip(text: String) -> String {
    const MAX: usize = 600;
    if text.len() <= MAX {
        return text;
    }
    let mut end = MAX;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… ({} bytes)", &text[..end], text.len())
}

/// Every facet on which `left` and `right` disagree.
pub fn compare(left: &Observation, right: &Observation) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if left.exit != right.exit {
        out.push(Mismatch {
            facet: Facet::Exit,
            left: format!("{:?}", left.exit),
            right: format!("{:?}", right.exit),
        });
    }
    // `serde_json::Value` equality is structural: object keys as a map, strings
    // by their bytes, and no notion of the whitespace that separated tokens.
    if left.stdout != right.stdout {
        out.push(Mismatch {
            facet: Facet::Stdout,
            left: clip(stdout_text(&left.stdout)),
            right: clip(stdout_text(&right.stdout)),
        });
    }
    if left.rows != right.rows {
        out.push(Mismatch {
            facet: Facet::Rows,
            left: clip(serde_json::Value::Array(left.rows.clone()).to_string()),
            right: clip(serde_json::Value::Array(right.rows.clone()).to_string()),
        });
    }
    if left.views != right.views {
        let show = |o: &Observation| {
            o.views
                .iter()
                .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v)))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        out.push(Mismatch {
            facet: Facet::Views,
            left: clip(show(left)),
            right: clip(show(right)),
        });
    }
    out
}
