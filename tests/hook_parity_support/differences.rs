//! `tests/hook_parity/differences.toml`: the differences the harness allows,
//! each with the cases it covers and why.
//!
//! ```toml
//! [[difference]]
//! facets = ["stdout"]
//! cases = ["battery/test_contract.run#0123456789ab"]
//! why = "…"
//! ```
//!
//! An entry is exercised case by case: every case it lists must really differ
//! on one of its facets. A listed case that agrees fails the harness, and so
//! does a listed case the corpus does not hold, so the list cannot outlive what
//! it excuses.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use super::compare::{Facet, Mismatch};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    difference: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    facets: Vec<String>,
    cases: Vec<String>,
    why: String,
}

/// One allowed difference.
#[derive(Debug, Clone)]
pub struct Entry {
    pub index: usize,
    pub facets: BTreeSet<Facet>,
    pub cases: BTreeSet<String>,
    pub why: String,
}

/// Parse the list. Panics, by entry, on anything malformed.
pub fn parse(text: &str, origin: &str) -> Vec<Entry> {
    let file: File = toml::from_str(text)
        .unwrap_or_else(|error| panic!("PARITY DIFFERENCES MALFORMED: {origin}: {error}"));
    file.difference
        .into_iter()
        .enumerate()
        .map(|(index, raw)| {
            let n = index + 1;
            assert!(
                raw.why.trim().len() >= 20,
                "PARITY DIFFERENCES MALFORMED: {origin} entry {n} has no real justification"
            );
            assert!(
                !raw.cases.is_empty(),
                "PARITY DIFFERENCES MALFORMED: {origin} entry {n} lists no case"
            );
            let facets: BTreeSet<Facet> = raw
                .facets
                .iter()
                .map(|f| {
                    Facet::parse(f).unwrap_or_else(|| {
                        panic!("PARITY DIFFERENCES MALFORMED: {origin} entry {n}: no facet {f:?}")
                    })
                })
                .collect();
            assert!(
                !facets.is_empty(),
                "PARITY DIFFERENCES MALFORMED: {origin} entry {n} names no facet"
            );
            Entry {
                index: n,
                facets,
                cases: raw.cases.into_iter().collect(),
                why: raw.why,
            }
        })
        .collect()
}

pub fn load(path: &Path) -> Vec<Entry> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("PARITY DIFFERENCES MISSING: {} ({error})", path.display()));
    parse(&text, &path.display().to_string())
}

/// What a full pass found once the list is applied.
#[derive(Debug, Default)]
pub struct Verdict {
    /// Differences no entry excuses: (case, mismatch).
    pub unlisted: Vec<(String, Mismatch)>,
    /// Entries naming a case that agrees on every facet they list.
    pub unexercised: Vec<(usize, String)>,
    /// Entries naming a case the corpus does not hold.
    pub unknown: Vec<(usize, String)>,
    /// Differences an entry excused.
    pub excused: usize,
}

impl Verdict {
    pub fn is_clean(&self) -> bool {
        self.unlisted.is_empty() && self.unexercised.is_empty() && self.unknown.is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for (case, m) in &self.unlisted {
            out.push_str(&format!(
                "UNLISTED DIFFERENCE  {case}  [{}]\n    left:  {}\n    right: {}\n",
                m.facet.name(),
                m.left,
                m.right
            ));
        }
        for (n, case) in &self.unexercised {
            out.push_str(&format!(
                "UNEXERCISED ENTRY    differences.toml entry {n} lists {case}, which agrees\n"
            ));
        }
        for (n, case) in &self.unknown {
            out.push_str(&format!(
                "UNKNOWN CASE         differences.toml entry {n} lists {case}, which no corpus holds\n"
            ));
        }
        out
    }
}

/// Apply `entries` to the mismatches of a full pass over `all_cases`.
pub fn judge(
    mismatches: &BTreeMap<String, Vec<Mismatch>>,
    all_cases: &BTreeSet<String>,
    entries: &[Entry],
) -> Verdict {
    let mut verdict = Verdict::default();
    for (case, list) in mismatches {
        for m in list {
            let excused = entries
                .iter()
                .any(|e| e.cases.contains(case) && e.facets.contains(&m.facet));
            if excused {
                verdict.excused += 1;
            } else {
                verdict.unlisted.push((case.clone(), m.clone()));
            }
        }
    }
    for entry in entries {
        for case in &entry.cases {
            if !all_cases.contains(case) {
                verdict.unknown.push((entry.index, case.clone()));
                continue;
            }
            let exercised = mismatches
                .get(case)
                .is_some_and(|list| list.iter().any(|m| entry.facets.contains(&m.facet)));
            if !exercised {
                verdict.unexercised.push((entry.index, case.clone()));
            }
        }
    }
    verdict
}
