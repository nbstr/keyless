//! Credential-shaped literals in text, and the substitution that removes them.
//!
//! The port of `hooks/keyless_hooks/fingerprint.py`, the one classifier
//! KL-ASSIGN, KL-HEREDOC, KL-WRITE and KL-SEEN decide on. It works on the
//! SHAPE of the text alone: it holds no value keyless serves and asks the
//! daemon nothing. [`scan`] returns byte offsets and a shape name, never the
//! matched bytes; [`apply`] is the only place they are cut out, to be replaced.
//!
//! Three rule families, and which may be substituted without asking is the
//! distinction every caller draws ([`may_substitute`]):
//!
//! ```text
//! VENDOR      the shape is proof               vendor::find
//! POSITIONAL  the grammar around it is proof   positional::{url_auth, bearer, flag}
//! NAME-KEYED  a credential-named key           assign::find, then reference tests
//! ```
//!
//! Offsets are bytes, where Python's are code points; a caller only slices
//! with them and counts newlines before them, which both agree on. The
//! reasoning behind each rule is written in the Python module and stays there
//! until it is deleted.

mod assign;
mod chars;
mod names;
mod placeholder;
mod positional;
mod reference;
mod vendor;

pub use placeholder::MIN_DISTINCT;

use names::{assigned_name, name_left_of};
use placeholder::{is_placeholder, too_plain};
use reference::{is_reference, one_line};

/// The one kind the name-keyed rule produces.
pub const NAME_KEYED: &str = "named_credential";

/// The kinds a positional rule produces, in the order [`scan`] runs them.
pub const POSITIONAL_KINDS: [&str; 3] = ["url_password", "bearer_token", "credential_flag"];

/// One credential-shaped literal: its shape, its byte span, and the name a
/// substitution writes in its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub start: usize,
    pub end: usize,
    pub name: String,
}

/// True when the shape alone proves the value is a credential.
#[must_use]
pub fn is_vendor(kind: &str) -> bool {
    vendor::kinds().any(|k| k == kind)
}

/// True when a finding of this kind may be rewritten without being asked: a
/// vendor or positional kind, never the name-keyed one, never an unknown one.
#[must_use]
pub fn may_substitute(kind: &str) -> bool {
    is_vendor(kind) || POSITIONAL_KINDS.contains(&kind)
}

/// `(start, end, kind, name)` before the overlap is resolved.
type Raw = (usize, usize, &'static str, String);

/// Every credential-shaped literal in `text`, earliest first, overlaps
/// resolved by keeping the earliest, longest, then named match. At most
/// `limit` matches are collected before that resolution, as Python counts.
#[must_use]
pub fn scan(text: &str, limit: usize) -> Vec<Finding> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut raw: Vec<Raw> = vendor::find(text, limit)
        .into_iter()
        .map(|hit| (hit.start, hit.end, hit.kind, assigned_name(text, hit.start)))
        .collect();

    let positional = [
        positional::url_auth(text),
        positional::bearer(text),
        positional::flag(text),
    ];
    for (hits, kind) in positional.into_iter().zip(POSITIONAL_KINDS) {
        for hit in hits {
            let (start, end) = hit.value;
            let value = crate::hook::shell::text::sub(text, start, end);
            if is_placeholder(value) || too_plain(value) {
                continue;
            }
            if !one_line(text, Some(hit.start), start, end) {
                continue;
            }
            raw.push((start, end, kind, String::new()));
            if raw.len() >= limit {
                break;
            }
        }
    }

    for hit in assign::find(text) {
        let (start, end) = hit.value;
        let value = crate::hook::shell::text::sub(text, start, end);
        if is_placeholder(value) || too_plain(value) {
            continue;
        }
        if !one_line(text, Some(hit.keyword.0), start, end) {
            continue;
        }
        if is_reference(text, start, end) {
            continue;
        }
        raw.push((
            start,
            end,
            NAME_KEYED,
            name_left_of(text, hit.keyword.0, hit.keyword.1),
        ));
        if raw.len() >= limit {
            break;
        }
    }

    raw.sort_by_key(|(start, end, _, name)| {
        (*start, std::cmp::Reverse(end - start), name.is_empty())
    });
    let mut out = Vec::new();
    let mut last_end = None;
    for (start, end, kind, name) in raw {
        if last_end.is_some_and(|last| start < last) {
            continue;
        }
        let name = if name.is_empty() {
            kind.to_ascii_uppercase()
        } else {
            name
        };
        out.push(Finding {
            kind,
            start,
            end,
            name,
        });
        last_end = Some(end);
    }
    out
}

/// `text` with exactly `findings` replaced by `${NAME}`, a repeated name
/// numbered from its second use. `findings` must be ascending and disjoint,
/// as [`scan`] returns them.
#[must_use]
pub fn apply(text: &str, findings: &[&Finding]) -> String {
    if findings.is_empty() {
        return text.to_owned();
    }
    let mut used: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for f in findings {
        let name = if f.name.is_empty() {
            "SECRET"
        } else {
            f.name.as_str()
        };
        let seen = used.entry(name).or_insert(0);
        *seen += 1;
        out.push_str(text.get(cursor..f.start).unwrap_or_default());
        if *seen == 1 {
            out.push_str(&format!("${{{name}}}"));
        } else {
            out.push_str(&format!("${{{name}_{}}}", *seen));
        }
        cursor = f.end;
    }
    out.push_str(text.get(cursor..).unwrap_or_default());
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
