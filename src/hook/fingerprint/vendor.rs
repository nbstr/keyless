//! Vendor-prefixed credentials: `fingerprint.py`'s `_VENDOR` alternation.
//!
//! Python's pattern brackets every alternative but the key block in `\b`, and
//! `regex`'s `\b` is Unicode's word rule rather than Python's `isalnum`. So
//! the PREFIX of each alternative is found by one compiled pattern, and the
//! rest, the two `\b`s included, is walked by hand with the backtracking
//! Python's engine does: a run given back one character at a time until what
//! follows it matches. At any offset at most one prefix matches (no prefix is
//! a prefix of another's text at the same offset), so the prefix found IS the
//! alternative Python tries there. Every run class is ASCII, so a run is
//! counted in bytes and its bounds are Python's character bounds.

use std::sync::LazyLock;

use regex::Regex;

use super::chars::{after, before, boundary, is_word};

/// One piece of an alternative after its prefix.
#[derive(Clone, Copy)]
enum Seg {
    /// These bytes exactly.
    Lit(&'static str),
    /// A greedy run of a class, between these bounds.
    Run(fn(u8) -> bool, usize, usize),
    /// One `\d`: a Unicode decimal digit.
    Digit,
    /// `\b`.
    Boundary,
}

use Seg::{Boundary, Digit, Lit, Run};

const MAX: usize = usize::MAX;

fn alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}
fn upper_digit(c: u8) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit()
}
fn alnum_us(c: u8) -> bool {
    alnum(c) || c == b'_'
}
fn alnum_dash(c: u8) -> bool {
    alnum(c) || c == b'-'
}
fn alnum_us_dash(c: u8) -> bool {
    alnum(c) || c == b'_' || c == b'-'
}
fn alnum_us_dot_dash(c: u8) -> bool {
    alnum_us_dash(c) || c == b'.'
}
fn hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// `(kind, prefix pattern, the alternatives that may follow it, in Python's
/// order)`. An empty alternative list is a prefix that is the whole match.
type Row = (&'static str, &'static str, &'static [&'static [Seg]]);

const ROWS: &[Row] = &[
    (
        "aws_access_key",
        "AKIA|ASIA|ABIA|ACCA",
        &[&[Run(upper_digit, 16, 16), Boundary]],
    ),
    (
        "github_pat",
        "gh[pousr]_",
        &[&[Run(alnum, 36, 251), Boundary]],
    ),
    (
        "github_fine_pat",
        "github_pat_",
        &[&[Run(alnum_us, 22, 251), Boundary]],
    ),
    (
        "slack_token",
        "xox[baprse]-",
        &[&[Run(alnum_dash, 10, MAX), Boundary]],
    ),
    (
        "openai_key",
        "sk-",
        &[
            &[Lit("proj-"), Run(alnum_us_dash, 20, MAX), Boundary],
            &[
                Lit("ant-api"),
                Digit,
                Digit,
                Lit("-"),
                Run(alnum_us_dash, 20, MAX),
                Boundary,
            ],
            &[Run(alnum_us_dash, 20, MAX), Boundary],
        ],
    ),
    (
        "stripe_key",
        "[rsp]k_(?:live|test)_",
        &[&[Run(alnum, 16, MAX), Boundary]],
    ),
    (
        "google_api_key",
        "AIza",
        &[&[Run(alnum_us_dash, 30, 45), Boundary]],
    ),
    (
        "sendgrid_key",
        r"SG\.",
        &[&[
            Run(alnum_us_dash, 16, MAX),
            Lit("."),
            Run(alnum_us_dash, 16, MAX),
            Boundary,
        ]],
    ),
    ("npm_token", "npm_", &[&[Run(alnum, 36, 36), Boundary]]),
    (
        "doppler_token",
        r"dp\.(?:pt|st|sa|ct|scim)\.",
        &[&[Run(alnum, 40, MAX), Boundary]],
    ),
    (
        "gitlab_pat",
        "glpat-",
        &[&[Run(alnum_us_dash, 20, MAX), Boundary]],
    ),
    (
        "huggingface_token",
        "hf_",
        &[&[Run(alnum, 30, MAX), Boundary]],
    ),
    (
        "shopify_token",
        "shp(?:at|ss|ca|pa)_",
        &[&[Run(hex, 32, 32), Boundary]],
    ),
    (
        "linear_key",
        "lin_api_",
        &[&[Run(alnum, 32, MAX), Boundary]],
    ),
    (
        "onepassword_sa",
        "ops_ey",
        &[&[Run(alnum_us_dot_dash, 40, MAX), Boundary]],
    ),
    (
        "infisical_token",
        r"st\.",
        &[&[
            Run(alnum, 20, MAX),
            Lit("."),
            Run(alnum, 20, MAX),
            Lit("."),
            Run(alnum, 20, MAX),
            Boundary,
        ]],
    ),
    ("meta_token", "EAA", &[&[Run(alnum, 60, MAX), Boundary]]),
    (
        "pypi_token",
        "pypi-",
        &[&[Run(alnum_us_dash, 50, MAX), Boundary]],
    ),
    (
        "jwt",
        "eyJ",
        &[&[
            Run(alnum_us_dash, 8, MAX),
            Lit(".eyJ"),
            Run(alnum_us_dash, 8, MAX),
            Lit("."),
            Run(alnum_us_dash, 8, MAX),
            Boundary,
        ]],
    ),
    (
        "private_key_block",
        "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        &[],
    ),
];

/// The kinds a vendor pattern produces, in `_VENDOR`'s order.
pub fn kinds() -> impl Iterator<Item = &'static str> {
    ROWS.iter().map(|row| row.0)
}

/// Every prefix, each in a group of its own, in `_VENDOR`'s order.
static PREFIX: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let alternation: Vec<String> = ROWS.iter().map(|row| format!("({})", row.1)).collect();
    Regex::new(&alternation.join("|")).ok()
});

/// The end of `segs` matched at byte `at`, the longest Python's backtracking
/// reaches first, or `None`.
fn walk(text: &str, at: usize, segs: &[Seg]) -> Option<usize> {
    let Some((seg, rest)) = segs.split_first() else {
        return Some(at);
    };
    let b = text.as_bytes();
    match *seg {
        Lit(s) => {
            if b.get(at..at + s.len()) == Some(s.as_bytes()) {
                walk(text, at + s.len(), rest)
            } else {
                None
            }
        }
        Run(class, min, max) => {
            let mut n = 0;
            while n < max && b.get(at + n).copied().is_some_and(class) {
                n += 1;
            }
            (min..=n).rev().find_map(|k| walk(text, at + k, rest))
        }
        Digit => {
            let c = after(text, at)?;
            if is_decimal(c) {
                walk(text, at + c.len_utf8(), rest)
            } else {
                None
            }
        }
        Boundary => {
            if boundary(text, at) {
                walk(text, at, rest)
            } else {
                None
            }
        }
    }
}

static DECIMAL: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^\d$").ok());

/// `\d` on a `str`: Unicode `Nd`, which `regex`'s `\d` is too.
fn is_decimal(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    DECIMAL
        .as_ref()
        .is_some_and(|r| r.is_match(c.encode_utf8(&mut [0u8; 4])))
}

/// One vendor match: its kind and byte span.
pub struct Hit {
    pub kind: &'static str,
    pub start: usize,
    pub end: usize,
}

/// `_VENDOR.finditer(text)`, stopping after `limit` matches.
pub fn find(text: &str, limit: usize) -> Vec<Hit> {
    let mut out = Vec::new();
    let Some(prefix) = PREFIX.as_ref() else {
        return out;
    };
    let mut pos = 0;
    while out.len() < limit && pos <= text.len() {
        let Some(caps) = prefix.captures_at(text, pos) else {
            break;
        };
        let Some(whole) = caps.get(0) else { break };
        let start = whole.start();
        let row = ROWS
            .iter()
            .enumerate()
            .find(|(k, _)| caps.get(k + 1).is_some())
            .map(|(_, row)| row);
        let end = row.and_then(|&(kind, _, alts)| {
            // `\b` opens every alternative that starts on a word character.
            let opens = after(text, start).is_some_and(is_word);
            if opens && before(text, start).is_some_and(is_word) {
                return None;
            }
            if alts.is_empty() {
                return Some((kind, whole.end()));
            }
            alts.iter()
                .find_map(|segs| walk(text, whole.end(), segs))
                .map(|end| (kind, end))
        });
        match end {
            Some((kind, end)) => {
                out.push(Hit { kind, start, end });
                pos = end;
            }
            None => pos = start + after(text, start).map_or(1, char::len_utf8),
        }
    }
    out
}
