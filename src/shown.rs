//! Whether text typed where a secret's name belongs may be shown.
//!
//! `-s NAME=<text>` takes `<text>` as a name, and somebody will paste the VALUE
//! there. Nothing resolved, so no masker knows it, and an audit log is
//! append-only and hash-chained: what is written there stays. So text no store
//! answered for is printed or recorded only when it reads like a name, and is
//! [`WITHHELD`] whole otherwise. Never a part of it, and never its length.
//!
//! A misspelled name is what the reader needs in order to fix it, so the rule
//! is about shape and not about being known. A name a store DID answer for is a
//! name whatever its shape, and never comes here.
//!
//! # What it cannot tell apart
//!
//! A value made of ordinary words reads like a name: `hunter2`, or
//! `correct-horse-battery-staple`. No rule separates those from
//! `work-github-pat`. What it withholds is what generators and vendors produce,
//! and anything holding a character no name is written with.

use std::sync::OnceLock;

use regex::Regex;

use crate::mask::Masker;
use crate::secret::Secret;
use crate::store::catalogue::naming::normalise;

/// What stands in for text that does not read like a name.
pub const WITHHELD: &str = "(withheld: does not look like a name)";

/// What a caller is told about it, in place of any sentence that would quote
/// it or offer names close to it.
pub const WITHHELD_ADVICE: &str = "The NAME of a secret goes here, and what was given does not \
     look like one, so it is not shown. If it was the value itself, it is in this shell's \
     history: replace it";

/// Longest text read as a name: the daemon refuses a longer one unasked.
pub const MAX_NAME_CHARS: usize = 128;

/// The vendor-prefixed credentials the file guard knows, in its own spelling:
/// `_VENDOR` in `hooks/keyless_hooks/fingerprint.py`. A test holds the two
/// lists to each other.
const VENDOR_SHAPES: &[&str] = &[
    r"(?P<aws_access_key>\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b)",
    r"(?P<github_pat>\bgh[pousr]_[A-Za-z0-9]{36,251}\b)",
    r"(?P<github_fine_pat>\bgithub_pat_[A-Za-z0-9_]{22,251}\b)",
    r"(?P<slack_token>\bxox[baprse]-[A-Za-z0-9-]{10,}\b)",
    r"(?P<openai_key>\bsk-(?:proj-|ant-api\d\d-)?[A-Za-z0-9_-]{20,}\b)",
    r"(?P<stripe_key>\b[rsp]k_(?:live|test)_[A-Za-z0-9]{16,}\b)",
    r"(?P<google_api_key>\bAIza[0-9A-Za-z_-]{30,45}\b)",
    r"(?P<sendgrid_key>\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b)",
    r"(?P<npm_token>\bnpm_[A-Za-z0-9]{36}\b)",
    r"(?P<doppler_token>\bdp\.(?:pt|st|sa|ct|scim)\.[A-Za-z0-9]{40,}\b)",
    r"(?P<gitlab_pat>\bglpat-[A-Za-z0-9_-]{20,}\b)",
    r"(?P<huggingface_token>\bhf_[A-Za-z0-9]{30,}\b)",
    r"(?P<shopify_token>\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b)",
    r"(?P<linear_key>\blin_api_[A-Za-z0-9]{32,}\b)",
    r"(?P<onepassword_sa>\bops_ey[A-Za-z0-9_.-]{40,}\b)",
    r"(?P<infisical_token>\bst\.[A-Za-z0-9]{20,}\.[A-Za-z0-9]{20,}\.[A-Za-z0-9]{20,}\b)",
    r"(?P<meta_token>\bEAA[A-Za-z0-9]{60,}\b)",
    r"(?P<pypi_token>\bpypi-[A-Za-z0-9_-]{50,}\b)",
    r"(?P<jwt>\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b)",
    r"(?P<private_key_block>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)",
];

/// `text` when it reads like a name, else [`WITHHELD`].
#[must_use]
pub fn shown(text: &str) -> &str {
    if reads_like_a_name(text) {
        text
    } else {
        WITHHELD
    }
}

/// A whole `[ENV=]NAME` request, as it may be shown.
///
/// A variable name that does not read like one takes the rest with it: a value
/// can hold a `=` of its own, and what follows it is then a part of the value.
#[must_use]
pub fn shown_request(spec: &str) -> String {
    match spec.split_once('=') {
        Some((env, name)) if reads_like_a_name(env.trim()) => {
            format!("{}={}", env.trim(), shown(name.trim()))
        }
        Some(_) => WITHHELD.to_owned(),
        None => shown(spec.trim()).to_owned(),
    }
}

/// A `keyless` command line with every `-s` request in it as it may be shown.
///
/// Requests are read up to `--`: what follows is the child's, where `-s` means
/// something else. What a request withheld is masked in every word, though, the
/// child's included, because a value pasted as a name is often typed again there.
#[must_use]
pub fn shown_argv(argv: &[String]) -> Vec<String> {
    let mut hidden: Vec<Secret> = Vec::new();
    let mut request = |spec: &str| {
        hidden.extend(hidden_in(spec));
        shown_request(spec)
    };
    let mut out = Vec::with_capacity(argv.len());
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            out.push(word.clone());
            break;
        }
        if word == "-s" || word == "--secret" {
            out.push(word.clone());
            out.extend(words.next().map(|spec| request(spec)));
        } else if let Some(spec) = word.strip_prefix("--secret=") {
            out.push(format!("--secret={}", request(spec)));
        } else if let Some(spec) = word.strip_prefix("-s") {
            let spec = spec.strip_prefix('=').unwrap_or(spec);
            out.push(format!("-s{}", request(spec)));
        } else {
            out.push(word.clone());
        }
    }
    out.extend(words.cloned());
    let masker = Masker::from_secrets(hidden.iter().map(|text| ("withheld", text)));
    out.iter().map(|word| masker.mask_str(word)).collect()
}

/// Every text [`shown_request`] withholds from `spec`, in each of its
/// [`spellings`], for a masker.
///
/// Both halves, and the whole where the variable is not a name: the first `=`
/// may be one the value itself holds.
#[must_use]
pub fn hidden_in(spec: &str) -> Vec<Secret> {
    let spec = spec.trim();
    let texts = match spec.split_once('=') {
        Some((env, name)) if reads_like_a_name(env.trim()) => vec![name.trim()],
        Some((env, name)) => vec![spec, env.trim(), name.trim()],
        None => vec![spec],
    };
    texts
        .into_iter()
        .filter(|text| !reads_like_a_name(text))
        .flat_map(spellings)
        .map(Secret::new)
        .collect()
}

/// How an audit row names what a verb was given, and the masker for the rest of
/// that row: the verb's own command line repeats the text.
///
/// `known` is that the text is a name whatever it looks like, because it is
/// declared or was just written. Then it is recorded as it is.
#[must_use]
pub fn for_row(name: &str, known: bool) -> (String, Masker) {
    if known {
        return (name.to_owned(), Masker::new());
    }
    let hidden = hidden_in(name);
    let masker = Masker::from_secrets(hidden.iter().map(|text| ("withheld", text)));
    (shown_request(name), masker)
}

/// The spellings a message can carry `name` in: as typed, and as the catalogue
/// looks it up. For a masker, so neither survives where a sentence quoted it.
#[must_use]
pub fn spellings(name: &str) -> [String; 2] {
    [name.to_owned(), normalise(name)]
}

/// Whether `text` could be a declared name or an item address.
#[must_use]
pub fn reads_like_a_name(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    text.chars().count() <= MAX_NAME_CHARS
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && text.chars().any(char::is_alphabetic)
        && !is_a_vendor_credential(text)
        && are_words(text)
}

/// Each shape must carry a digit too: without one it is words somebody joined
/// to the vendor's own prefix, which is how a name FOR such a token is spelled.
fn is_a_vendor_credential(text: &str) -> bool {
    static SHAPES: OnceLock<Option<Regex>> = OnceLock::new();
    SHAPES
        .get_or_init(|| Regex::new(&VENDOR_SHAPES.join("|")).ok())
        .as_ref()
        // A pattern that did not compile withholds everything it was asked
        // about; a test compiles it.
        .is_none_or(|shapes| {
            shapes
                .find_iter(text)
                .any(|found| found.as_str().contains(|c: char| c.is_ascii_digit()))
        })
}

fn are_words(text: &str) -> bool {
    let parts: Vec<&str> = text
        .split(['_', '-', '.'])
        .filter(|part| !part.is_empty())
        .collect();
    // `7KQF-P2MX-9ZTR`: a licence key is short groups with digits among the
    // letters. A name has a part or two like that (`S3`, `K8S`), never three.
    let scrambled = parts
        .iter()
        .filter(|part| {
            part.trim_end_matches(|c: char| c.is_ascii_digit())
                .contains(|c: char| c.is_ascii_digit())
        })
        .count();
    scrambled < 3 && parts.iter().all(|part| is_a_word(part))
}

/// Whether one part between separators is a word, an abbreviation or a number
/// rather than generated characters.
fn is_a_word(part: &str) -> bool {
    let runs: Vec<&str> = part
        .split(|c: char| !c.is_ascii_digit())
        .filter(|run| !run.is_empty())
        .collect();
    let digits: usize = runs.iter().map(|run| run.len()).sum();
    if digits == part.len() {
        // A date is the longest number a name holds.
        return digits <= 8;
    }
    if runs.len() > 1 || digits > 4 {
        return false;
    }
    part.split(|c: char| c.is_ascii_digit())
        .all(is_pronounceable)
}

/// Letters somebody wrote: one case, or humps of a capital and lower case, with
/// vowels where a long word has them.
fn is_pronounceable(letters: &str) -> bool {
    let length = letters.len();
    if length <= 5 || !letters.is_ascii() {
        return true;
    }
    if !is_one_case_or_humps(letters) {
        return false;
    }
    if length < 12 {
        return true;
    }
    let vowel = |c: char| matches!(c.to_ascii_lowercase(), 'a' | 'e' | 'i' | 'o' | 'u' | 'y');
    let vowels = letters.chars().filter(|c| vowel(*c)).count();
    let longest_run = letters.split(vowel).map(str::len).max().unwrap_or(0);
    vowels * 5 >= length && longest_run <= 5
}

/// `TOKEN`, `token`, `GitHubToken`, `myAPIKey` — and not `kVqTzRmWe`: after the
/// first word a lower-case run is at least two letters, and a run of capitals
/// at most five.
fn is_one_case_or_humps(letters: &str) -> bool {
    if letters.bytes().all(|b| b.is_ascii_uppercase()) {
        return true;
    }
    let humps = letters.trim_start_matches(|c: char| c.is_ascii_lowercase());
    humps
        .split(|c: char| c.is_ascii_uppercase())
        .all(|lower| lower.len() != 1)
        && humps
            .split(|c: char| c.is_ascii_lowercase())
            .all(|upper| upper.len() <= 5)
}

#[cfg(test)]
mod tests;
