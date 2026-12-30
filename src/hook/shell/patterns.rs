//! Every pattern the grammar matches with, compiled once with the `regex`
//! crate. The five lookarounds and the one backreference of the Python modules
//! are rewritten in [`super::lookarounds`].
//!
//! Two translations apply everywhere:
//!
//! - Python's `\s` on a `str` is [`super::text::py_space`], so it is spelled
//!   `[\s\x1C-\x1F]` here ([`SPACE`]).
//! - Python's `$`, without `re.MULTILINE`, matches at the end of the string AND
//!   just before a newline that ends it. `regex`'s `$` matches only at the end,
//!   so a Python `$` is spelled `\n?$` here.
//!
//! A pattern that does not compile is `None` and matches nothing. None of them
//! can fail, and `every_pattern_compiles` holds that; the `Option` is the price
//! of compiling without `unwrap`.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::text::{from, py_space, sub};

/// Python's `\s`, for use inside a character class.
pub const SPACE: &str = r"\s\x1C-\x1F";

pub(super) type Pattern = LazyLock<Option<Regex>>;

macro_rules! pattern {
    ($name:ident, $re:expr) => {
        pub(super) static $name: Pattern = LazyLock::new(|| Regex::new(&$re).ok());
    };
}

pattern!(ASSIGN_PREFIX, r"^[A-Za-z_][A-Za-z0-9_]*=");
pattern!(REDIRECT_TOKEN, r"^\d*(?:>>|>&|>\||&>>|&>|>|<<<|<<|<&|<)");
pattern!(OPERAND, r"[A-Za-z0-9_.~$@{}\[\]*?/+:=-]+");
pattern!(
    KEYWORD_CUT,
    format!(r"(?:^|[{SPACE};&|(){{}}\n])(do|then|else|elif|while|until|if)")
);
pattern!(WRAPPER_ARG, r"^\d+(?:\.\d+)?[smhd]?\n?$");
pattern!(DIGIT, r"^\d$");
pattern!(
    PATTERN_FROM_FLAG,
    format!(r"(?:^|[{SPACE}])(?:-[A-Za-z]*[ef]|--regexp|--file|--from-file)(?:[= ]|\n?$)")
);
pattern!(
    SIMPLE_ASSIGN,
    r#"^([A-Za-z_][A-Za-z0-9_]*)=("[^"$`]*"|'[^']*'|[A-Za-z0-9_.~/@+-]*)\n?$"#
);
pattern!(
    VAR_REF,
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)"
);
pattern!(
    KEYWORD_BAIL,
    format!(
        r"(?:^|[{SPACE};&|])(?:for|select|case|while|until|if|function|do|done|fi|esac)(?:[{SPACE};&|]|$)"
    )
);
pattern!(LITERAL, r"^[A-Za-z0-9_./:%=+,@-]*$");
pattern!(NAME, r"^[A-Za-z_][A-Za-z0-9_]*$");
pattern!(PARAM, r"\$\{[^{}()]*\}");
pattern!(UNESCAPED_DQUOTE, r#"(?:^|[^\\])""#);
pattern!(DQ_ESCAPED, r#"\\([$`"\\\n])"#);

/// Every pattern, for the test that holds them all compilable.
pub fn all() -> [(&'static str, &'static Pattern); 15] {
    [
        ("ASSIGN_PREFIX", &ASSIGN_PREFIX),
        ("REDIRECT_TOKEN", &REDIRECT_TOKEN),
        ("OPERAND", &OPERAND),
        ("KEYWORD_CUT", &KEYWORD_CUT),
        ("WRAPPER_ARG", &WRAPPER_ARG),
        ("DIGIT", &DIGIT),
        ("PATTERN_FROM_FLAG", &PATTERN_FROM_FLAG),
        ("SIMPLE_ASSIGN", &SIMPLE_ASSIGN),
        ("VAR_REF", &VAR_REF),
        ("KEYWORD_BAIL", &KEYWORD_BAIL),
        ("LITERAL", &LITERAL),
        ("NAME", &NAME),
        ("PARAM", &PARAM),
        ("UNESCAPED_DQUOTE", &UNESCAPED_DQUOTE),
        ("DQ_ESCAPED", &DQ_ESCAPED),
    ]
}

pub(super) fn re(p: &'static Pattern) -> Option<&'static Regex> {
    p.as_ref()
}

/// Every hook call is a fresh process, so a pattern is compiled on every call
/// that reaches it, and the Unicode classes (`\d`, `\s`, a negated class) cost
/// hundreds of microseconds each to build. Each accessor below that guards a
/// costly pattern first asks a byte question that every match needs: a text
/// that fails it cannot match, so the pattern is never built for it and the
/// answer is the one the pattern would give. The guard is a necessary
/// condition, never a sufficient one, which is what keeps it exact.
pub(super) fn holds_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

/// The end of a leading `NAME=`, Python's `_ASSIGN_PREFIX.match(tok).end()`.
pub fn assign_prefix_end(tok: &str) -> Option<usize> {
    if !tok.contains('=') {
        return None;
    }
    re(&ASSIGN_PREFIX)?.find(tok).map(|m| m.end())
}

/// True when `tok` starts with a shell assignment `NAME=`.
pub fn is_assignment(tok: &str) -> bool {
    assign_prefix_end(tok).is_some()
}

/// The end of a leading redirect operator (`2>`, `>>`, `<<<`, `&>`, ...).
pub fn redirect_token_end(tok: &str) -> Option<usize> {
    if !tok.contains(['<', '>']) {
        return None;
    }
    re(&REDIRECT_TOKEN)?.find(tok).map(|m| m.end())
}

/// True when `tok` starts with a redirect operator.
pub fn is_redirect(tok: &str) -> bool {
    redirect_token_end(tok).is_some()
}

/// Every run of characters a path can be spelled with.
pub fn operands(text: &str) -> Vec<&str> {
    match re(&OPERAND) {
        Some(r) => r.find_iter(text).map(|m| m.as_str()).collect(),
        None => Vec::new(),
    }
}

/// A wrapper's own positional argument: `5`, `1.5`, `1m`.
pub fn is_wrapper_arg(name: &str) -> bool {
    // `\d` is Unicode `Nd`, every one of which `char::is_numeric` holds.
    if !name.chars().next().is_some_and(char::is_numeric) {
        return false;
    }
    re(&WRAPPER_ARG).is_some_and(|r| r.is_match(name))
}

/// The characters Python's `str.isdigit()` accepts beyond `re`'s `\d` (the
/// decimal digits, Unicode `Nd`): superscripts, subscripts, circled and
/// parenthesised digits, and their kin, as inclusive code-point ranges.
/// `tests/hook_grammar.rs` holds the union to Python's set over every code
/// point.
const DIGITS_BEYOND_ND: &[(u32, u32)] = &[
    (0xB2, 0xB3),
    (0xB9, 0xB9),
    (0x1369, 0x1371),
    (0x19DA, 0x19DA),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2460, 0x2468),
    (0x2474, 0x247C),
    (0x2488, 0x2490),
    (0x24EA, 0x24EA),
    (0x24F5, 0x24FD),
    (0x24FF, 0x24FF),
    (0x2776, 0x277E),
    (0x2780, 0x2788),
    (0x278A, 0x2792),
    (0x10A40, 0x10A43),
    (0x10E60, 0x10E68),
    (0x11052, 0x1105A),
    (0x1F100, 0x1F10A),
];

/// Python's `str.isdigit()` for one character. An ASCII character answers
/// without the pattern, so the `\d` class is built only for a non-ASCII one.
pub fn py_isdigit(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    let cp = u32::from(c);
    DIGITS_BEYOND_ND.iter().any(|&(a, b)| (a..=b).contains(&cp))
        || re(&DIGIT).is_some_and(|r| r.is_match(c.encode_utf8(&mut [0u8; 4])))
}

/// Python's `int()` of a run of `\d` characters. A decimal digit outside ASCII
/// counts by its place in its block's run of ten, each run starting at its zero,
/// as Unicode lays every `Nd` run out.
pub fn py_int(digits: &str) -> usize {
    digits.chars().fold(0usize, |n, c| {
        n.saturating_mul(10).saturating_add(digit_value(c))
    })
}

fn digit_value(c: char) -> usize {
    if let Some(d) = c.to_digit(10) {
        return d as usize;
    }
    let is_digit = |k: u32| {
        char::from_u32(k)
            .is_some_and(|ch| re(&DIGIT).is_some_and(|r| r.is_match(ch.encode_utf8(&mut [0u8; 4]))))
    };
    let cp = u32::from(c);
    let mut start = cp;
    while start > 0 && is_digit(start - 1) {
        start -= 1;
    }
    ((cp - start) % 10) as usize
}

/// A flag that supplies a pattern from somewhere else (`-e`, `-f`, `--file`).
pub fn has_pattern_flag(rest: &str) -> bool {
    if !may_hold_pattern_flag(rest) {
        return false;
    }
    re(&PATTERN_FROM_FLAG).is_some_and(|r| r.is_match(rest))
}

/// A necessary condition for [`PATTERN_FROM_FLAG`]: some word opens with `-` at
/// the start or after whitespace, and that word, cut at the first whitespace or
/// `=`, ends in `e` or `f` (`-e`, `-xf`, `--file`, `--from-file`) or `p`
/// (`--regexp`).
///
/// Every match is such a word. Its flag holds only `-` and letters, and what
/// must follow it (`=`, a space, a newline at the end, or the end) is exactly
/// where the cut falls, so the cut word IS the flag and ends in its last
/// letter. Nearly every command holds a `-`, so this, not a bare `-`, is what
/// keeps the pattern from being built on every call.
fn may_hold_pattern_flag(text: &str) -> bool {
    let mut prev: Option<char> = None;
    for (at, c) in text.char_indices() {
        if c == '-' && prev.is_none_or(py_space) {
            let word = from(text, at);
            let end = word
                .find(|w: char| w == '=' || py_space(w))
                .unwrap_or(word.len());
            if sub(word, 0, end).ends_with(['e', 'f', 'p']) {
                return true;
            }
        }
        prev = Some(c);
    }
    false
}

/// `(name, value)` of a word that assigns a plain literal.
pub fn simple_assign(word: &str) -> Option<(&str, &str)> {
    if !word.contains('=') {
        return None;
    }
    let c = re(&SIMPLE_ASSIGN)?.captures(word)?;
    Some((c.get(1)?.as_str(), c.get(2)?.as_str()))
}

/// Every `$NAME` and `${NAME}`: the whole reference and the name.
pub fn var_refs(text: &str) -> Vec<(&str, &str)> {
    if !text.contains('$') {
        return Vec::new();
    }
    match re(&VAR_REF) {
        Some(r) => r
            .captures_iter(text)
            .filter_map(|c| Some((c.get(0)?.as_str(), var_name(&c)?)))
            .collect(),
        None => Vec::new(),
    }
}

pub(super) fn var_name<'t>(c: &Captures<'t>) -> Option<&'t str> {
    c.get(1).or_else(|| c.get(2)).map(|m| m.as_str())
}

/// A literal value with nothing a shell expands.
pub fn is_literal(raw: &str) -> bool {
    re(&LITERAL).is_some_and(|r| r.is_match(raw))
}

/// A shell variable name.
pub fn is_name(raw: &str) -> bool {
    re(&NAME).is_some_and(|r| r.is_match(raw))
}

/// True when `view` holds a `(`, `)`, `{` or `}` that is not part of a
/// `${…}` parameter expansion.
pub fn has_group(view: &str) -> bool {
    if !view.contains("${") {
        return view.contains(['(', ')', '{', '}']);
    }
    let blanked = match re(&PARAM) {
        Some(r) => r
            .replace_all(view, |c: &Captures<'_>| {
                " ".repeat(c.get(0).map_or(0, |m| m.as_str().len()))
            })
            .into_owned(),
        None => view.to_owned(),
    };
    blanked.contains(['(', ')', '{', '}'])
}

/// What a double-quoted span delivers: a backslash removed before `$`, `` ` ``,
/// `"`, `\` or a newline, and kept before anything else.
pub fn dq_unescape(inner: &str) -> String {
    if !inner.contains('\\') {
        return inner.to_owned();
    }
    match re(&DQ_ESCAPED) {
        Some(r) => r
            .replace_all(inner, |c: &Captures<'_>| {
                c.get(1).map_or("", |m| m.as_str()).to_owned()
            })
            .into_owned(),
        None => inner.to_owned(),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "patterns_tests.rs"]
mod tests;
