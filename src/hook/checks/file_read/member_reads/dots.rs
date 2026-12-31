//! Which characters of inline code sit outside every string: `_code_dots` and
//! the readers of a string, a field and a JavaScript regex it calls.

use std::sync::LazyLock;

use regex::Regex;

use super::Lang;
use crate::hook::shell::patterns::SPACE;
use crate::hook::shell::text::py_space;

/// Line endings and comments that end a line for one reader and not for
/// another: `\r` for Python, U+2028 for JavaScript, and the HTML comments a
/// script may hold.
const AMBIGUOUS: &[&str] = &["\r", "\u{2028}", "\u{2029}", "\x0c", "<!--", "-->"];

/// What stands before a `/` that can only open a regex.
static REGEX_AHEAD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(&format!(r"(?:^|[(,=:\[!&|?{{;*%~^<>]|\breturn)[{SPACE}]*$")).ok());
/// What stands before a `/` that can only divide.
static DIVIDES: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?:[\w$]|\])[ \t]*\n?$").ok());

/// The keywords after which a `/` may open a regex.
const KEYWORDS_AHEAD: &[&str] = &[
    "typeof",
    "case",
    "do",
    "else",
    "in",
    "of",
    "void",
    "delete",
    "throw",
    "new",
    "await",
    "yield",
    "instanceof",
    "return",
    "default",
    "extends",
];

fn starts_with(code: &[char], at: usize, needle: &str) -> bool {
    (at..)
        .zip(needle.chars())
        .all(|(k, n)| code.get(k) == Some(&n))
}

fn find(code: &[char], from: usize, needle: &str) -> Option<usize> {
    (from..code.len()).find(|&k| starts_with(code, k, needle))
}

fn text(code: &[char], a: usize, b: usize) -> String {
    code.get(a..b).unwrap_or_default().iter().collect()
}

/// `_KEYWORD_AHEAD.search(before)`: `(?<![\w$.])(?:typeof|…)\s*$`.
fn keyword_ahead(before: &[char]) -> bool {
    let mut end = before.len();
    while end > 0 && before.get(end - 1).is_some_and(|&c| py_space(c)) {
        end -= 1;
    }
    KEYWORDS_AHEAD.iter().any(|kw| {
        let n = kw.chars().count();
        end >= n
            && starts_with(before, end - n, kw)
            && !(end - n)
                .checked_sub(1)
                .and_then(|k| before.get(k))
                .is_some_and(|&p| p.is_alphanumeric() || p == '_' || p == '$' || p == '.')
    })
}

fn found(pattern: &LazyLock<Option<Regex>>, text: &str) -> bool {
    pattern.as_ref().is_some_and(|r| r.is_match(text))
}

/// `_code_dots`: offsets of every `.` outside a string (a comment's included,
/// since it opens nothing), or `None` where a quote may have been counted
/// wrong.
pub(super) fn code_dots(code: &[char], lang: Lang) -> Option<Vec<usize>> {
    let whole: String = code.iter().collect();
    if AMBIGUOUS.iter().any(|mark| whole.contains(mark)) {
        return None;
    }
    let js = lang == Lang::Js;
    let n = code.len();
    let mut out = Vec::new();
    let mut i = 0;
    let mut checked = 0;
    while let Some(&c) = code.get(i) {
        if c == '\'' || c == '"' || (c == '`' && js) {
            let triple: String = std::iter::repeat_n(c, 3).collect();
            let mark = if !js && starts_with(code, i, &triple) {
                triple
            } else {
                c.to_string()
            };
            let opens = formats(code, i, c, lang).then_some(if js { "${" } else { "{" });
            i = closes(code, i + mark.chars().count(), &mark, opens)?;
            continue;
        }
        if (c == '#' && !js) || (js && starts_with(code, i, "//")) {
            let stop = find(code, i, "\n").unwrap_or(n);
            out.extend((i..stop).filter(|&k| code.get(k) == Some(&'.')));
            i = stop;
            continue;
        }
        if js && starts_with(code, i, "/*") {
            let stop = find(code, i + 2, "*/")?;
            out.extend((i..stop).filter(|&k| code.get(k) == Some(&'.')));
            i = stop + 2;
            continue;
        }
        if js && c == '/' {
            let window = code.get(i.saturating_sub(16)..i).unwrap_or_default();
            let before = text(window, 0, window.len());
            if found(&REGEX_AHEAD, &before) {
                i = regex_closes(code, i + 1)?;
                continue;
            }
            // Looked for once per line and not once per `/`.
            if (keyword_ahead(window) || !found(&DIVIDES, &before)) && checked <= i {
                checked = find(code, i, "\n").unwrap_or(n);
                if code
                    .get(i..checked)
                    .unwrap_or_default()
                    .iter()
                    .any(|q| "'\"`".contains(*q))
                {
                    return None;
                }
            }
        }
        if c == '.' {
            out.push(i);
        }
        i += 1;
    }
    Some(out)
}

/// `_formats`: true for a string that holds fields, a template or an f- or
/// t-string. The prefix letters are read loosely: a wrong yes blanks less.
fn formats(code: &[char], i: usize, c: char, lang: Lang) -> bool {
    if lang == Lang::Js {
        return c == '`';
    }
    let mut k = i;
    while k > 0 && code.get(k - 1).is_some_and(|p| "rRbBuUfFtT".contains(*p)) {
        k -= 1;
    }
    code.get(k..i)
        .unwrap_or_default()
        .iter()
        .any(|l| "fFtT".contains(*l))
}

/// `_PLAIN_FIELD.match(code, at)`: a field simple enough to end at its first
/// `}`, nothing in it opening a string, a comment, a regex or another brace;
/// the offset past the `}`.
fn plain_field(code: &[char], at: usize) -> Option<usize> {
    let mut k = at;
    while let Some(&c) = code.get(k) {
        if c == '}' {
            return Some(k + 1);
        }
        if "'\"`{/#\\\n".contains(c) {
            return None;
        }
        k += 1;
    }
    None
}

/// `_closes`: the offset past the string's end, or `None` when it has none
/// this can find.
fn closes(code: &[char], mut i: usize, mark: &str, opens: Option<&str>) -> Option<usize> {
    while let Some(&c) = code.get(i) {
        // Python reads a field after a backslash all the same, and `{{` is a
        // brace.
        if opens == Some("{") && starts_with(code, i, "{{") {
            i += 2;
            continue;
        }
        if let Some(open) = opens
            && starts_with(code, i, open)
        {
            i = plain_field(code, i + open.chars().count())?;
            continue;
        }
        if c == '\\' {
            i += if opens == Some("{") && code.get(i + 1) == Some(&'{') {
                1
            } else {
                2
            };
            continue;
        }
        if starts_with(code, i, mark) {
            return Some(i + mark.chars().count());
        }
        if c == '\n' && (mark == "'" || mark == "\"") {
            return None;
        }
        i += 1;
    }
    None
}

/// `_regex_closes`: the offset past a JavaScript regex literal's closing `/`.
fn regex_closes(code: &[char], mut i: usize) -> Option<usize> {
    let mut in_class = false;
    while let Some(&c) = code.get(i).filter(|&&c| c != '\n') {
        match c {
            '\\' => i += 1,
            '[' => in_class = true,
            ']' => in_class = false,
            '/' if !in_class => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}
