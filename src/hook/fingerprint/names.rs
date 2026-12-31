//! The name a finding is substituted as: `fingerprint.py`'s `_name_left_of`
//! and `_assigned_name`.

use std::sync::LazyLock;

use regex::Regex;

use crate::hook::shell::text::sub;

/// `re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").upper()`, and "" where it
/// is empty or starts with a digit.
pub fn cleaned_name(raw: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            if gap {
                out.push('_');
                gap = false;
            }
            out.push(c.to_ascii_uppercase());
        } else {
            gap = true;
        }
    }
    // A run at the start became a leading `_`, which `strip("_")` removes; a
    // run at the end was never pushed.
    let cleaned = out.trim_matches('_').to_owned();
    if cleaned.chars().next().is_none_or(|c| c.is_ascii_digit()) {
        return String::new();
    }
    cleaned
}

/// `_name_left_of(text, offset, end)`: the identifier around a keyword, as a
/// rewrite name. Every character it walks over is ASCII, so the 64-character
/// bound is 64 bytes.
pub fn name_left_of(text: &str, offset: usize, end: usize) -> String {
    let b = text.as_bytes();
    let mut start = offset;
    while start > 0 && offset - start < 64 {
        let Some(&c) = b.get(start - 1) else { break };
        if c.is_ascii_alphanumeric() || b"_.-".contains(&c) {
            start -= 1;
        } else {
            break;
        }
    }
    let raw = sub(text, start, end).trim_matches(|c| "_.-".contains(c));
    if raw.is_empty() {
        return String::new();
    }
    cleaned_name(raw)
}

/// `_ASSIGN_LEFT`, with Python's end-of-string `$` (which also matches before
/// a final newline) spelled `\n?$`.
static ASSIGN_LEFT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"([A-Za-z_][A-Za-z0-9_.-]{0,63})["']?[\s\x1C-\x1F&&[^\n]]*[:=][\s\x1C-\x1F&&[^\n]]*["']?\n?$"#,
    )
    .ok()
});

/// `_assigned_name(text, value_start)`: the key on the left of `KEY =
/// <value>` within the 96 characters before it, or "".
pub fn assigned_name(text: &str, value_start: usize) -> String {
    let head = sub(text, 0, value_start);
    let from = head.char_indices().rev().nth(95).map_or(0, |(at, _)| at);
    let window = sub(head, from, head.len());
    // Every match ends in `:` or `=` with nothing but quotes and spaces after
    // it, so a window holding neither cannot match and builds nothing.
    if !window.contains([':', '=']) {
        return String::new();
    }
    let Some(found) = ASSIGN_LEFT
        .as_ref()
        .and_then(|r| r.captures(window))
        .and_then(|c| c.get(1))
    else {
        return String::new();
    };
    cleaned_name(found.as_str())
}
