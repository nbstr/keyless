//! What one line of a protected file declares: left-hand sides only.
//!
//! Every name returned is a substring of the LEFT side of a separator,
//! validated whole against a bounded identifier, so no byte of a value can
//! reach a caller through here whatever the file looks like. The regular
//! expressions of the Python module are matched by hand, each beside the
//! pattern it is.

use crate::hook::pyos;

fn ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn quote(c: char) -> bool {
    c == '"' || c == '\''
}

/// `^[A-Za-z_][A-Za-z0-9_]{0,63}$`.
fn env_key(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(ident_start)
        && s.chars().count() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `^//[A-Za-z0-9_.:@/-]{1,63}$`.
fn pathy_key(s: &str) -> bool {
    s.strip_prefix("//").is_some_and(|rest| {
        (1..=63).contains(&rest.chars().count())
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.:@/-".contains(c))
    })
}

/// The run of `[A-Za-z0-9_.-]` starting at `chars`, when it starts with
/// `[A-Za-z_]`.
fn json_ident(chars: &[char]) -> Option<usize> {
    if !chars.first().copied().is_some_and(ident_start) {
        return None;
    }
    Some(
        chars
            .iter()
            .take_while(|&&c| c.is_ascii_alphanumeric() || "_.-".contains(c))
            .count(),
    )
}

/// `^["']?([A-Za-z_][A-Za-z0-9_.-]{0,63})["']?$`, group 1.
fn jsonish_key(s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    let start = usize::from(chars.first().copied().is_some_and(quote));
    let body = chars.get(start..)?;
    let run = json_ident(body)?;
    let rest = body.get(run..)?;
    let closes = rest.is_empty() || (rest.len() == 1 && rest.first().copied().is_some_and(quote));
    (run <= 64 && closes).then(|| body.get(..run).map(|r| r.iter().collect()))?
}

/// Every `["']([A-Za-z_][A-Za-z0-9_.-]{0,63})["']\s*:` in `text`, group 1, as
/// `finditer` yields them.
fn json_keys(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let found = chars.get(at).copied().is_some_and(quote).then(|| {
            let body = chars.get(at + 1..)?;
            let run = json_ident(body)?;
            if run > 64 || !body.get(run).copied().is_some_and(quote) {
                return None;
            }
            let mut end = at + 1 + run + 1;
            while chars.get(end).copied().is_some_and(pyos::is_space) {
                end += 1;
            }
            (chars.get(end) == Some(&':')).then(|| {
                let name: String = body.get(..run).unwrap_or(&[]).iter().collect();
                (name, end + 1)
            })
        });
        match found.flatten() {
            Some((name, next)) => {
                out.push(name);
                at = next;
            }
            None => at += 1,
        }
    }
    out
}

fn comment_or_empty(text: &str) -> bool {
    text.chars().next().is_none_or(|c| "#;[".contains(c))
}

/// `left.lower().startswith("export ")`, then `left[7:]`.
fn after_export(left: &str) -> Option<&str> {
    let head: String = left.chars().take(7).flat_map(char::to_lowercase).collect();
    if head != "export " {
        return None;
    }
    let cut = left.char_indices().nth(7).map_or(left.len(), |(i, _)| i);
    left.get(cut..)
}

/// The name on the left of a key/value line, or `None`.
fn key_of(line: &str) -> Option<String> {
    let text = pyos::strip(line);
    if comment_or_empty(text) {
        return None;
    }
    for sep in ['=', ':'] {
        let Some((left, right)) = text.split_once(sep) else {
            continue;
        };
        if pyos::strip(right).is_empty() {
            return None;
        }
        let mut left = pyos::strip(pyos::strip(left).trim_end_matches(','));
        if let Some(rest) = after_export(left) {
            left = pyos::strip(rest);
        }
        let left = pyos::strip(left.trim_start_matches(['{', '[']));
        if env_key(left) || pathy_key(left) {
            return Some(left.to_owned());
        }
        return jsonish_key(left);
    }
    None
}

/// Every name a line declares, left-hand sides only.
pub(super) fn keys_of(line: &str) -> Vec<String> {
    let text = pyos::strip(line);
    if comment_or_empty(text) {
        return Vec::new();
    }
    if text.contains("\":") || text.contains("':") {
        let mut out: Vec<String> = Vec::new();
        for name in json_keys(text) {
            if !out.contains(&name) {
                out.push(name);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    key_of(line).into_iter().collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{json_keys, jsonish_key, key_of, keys_of};

    #[test]
    fn the_hand_matched_patterns_read_as_python_reads_them() {
        assert_eq!(key_of("export FOO=bar"), Some("FOO".to_owned()));
        assert_eq!(key_of("FOO="), None);
        assert_eq!(key_of("{\"a\": 1"), Some("a".to_owned()));
        assert_eq!(
            key_of("//registry.npmjs.org/:_authToken=x"),
            Some("//registry.npmjs.org/:_authToken".to_owned())
        );
        assert_eq!(jsonish_key("\"abc\""), Some("abc".to_owned()));
        assert_eq!(jsonish_key("\"\""), None);
        assert_eq!(jsonish_key(&"a".repeat(65)), None);
        assert_eq!(json_keys(r#"{"a": {"b" : 1}, 'c':2}"#), ["a", "b", "c"]);
        assert_eq!(keys_of(r#"{"a": 1, "a": 2}"#), ["a"]);
    }
}
