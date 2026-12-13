//! `names_in`: the names a protected file declares. Never a value, under any
//! input.
//!
//! Names are taken only from a file where most content lines declare
//! something, which is what keeps a PEM key, one such line in thirty, silent;
//! what one line declares is [`super::keys`]'s.

use std::io::Read;

use super::keys::keys_of;
use crate::hook::pyos;

/// Characters read, as Python's text-mode `read(n)` counts them.
const MAX_CHARS: usize = 256 * 1024;
const MAX_NAMES: usize = 200;
const KV_LINE_RATIO: f64 = 0.6;

/// `^[\s{}\[\](),]*$`: a line of structural punctuation, which declares
/// nothing and so does not count against the ratio.
fn structure_only(line: &str) -> bool {
    line.chars()
        .all(|c| pyos::is_space(c) || "{}[](),".contains(c))
}

/// The file's text as Python's `open(path, "r", errors="replace").read(n)`
/// gives it: UTF-8 with each bad sequence replaced, newlines universal, at
/// most `n` characters.
fn read_text(path: &str) -> Option<String> {
    let file = std::fs::File::open(pyos::to_path(path)?).ok()?;
    // Every character costs at most four bytes, and a `\r\n` two, so this many
    // bytes always hold the first MAX_CHARS characters whole.
    let budget = (MAX_CHARS * 4 + 8) as u64;
    let mut bytes = Vec::new();
    file.take(budget).read_to_end(&mut bytes).ok()?;
    let decoded = String::from_utf8_lossy(&bytes);
    let mut out = String::with_capacity(decoded.len());
    let mut chars = decoded.chars().peekable();
    let mut count = 0;
    while let Some(c) = chars.next() {
        if count == MAX_CHARS {
            break;
        }
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
        count += 1;
    }
    Some(out)
}

/// The names a protected file declares, and a note explaining an empty list:
/// `unreadable`, `empty`, `not key/value shaped`, or nothing.
#[must_use]
pub fn names_in(path: &str) -> (Vec<String>, &'static str) {
    let Some(blob) = read_text(path) else {
        return (Vec::new(), "unreadable");
    };
    let content: Vec<&str> = blob
        .split('\n')
        .filter(|line| {
            let text = pyos::strip(line);
            !text.is_empty()
                && !text.starts_with('#')
                && !text.starts_with(';')
                && !structure_only(line)
        })
        .collect();
    if content.is_empty() {
        return (Vec::new(), "empty");
    }
    let mut keys = Vec::new();
    let mut declaring = 0usize;
    for line in &content {
        let found = keys_of(line);
        if !found.is_empty() {
            declaring += 1;
            keys.extend(found);
        }
    }
    #[allow(clippy::cast_precision_loss)]
    if (declaring as f64) < KV_LINE_RATIO * content.len() as f64 {
        return (Vec::new(), "not key/value shaped");
    }
    let mut out: Vec<String> = Vec::new();
    for key in keys {
        if !out.contains(&key) {
            out.push(key);
        }
        if out.len() >= MAX_NAMES {
            break;
        }
    }
    (out, "")
}
