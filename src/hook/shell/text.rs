//! Python's string semantics, where the grammar depends on them: what counts
//! as whitespace, what `strip` and `split` remove, and a code-point cursor that
//! answers in byte offsets.

/// `str.isspace()` for one character: Unicode's `White_Space`, plus the four
/// information separators U+001C to U+001F, which Python counts and Rust does not.
pub fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

/// `str.strip()`.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

/// `len(str.split())`: the number of runs of non-whitespace.
pub fn py_split_count(s: &str) -> usize {
    s.split(py_space).filter(|piece| !piece.is_empty()).count()
}

/// `s[a:b]` over byte offsets, empty where the range is not a slice of `s`.
/// Every offset this module computes is a character boundary inside its string,
/// so the fallback is a guard rather than a branch anything takes.
pub fn sub(s: &str, a: usize, b: usize) -> &str {
    s.get(a..b).unwrap_or("")
}

/// `s[a:]` over a byte offset.
pub fn from(s: &str, a: usize) -> &str {
    s.get(a..).unwrap_or("")
}

/// A string indexed the way Python indexes it, by code point, with the byte
/// offset of every code point at hand. The Python algorithms step `i += 1` and
/// `i += 2` over characters; this is what lets them be ported as written and
/// still answer in byte offsets.
pub struct Chars<'a> {
    s: &'a str,
    at: Vec<usize>,
    ch: Vec<char>,
}

impl<'a> Chars<'a> {
    pub fn new(s: &'a str) -> Self {
        let (at, ch) = s.char_indices().unzip();
        Chars { s, at, ch }
    }

    /// The number of code points: Python's `len`.
    pub fn len(&self) -> usize {
        self.ch.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ch.is_empty()
    }

    /// The code point at index `k`.
    pub fn at(&self, k: usize) -> Option<char> {
        self.ch.get(k).copied()
    }

    /// True when the code point at `k` is `c`.
    pub fn is(&self, k: usize, c: char) -> bool {
        self.at(k) == Some(c)
    }

    /// True when the code point at `k` is one of `set`.
    pub fn is_in(&self, k: usize, set: &str) -> bool {
        self.at(k).is_some_and(|c| set.contains(c))
    }

    /// True when the code point at `k` is Python whitespace.
    pub fn is_space(&self, k: usize) -> bool {
        self.at(k).is_some_and(py_space)
    }

    /// The byte offset of code point `k`; the string's length at or past its end,
    /// as a Python slice bound clamps.
    pub fn byte(&self, k: usize) -> usize {
        self.at.get(k).copied().unwrap_or(self.s.len())
    }

    /// The code-point index of byte offset `b`, which must be a boundary; the
    /// length for an offset at or past the end.
    pub fn index(&self, b: usize) -> usize {
        self.at.partition_point(|&x| x < b)
    }

    /// `s[a:b]` over code-point indices.
    pub fn slice(&self, a: usize, b: usize) -> &'a str {
        sub(self.s, self.byte(a), self.byte(b))
    }

    /// The string with every code point whose `blank` entry is true replaced by
    /// as many spaces as it has bytes, so every byte offset still lines up.
    pub fn render(&self, blank: &[bool]) -> String {
        let mut out = String::with_capacity(self.s.len());
        for (k, c) in self.ch.iter().enumerate() {
            if blank.get(k).copied().unwrap_or(false) {
                out.extend(std::iter::repeat_n(' ', c.len_utf8()));
            } else {
                out.push(*c);
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "text_tests.rs"]
mod tests;
