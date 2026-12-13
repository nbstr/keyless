//! Python counts a string in code points and the Rust grammar counts it in
//! bytes, and Python blanks a character with one space where the Rust grammar
//! blanks it with one space per byte. These are the only two representation
//! differences the module documents, and these functions are the only place the
//! harness bridges them. Nothing else is converted: every other difference is a
//! disagreement.

/// The byte offset of code-point index `k` in `s`. Past the end, Python's
/// arguments can still name an index (`_arithmetic_end(text, len + 1)`), and
/// it maps one byte per code point beyond the end.
pub fn byte_of(s: &str, k: i64) -> Option<usize> {
    let k = usize::try_from(k).ok()?;
    let n = s.chars().count();
    if k >= n {
        return Some(s.len() + (k - n));
    }
    s.char_indices().nth(k).map(|(b, _)| b)
}

/// The code-point index of byte offset `b` in `s`, which must be a boundary.
/// `None` for an offset inside a character: the grammar never returns one,
/// and the harness reports it as a disagreement rather than rounding it.
pub fn char_of(s: &str, b: usize) -> Option<i64> {
    if b > s.len() {
        return i64::try_from(s.chars().count() + (b - s.len())).ok();
    }
    if !s.is_char_boundary(b) {
        return None;
    }
    i64::try_from(s.get(..b)?.chars().count()).ok()
}

/// A Rust view of `raw` in Python's spelling: each character either kept, or
/// blanked to one space. `None` when the Rust view is not one of those two
/// things at some character, which is a disagreement in its own right.
pub fn py_view(raw: &str, view: &str) -> Option<String> {
    if raw.len() != view.len() {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    for (b, c) in raw.char_indices() {
        let piece = view.get(b..b + c.len_utf8())?;
        let mut buf = [0u8; 4];
        if piece == c.encode_utf8(&mut buf) {
            out.push(c);
        } else if piece.bytes().all(|x| x == b' ') {
            out.push(' ');
        } else {
            return None;
        }
    }
    Some(out)
}
