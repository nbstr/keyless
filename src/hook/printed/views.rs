//! The views `printed_texts` reads a text through, each the same length as the
//! text: here-documents gone, a redirect's `&` taken off, each substitution one
//! opaque word.

use super::redirects;
use crate::hook::shell::lookarounds::heredoc_opens;
use crate::hook::shell::{executed_view, strip_heredocs, stripped, substitution_spans};

/// `_without_heredocs`: `text` with here-document bodies AND their openers
/// blanked, length kept. Every later view asks for the here-documents again,
/// and with no opener left there are none.
pub(super) fn without_heredocs(text: &str) -> String {
    if !text.contains("<<") {
        return text.to_owned();
    }
    let body = strip_heredocs(text);
    let mut out = body.clone().into_bytes();
    for m in heredoc_opens(&body) {
        for byte in out.iter_mut().take(m.end).skip(m.start) {
            *byte = b' ';
        }
    }
    String::from_utf8(out).unwrap_or(body)
}

/// `_whole_redirects`: `text` with each `&` that belongs to a redirect taken
/// off, length kept. The statement split cuts at every `&`, which would end the
/// statement, and its pipeline, inside `2>&1 |`.
pub(super) fn whole_redirects(text: &str) -> String {
    if !text.contains('&') {
        return text.to_owned();
    }
    let view = stripped(text);
    let mut out = text.as_bytes().to_vec();
    for (start, end) in redirects::duplications(&view) {
        for byte in out.iter_mut().take(end).skip(start) {
            *byte = b' ';
        }
    }
    let v = view.as_bytes();
    for (i, &c) in v.iter().enumerate() {
        if c != b'&' {
            continue;
        }
        let before = i.checked_sub(1).and_then(|k| v.get(k)).copied();
        let before2 = i.checked_sub(2).and_then(|k| v.get(k)).copied();
        if (v.get(i + 1) == Some(&b'>') || (before == Some(b'|') && before2 != Some(b'|')))
            && let Some(byte) = out.get_mut(i)
        {
            *byte = b' ';
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

/// `_opaque`: `text` with each substitution read as one opaque word, and their
/// body spans. The length is kept, so every offset holds. A payload that hands
/// an interpreter a substitution loses it here, which is the silent direction.
pub(super) fn opaque(text: &str) -> (String, Vec<(usize, usize)>) {
    if !text.contains("$(") && !text.contains('`') {
        return (text.to_owned(), Vec::new());
    }
    let mut out = text.as_bytes().to_vec();
    let mut spans = Vec::new();
    for (a, b, backquoted) in substitution_spans(&executed_view(text)) {
        let start = a.saturating_sub(if backquoted { 1 } else { 2 });
        let end = (b + 1).min(text.len());
        for (k, byte) in out.iter_mut().enumerate().take(end).skip(start) {
            *byte = if k == start { b'$' } else { b'X' };
        }
        spans.push((a, b));
    }
    let base = String::from_utf8(out).unwrap_or_else(|_| text.to_owned());
    (base, spans)
}

/// `_outermost`: the statements themselves, without `statement_spans`'
/// alternate readings of a wrapped head, which are suffixes of the statement
/// before them.
pub(super) fn outermost(spans: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &(a, b) in spans {
        if out.last().is_none_or(|&(_, end)| a >= end) {
            out.push((a, b));
        }
    }
    out
}
