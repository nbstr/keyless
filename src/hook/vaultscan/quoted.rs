//! A word in `$'…'` or `$"…"`, as the program it is handed receives it.
//!
//! `alias s=$'op read x'` defines what `alias s='op read x'` defines, and
//! `$'a\nb'` holds the newline that makes two commands of it. This is
//! `dollar_quotes.quoted_text`, which the vault scan reads an alias body
//! through.
//!
//! debt: a copy of a grammar function, which `shellview` also reads through and
//!       the shell lane will port into `src/hook/shell/`. Upgrade trigger: that
//!       port lands; the scan then calls it and this file goes.

use crate::hook::shell::text::sub;

/// `_NAMED`: the one-letter escapes.
fn named(c: char) -> Option<char> {
    Some(match c {
        'n' => '\n',
        't' => '\t',
        'r' => '\r',
        'a' => '\u{7}',
        'b' => '\u{8}',
        'e' | 'E' => '\u{1b}',
        'f' => '\u{c}',
        'v' => '\u{b}',
        _ => return None,
    })
}

/// Up to `max` characters of `rest` that satisfy `ok`, as a string.
fn run_of(rest: &[char], max: usize, ok: impl Fn(char) -> bool) -> String {
    rest.iter().take(max).take_while(|c| ok(**c)).collect()
}

/// `_ESCAPE.sub(_decoded, body)`: ANSI-C escapes decoded as bash decodes them.
fn decode(body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let Some(&next) = chars.get(i + 1).filter(|_| c == '\\') else {
            out.push(c);
            i += 1;
            continue;
        };
        let rest = chars.get(i + 2..).unwrap_or_default();
        let hex = |max: usize| run_of(rest, max, |c| c.is_ascii_hexdigit());
        let digits = match next {
            'x' => Some(hex(2)),
            'u' => Some(hex(4)),
            'U' => Some(hex(8)),
            _ => None,
        };
        if let Some(digits) = digits.filter(|d| !d.is_empty()) {
            let whole: String = chars
                .get(i..i + 2 + digits.len())
                .unwrap_or_default()
                .iter()
                .collect();
            match u32::from_str_radix(&digits, 16)
                .ok()
                .and_then(char::from_u32)
            {
                Some(ch) => out.push(ch),
                None => out.push_str(&whole),
            }
            i += 2 + digits.len();
            continue;
        }
        let octal: String = chars
            .get(i + 1..)
            .unwrap_or_default()
            .iter()
            .take(3)
            .take_while(|c| ('0'..='7').contains(*c))
            .collect();
        if !octal.is_empty() {
            let code = u32::from_str_radix(&octal, 8).unwrap_or(0) & 0xFF;
            if let Some(ch) = char::from_u32(code) {
                out.push(ch);
            }
            i += 1 + octal.len();
            continue;
        }
        if next == 'c'
            && let Some(&ctl) = rest.first()
        {
            if let Some(ch) = char::from_u32(u32::from(ctl) & 0x1F) {
                out.push(ch);
            }
            i += 3;
            continue;
        }
        match named(next) {
            Some(ch) => out.push(ch),
            None if "\\'\"?".contains(next) => out.push(next),
            None => {
                out.push('\\');
                out.push(next);
            }
        }
        i += 2;
    }
    out
}

/// `quoted_text`: the text of a word that is ONE quoted string, or `None`. A
/// plain quote keeps its inside as written; `$'…'` has its escapes decoded.
pub fn quoted_text(word: &str) -> Option<String> {
    let chars: Vec<char> = word.chars().collect();
    let (first, last) = (*chars.first()?, *chars.last()?);
    if chars.len() >= 2 && first == last && (first == '\'' || first == '"') {
        return Some(sub(word, 1, word.len() - 1).to_owned());
    }
    let second = *chars.get(1)?;
    if chars.len() >= 3 && first == '$' && second == last {
        let inner = sub(word, 2, word.len() - 1);
        if second == '\'' {
            return Some(decode(inner));
        }
        if second == '"' {
            return Some(inner.to_owned());
        }
    }
    None
}
