//! Backslash escapes, decoded as CPython decodes a non-raw literal.
//!
//! `\<newline>` vanishes; `\\ \' \" \a \b \f \n \r \t \v` are the usual
//! characters; one to three octal digits are a code point (a byte, wrapped, in
//! `bytes`); `\x` takes exactly two hex digits; in a `str`, `\u` four and `\U`
//! eight. Any other backslash stays, with the character after it.
//!
//! Two escapes CPython accepts are refused here, so the program reads as not
//! parsing and `writes` answers True: `\N{name}`, which needs the Unicode name
//! table, and a `\u`/`\U` surrogate, which Python keeps as a lone code point a
//! Rust `String` cannot hold.

use super::token::Bad;

/// The value of a literal body; for `bytes` only its validity matters.
///
/// # Errors
///
/// `Bad` for a truncated `\x`/`\u`/`\U`, a code point past U+10FFFF, and the two
/// refusals in the module doc. A lone backslash at the very end is kept.
pub fn decode(body: &str, bytes: bool) -> Result<String, Bad> {
    if !body.contains('\\') {
        return Ok(body.to_owned());
    }
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(next) = chars.next() else {
            // Only f-string text ends in a lone backslash, cut off before the
            // brace it precedes; Python keeps it.
            out.push('\\');
            break;
        };
        match next {
            '\n' => {}
            '\\' | '\'' | '"' => out.push(next),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            '0'..='7' => {
                let mut value = next.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    match chars.peek().and_then(|d| d.to_digit(8)) {
                        Some(d) => {
                            value = value * 8 + d;
                            chars.next();
                        }
                        None => break,
                    }
                }
                if bytes {
                    value &= 0xff;
                }
                out.push(char::from_u32(value).ok_or(Bad)?);
            }
            'x' => out.push(hex(&mut chars, 2)?),
            'u' if !bytes => out.push(hex(&mut chars, 4)?),
            'U' if !bytes => out.push(hex(&mut chars, 8)?),
            'N' if !bytes => return Err(Bad),
            _ => {
                out.push('\\');
                out.push(next);
            }
        }
    }
    Ok(out)
}

/// Exactly `n` hex digits as one code point; a surrogate or a value past
/// U+10FFFF is refused, as `char::from_u32` refuses both.
fn hex(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, n: usize) -> Result<char, Bad> {
    let mut value: u32 = 0;
    for _ in 0..n {
        let digit = chars.next().and_then(|d| d.to_digit(16)).ok_or(Bad)?;
        value = value.checked_mul(16).ok_or(Bad)? + digit;
    }
    char::from_u32(value).ok_or(Bad)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "escape_tests.rs"]
mod tests;
