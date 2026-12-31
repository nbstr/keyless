//! Python's `shlex.split(s)`: POSIX mode, no comments, whitespace splitting.
//! `None` where Python raises `ValueError` (an open quote, a trailing escape).

/// `shlex.shlex.whitespace`.
fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// `shlex.split(text)`.
#[must_use]
pub fn split(text: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut token = String::new();
    // A token has begun: `''` is an empty word, not nothing.
    let mut started = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if is_ws(c) {
            if started {
                out.push(std::mem::take(&mut token));
                started = false;
            }
        } else if c == '\\' {
            token.push(chars.next()?);
            started = true;
        } else if c == '\'' {
            started = true;
            loop {
                match chars.next()? {
                    '\'' => break,
                    d => token.push(d),
                }
            }
        } else if c == '"' {
            started = true;
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => {
                        let e = chars.next()?;
                        if e != '"' && e != '\\' {
                            token.push('\\');
                        }
                        token.push(e);
                    }
                    d => token.push(d),
                }
            }
        } else {
            token.push(c);
            started = true;
        }
    }
    if started {
        out.push(token);
    }
    Some(out)
}
