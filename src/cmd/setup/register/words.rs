//! A command line as the shell splits it, and a word written so the shell
//! reads it back as itself.

/// Split a command line into words the way a POSIX shell does for the forms a
/// registration uses: whitespace, single quotes, double quotes, backslashes.
///
/// An unterminated quote falls back to plain whitespace splitting, as
/// `hooks/install.py` does, so a malformed command still yields its words.
pub(crate) fn words(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(inner) => word.push(inner),
                        None => return command.split_whitespace().map(str::to_owned).collect(),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(escaped @ ('"' | '\\' | '$' | '`')) => word.push(escaped),
                            Some(other) => {
                                word.push('\\');
                                word.push(other);
                            }
                            None => {
                                return command.split_whitespace().map(str::to_owned).collect();
                            }
                        },
                        Some(inner) => word.push(inner),
                        None => return command.split_whitespace().map(str::to_owned).collect(),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(escaped) = chars.next() {
                    word.push(escaped);
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        out.push(word);
    }
    out
}

/// `word` as one shell word: bare when every character is one no shell treats
/// specially, single-quoted otherwise, with an embedded `'` closed, escaped
/// and reopened.
pub(crate) fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._+-@%:,=".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::{quote, words};

    #[test]
    fn words_follow_shell_quoting() {
        assert_eq!(words("python3  /a/b.py"), ["python3", "/a/b.py"]);
        assert_eq!(words(r#"python3 "/a b/c.py""#), ["python3", "/a b/c.py"]);
        assert_eq!(words(r"python3 /a\ b/c.py"), ["python3", "/a b/c.py"]);
        assert_eq!(words(r#"x "q\"d""#), ["x", "q\"d"]);
        assert_eq!(words("x ''"), ["x", ""]);
        // An unterminated quote falls back to whitespace, as install.py does.
        assert_eq!(words("python3 '/a/b.py"), ["python3", "'/a/b.py"]);
    }

    #[test]
    fn a_quoted_word_splits_back_to_itself() {
        for word in [
            "/opt/homebrew/bin/keyless",
            "/Users/a b/.cargo/bin/keyless",
            "/x/it's/keyless",
            "/x/$HOME/`k`",
            "",
        ] {
            assert_eq!(words(&quote(word)), [word], "{word}");
        }
        assert_eq!(quote("/usr/local/bin/keyless"), "/usr/local/bin/keyless");
    }
}
