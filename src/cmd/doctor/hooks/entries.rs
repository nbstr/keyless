//! Reading a settings file down to the handlers that run the Python pack, and
//! splitting one command line into the words a shell would see.

use super::MARKER;

/// One registered handler whose command names the Python pack.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Entry {
    /// The settings key it is registered under, `PreToolUse` and the like.
    pub(super) event: String,
    /// The command exactly as the settings file holds it.
    pub(super) command: String,
    /// The handler's `timeout` in seconds, when it is a number. `None` leaves
    /// the harness's own default, which doctor does not know.
    pub(super) timeout: Option<f64>,
}

/// Every handler under `hooks.<event>[].hooks[]` whose `command` names the pack.
///
/// # Errors
///
/// The text is not JSON. Every other shape that is not a registration — a
/// missing `hooks` key, a group that is not an object, a command that is not a
/// string — is skipped rather than refused: it is not a keyless entry.
pub(super) fn entries(text: &str) -> Result<Vec<Entry>, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    let Some(events) = value.get("hooks").and_then(serde_json::Value::as_object) else {
        return Ok(found);
    };
    for (event, groups) in events {
        let groups = groups.as_array().map(Vec::as_slice).unwrap_or_default();
        for group in groups {
            let handlers = group
                .get("hooks")
                .and_then(serde_json::Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default();
            for handler in handlers {
                if let Some(command) = handler.get("command").and_then(serde_json::Value::as_str)
                    && command.contains(MARKER)
                {
                    found.push(Entry {
                        event: event.clone(),
                        command: command.to_owned(),
                        timeout: handler.get("timeout").and_then(serde_json::Value::as_f64),
                    });
                }
            }
        }
    }
    Ok(found)
}

/// Split a command line into words the way a POSIX shell does for the forms a
/// registration uses: whitespace, single quotes, double quotes, backslashes.
///
/// An unterminated quote falls back to plain whitespace splitting, as
/// `hooks/install.py` does, so a malformed command still yields its words.
pub(super) fn words(command: &str) -> Vec<String> {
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

#[cfg(test)]
mod tests {
    use super::{entries, words};

    #[test]
    fn entries_skip_shapes_that_are_not_registrations() {
        let text = r#"{"hooks": {
            "PreToolUse": [
                {"hooks": [{"command": "python3 /a/keyless_hook.py"}, {"command": 7}, "x"]},
                "not a group"
            ],
            "PostToolUse": {"not": "an array"},
            "Stop": [{"hooks": [{"command": "python3 /b/keyless_hook.py"}]}]
        }}"#;
        let found = entries(text).expect("json");
        let events: Vec<&str> = found.iter().map(|entry| entry.event.as_str()).collect();
        assert_eq!(events, ["PreToolUse", "Stop"]);
        assert_eq!(found[0].timeout, None);
        let timed = entries(
            r#"{"hooks": {"PreToolUse": [{"hooks": [
                {"command": "python3 /a/keyless_hook.py", "timeout": 60},
                {"command": "python3 /b/keyless_hook.py", "timeout": "60"}
            ]}]}}"#,
        )
        .expect("json");
        let timeouts: Vec<Option<f64>> = timed.iter().map(|entry| entry.timeout).collect();
        assert_eq!(timeouts, [Some(60.0), None]);
        assert!(entries("[1, 2]").expect("json").is_empty());
        assert!(entries("{").is_err());
    }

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
}
