//! Reading a settings file down to the handlers that run the Python pack, and
//! splitting one command line into the words a shell would see.

use super::MARKER;

pub(super) use crate::cmd::setup::register::words::words;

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

#[cfg(test)]
mod tests {
    use super::entries;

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
}
