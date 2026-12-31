//! One entry's limit: how long its guard judges a call before it refuses it,
//! against how long Claude Code waits for it.
//!
//! The engine refuses a call it has not judged at four fifths of the limit its
//! command names with `--registered-timeout`, and an entry without the flag is
//! the old 10-second registration (`src/hook/deadline.rs`). Claude Code lets a
//! call through once the entry's `timeout` passes, so the refusal has to come
//! first.

use crate::hook::deadline::{FLAG, SETUP_REGISTERED_MS, deadline_ms, registered_ms};

use super::entries::{Entry, words};

/// What one entry's limit came to.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Limit {
    /// The limit setup registers, or a longer one, and the guard refuses
    /// before the timeout.
    Current,
    /// The guard refuses at `deadline_ms`, after the harness stops waiting at
    /// `timeout_ms`, so a slow call runs unjudged.
    Outrun { deadline_ms: u64, timeout_ms: u64 },
    /// An older registration: the guard refuses whatever it cannot judge in
    /// `deadline_ms`. `flagged` is whether the command names a limit at all.
    Old {
        registered_ms: u64,
        deadline_ms: u64,
        timeout_ms: Option<u64>,
        flagged: bool,
    },
}

/// The value of the last `--registered-timeout` in the command, if any.
fn flag_value(command: &str) -> Option<Option<String>> {
    let mut found = None;
    let mut all = words(command).into_iter();
    while let Some(word) = all.next() {
        if word == FLAG {
            found = Some(all.next());
        } else if let Some(value) = word.strip_prefix(FLAG).and_then(|r| r.strip_prefix('=')) {
            found = Some(Some(value.to_owned()));
        }
    }
    found
}

/// Seconds to whole milliseconds, for a timeout that is a positive number.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn millis(seconds: f64) -> Option<u64> {
    let ms = (seconds * 1000.0).floor();
    // A year in milliseconds: past any timeout anyone registers, and exact.
    if !(1.0..=31_536_000_000.0).contains(&ms) {
        return None;
    }
    // In range by the test above, and whole by `floor`.
    Some(ms as u64)
}

/// Judge one entry's limit.
pub(super) fn limit(entry: &Entry) -> Limit {
    let flag = flag_value(&entry.command);
    let registered = registered_ms(flag.clone().flatten().as_deref());
    let deadline = deadline_ms(registered);
    let timeout = entry.timeout.and_then(millis);
    if let Some(timeout_ms) = timeout
        && deadline >= timeout_ms
    {
        return Limit::Outrun {
            deadline_ms: deadline,
            timeout_ms,
        };
    }
    if registered < SETUP_REGISTERED_MS || timeout.is_some_and(|t| t < SETUP_REGISTERED_MS) {
        return Limit::Old {
            registered_ms: registered,
            deadline_ms: deadline,
            timeout_ms: timeout,
            flagged: flag.is_some(),
        };
    }
    Limit::Current
}

#[cfg(test)]
mod tests {
    use super::{Entry, Limit, limit};

    fn entry(command: &str, timeout: Option<f64>) -> Entry {
        Entry {
            event: "PreToolUse".to_owned(),
            command: command.to_owned(),
            timeout,
        }
    }

    #[test]
    fn the_entry_setup_writes_is_current() {
        let current = entry(
            "python3 /k/keyless_hook.py --registered-timeout 60",
            Some(60.0),
        );
        assert_eq!(limit(&current), Limit::Current);
        let longer = entry(
            "python3 /k/keyless_hook.py --registered-timeout=120",
            Some(120.0),
        );
        assert_eq!(limit(&longer), Limit::Current);
        // No timeout is the harness's own default, which doctor does not know.
        let untimed = entry("python3 /k/keyless_hook.py --registered-timeout 60", None);
        assert_eq!(limit(&untimed), Limit::Current);
    }

    #[test]
    fn the_old_ten_second_entry_refuses_at_eight_and_needs_setup() {
        assert_eq!(
            limit(&entry("python3 /k/keyless_hook.py", Some(10.0))),
            Limit::Old {
                registered_ms: 10_000,
                deadline_ms: 8_000,
                timeout_ms: Some(10_000),
                flagged: false,
            }
        );
        // The timeout raised and the flag missing, as setup leaves a shell
        // program: still the old deadline.
        assert_eq!(
            limit(&entry(r#"w=x; exec "$w" /k/keyless_hook.py"#, Some(60.0))),
            Limit::Old {
                registered_ms: 10_000,
                deadline_ms: 8_000,
                timeout_ms: Some(60_000),
                flagged: false,
            }
        );
        assert!(matches!(
            limit(&entry(
                "python3 /k/keyless_hook.py --registered-timeout 30",
                Some(30.0)
            )),
            Limit::Old {
                registered_ms: 30_000,
                flagged: true,
                ..
            }
        ));
    }

    #[test]
    fn a_limit_past_the_timeout_is_outrun() {
        assert_eq!(
            limit(&entry(
                "python3 /k/keyless_hook.py --registered-timeout 60",
                Some(10.0)
            )),
            Limit::Outrun {
                deadline_ms: 48_000,
                timeout_ms: 10_000,
            }
        );
        // A timeout under the old deadline outruns even the old entry.
        assert_eq!(
            limit(&entry("python3 /k/keyless_hook.py", Some(5.0))),
            Limit::Outrun {
                deadline_ms: 8_000,
                timeout_ms: 5_000,
            }
        );
        // The deadline exactly at the timeout is a race the harness can win.
        assert!(matches!(
            limit(&entry("python3 /k/keyless_hook.py", Some(8.0))),
            Limit::Outrun { .. }
        ));
    }
}
