//! Arbitrary payloads through the parser, every registered check and the
//! renderer, from a fixed seed, on every run of the suite.
//!
//! `fuzz/fuzz_targets/hook_payload.rs` is the same drive under libFuzzer, for a
//! campaign; this is its floor, which needs no nightly compiler and runs in the
//! gate. Each case must come back without a panic, with output that is one JSON
//! object or nothing, and never `allow`.

use keyless::hook::adapter::{Adapter, ClaudeCode};
use keyless::hook::config::Config;
use keyless::hook::decisions::{Row, Sink};
use keyless::hook::engine::{Context, evaluate};
use keyless::hook::event::Event;
use keyless::hook::registry::CHECKS;
use serde_json::{Map, Value, json};

struct Discard;
impl Sink for Discard {
    fn record(&self, _: &Row) {}
}

/// xorshift64*: deterministic, and enough to wander a payload's shape.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn text(&mut self) -> String {
        const PIECES: [&str; 12] = [
            "", ".env", "cat ", "/", "~", "\"", "\\", "é", "\u{0}", "$(x)", "KEY=", "\n",
        ];
        (0..self.below(6))
            .map(|_| PIECES[self.below(PIECES.len() as u64) as usize])
            .collect()
    }
    fn value(&mut self, depth: u32) -> Value {
        match self.below(if depth > 3 { 5 } else { 7 }) {
            0 => Value::Null,
            1 => json!(self.below(2) == 0),
            2 => json!(self.next() as i64),
            3 => json!(f64::from(self.below(1000) as u32) / 7.0),
            4 => Value::String(self.text()),
            5 => Value::Array((0..self.below(4)).map(|_| self.value(depth + 1)).collect()),
            _ => Value::Object(self.object(depth + 1)),
        }
    }
    fn object(&mut self, depth: u32) -> Map<String, Value> {
        const KEYS: [&str; 10] = [
            "command",
            "file_path",
            "notebook_path",
            "path",
            "content",
            "new_string",
            "old_string",
            "new_source",
            "edits",
            "pattern",
        ];
        (0..self.below(6))
            .map(|_| {
                let key = KEYS[self.below(KEYS.len() as u64) as usize].to_owned();
                (key, self.value(depth))
            })
            .collect()
    }
}

fn drive(stdin: &[u8]) {
    for event in [Event::PreToolUse, Event::PostToolUse] {
        let Some(call) = ClaudeCode.parse(event, stdin) else {
            continue;
        };
        let cfg = Config::default();
        let verdict = evaluate(
            &call,
            &cfg,
            &Context {
                observe: false,
                capabilities: ClaudeCode.capabilities(),
                checks: CHECKS,
                log: &Discard,
            },
        );
        if let Some(bytes) = ClaudeCode.render(&call, &verdict) {
            let out: Value = serde_json::from_slice(&bytes).expect("one JSON object");
            assert!(out.is_object());
            assert_ne!(out["hookSpecificOutput"]["permissionDecision"], "allow");
        }
    }
}

#[test]
fn arbitrary_payloads_never_panic_and_never_allow() {
    let mut rng = Rng(0x6b65_796c_6573_7321);
    const TOOLS: [&str; 8] = [
        "Bash",
        "Read",
        "Write",
        "Edit",
        "MultiEdit",
        "Grep",
        "WebFetch",
        "",
    ];
    const EVENTS: [&str; 3] = ["PreToolUse", "PostToolUse", "Stop"];
    let mut parsed = 0;
    for _ in 0..4000 {
        let mut payload = Map::new();
        payload.insert(
            "hook_event_name".into(),
            json!(EVENTS[rng.below(EVENTS.len() as u64) as usize]),
        );
        payload.insert(
            "tool_name".into(),
            if rng.below(8) == 0 {
                rng.value(0)
            } else {
                json!(TOOLS[rng.below(TOOLS.len() as u64) as usize])
            },
        );
        payload.insert(
            "tool_input".into(),
            if rng.below(8) == 0 {
                rng.value(0)
            } else {
                Value::Object(rng.object(0))
            },
        );
        for key in ["cwd", "session_id", "permission_mode", "tool_response"] {
            if rng.below(2) == 0 {
                payload.insert(key.into(), rng.value(1));
            }
        }
        let text = Value::Object(payload).to_string();
        let bytes = text.as_bytes();
        drive(bytes);
        // And the same payload cut short, which is not JSON at all.
        let cut = rng.below(bytes.len() as u64 + 1) as usize;
        drive(&bytes[..cut]);
        if ClaudeCode.parse(Event::PreToolUse, bytes).is_some() {
            parsed += 1;
        }
    }
    // A generator that never produced a parseable payload tested only the
    // parser's refusal.
    assert!(parsed > 500, "only {parsed} payloads parsed");
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for _ in 0..4000 {
        let bytes: Vec<u8> = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
        drive(&bytes);
    }
}
