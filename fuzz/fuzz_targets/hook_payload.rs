//! Arbitrary bytes as a hook payload, through the parser, every registered
//! check and the renderer. A panic, output that is not one JSON object, or an
//! `allow` is a finding.
//!
//!     cargo +nightly fuzz run hook_payload

#![no_main]

use keyless::hook::adapter::{Adapter, ClaudeCode};
use keyless::hook::config::Config;
use keyless::hook::decisions::{Row, Sink};
use keyless::hook::engine::{Context, evaluate};
use keyless::hook::event::Event;
use keyless::hook::registry::CHECKS;
use libfuzzer_sys::fuzz_target;

struct Discard;
impl Sink for Discard {
    fn record(&self, _: &Row) {}
}

fuzz_target!(|stdin: &[u8]| {
    for event in [Event::PreToolUse, Event::PostToolUse] {
        let Some(call) = ClaudeCode.parse(event, stdin) else {
            continue;
        };
        let verdict = evaluate(
            &call,
            &Config::default(),
            &Context {
                observe: false,
                capabilities: ClaudeCode.capabilities(),
                checks: CHECKS,
                log: &Discard,
            },
        );
        if let Some(bytes) = ClaudeCode.render(&call, &verdict) {
            let out: serde_json::Value = serde_json::from_slice(&bytes).expect("one JSON object");
            assert!(out.is_object());
            assert_ne!(out["hookSpecificOutput"]["permissionDecision"], "allow");
        }
    }
});
