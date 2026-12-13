//! Arbitrary bytes, read as UTF-8, through every function of the shell
//! grammar. A panic, a view that is not a same-length blanking of its text, or
//! an offset that is not a character boundary is a finding.
//!
//!     cargo +nightly fuzz run shell_grammar
//!
//! `tests/hook_grammar_fuzz.rs` is the same drive from a fixed seed in every
//! `cargo test`; this is the campaign.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/hook_grammar_support/drive.rs"]
mod drive;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(text) = std::str::from_utf8(bytes) {
        drive::everything(text);
    }
});
