//! Arbitrary strings through the ported path functions. A panic is a finding;
//! what each returns is held to Python by `tests/hook_paths.rs`.
//!
//!     cargo +nightly fuzz run hook_paths

#![no_main]

use keyless::hook::config::Config;
use keyless::hook::pyos::{self, Host};
use keyless::hook::{scriptpaths, secretpaths, targets};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|bytes: &[u8]| {
    let text = String::from_utf8_lossy(bytes);
    let (candidate, pattern) = text.split_once('\u{0}').unwrap_or((&text, "*"));
    let host = Host {
        home_var: Some("/nonexistent-home".to_owned()),
        cwd: Some("/nonexistent-cwd".to_owned()),
    };
    let cfg = Config::default();
    for cwd in ["/nonexistent-cwd", candidate, ""] {
        let _ = secretpaths::expansions_spanned(candidate, cwd, false, &host);
        let _ = secretpaths::resolve(candidate, cwd, &host);
        let _ = secretpaths::is_protected(candidate, cwd, &cfg.protected, &cfg.allowed, false, &host);
        let _ = secretpaths::is_allowed(
            candidate,
            cwd,
            &[Value::String(pattern.to_owned())],
            false,
            &host,
        );
        let _ = scriptpaths::resolve(candidate, cwd, &host);
    }
    let _ = targets::reader_class(candidate);
    let _ = pyos::fnmatch(candidate, pattern);
    let _ = pyos::normpath(candidate);
    let _ = pyos::splitext(candidate);
    let _ = pyos::expanduser(candidate, &host);
});
