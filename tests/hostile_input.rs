//! Hostile input that ends the run before any store is asked.
//!
//! [`hostile`](../hostile.rs) carries the threat model every case here answers
//! to, and [`support::within`] is why none of them can hang the suite rather
//! than fail. What is particular to this group is WHEN the attack lands: the
//! argument list and the config file are both read before a single backend is
//! consulted, so a refusal at this stage is a `keyless run` that never reaches
//! its spawn — the shape the README's Rule 1 forbids, reached without an
//! attacker having to touch a secret at all.
//!
//! The sections below are in the order the run executes them, and they carry no
//! numbers: the numbering this group was split out of put the argv stage, which
//! is the earliest thing that happens, sixth.

mod support;

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use keyless::config::{Config, MAX_TIMEOUT_MS};

use support::{PATIENCE, scratch, within};

// -------------------------------------------------------------------------
// Parse: an argument clap refuses before `keyless` has any say.
// -------------------------------------------------------------------------

#[test]
fn a_secret_flag_that_is_not_utf8_degrades_instead_of_exiting_2() {
    within(
        PATIENCE,
        "a_secret_flag_that_is_not_utf8_degrades_instead_of_exiting_2",
        || {
            // `-s` was a `Vec<String>`, so clap rejected non-UTF-8 bytes and exited 2 —
            // a third way out with no child, decided before `dispatch` ran, while a
            // perfectly runnable command sat after the `--`.
            use std::os::unix::ffi::OsStringExt as _;

            let dir = scratch("secret-not-utf8");
            let marker = dir.join("witness");
            let config = dir.join("config.json");
            std::fs::write(&config, br#"{"stores":{"keychain":{"enabled":false}}}"#)
                .expect("write config");

            let output = std::process::Command::new(env!("CARGO_BIN_EXE_keyless"))
                .arg("--config")
                .arg(&config)
                .arg("--no-audit")
                .arg("run")
                .arg("-s")
                .arg(OsString::from_vec(vec![0x41, 0xff, 0xfe, 0x42]))
                .arg("--")
                .arg("/bin/sh")
                .arg("-c")
                .arg("printf ran > \"$1\"; exit 33")
                .arg("sh")
                .arg(&marker)
                .output()
                .expect("the binary must run");

            assert_eq!(
                std::fs::read_to_string(&marker).ok().as_deref(),
                Some("ran"),
                "the child never ran; stderr was {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                output.status.code(),
                Some(33),
                "the child's exit code must come back, not clap's 2"
            );
        },
    );
}

// -------------------------------------------------------------------------
// Load: the config file is not a file.
// -------------------------------------------------------------------------

#[test]
fn a_config_that_is_a_fifo_with_no_writer_does_not_hang_the_load() {
    within(
        Duration::from_secs(10),
        "a_config_that_is_a_fifo_with_no_writer_does_not_hang_the_load",
        || {
            // `fs::read_to_string` on a writerless FIFO blocks in `open`, forever. The
            // config is read before anything else, so this is a `keyless run` that never
            // reaches its spawn and never prints a word. Measured: killed at 20 s.
            let dir = scratch("config-fifo");
            let fifo = dir.join("config.json");
            let made = std::process::Command::new("/usr/bin/mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo must run");
            assert!(made.success(), "the fixture needs a FIFO");

            let load = Config::load(&fifo);

            assert!(load.problem.is_some(), "a FIFO must be reported, not read");
            assert!(!load.loaded);
            // The defaults, so the run continues with a usable config.
            assert!(load.config.secrets.is_empty());
        },
    );
}

#[test]
fn a_config_that_is_a_character_device_is_refused_rather_than_read() {
    within(
        Duration::from_secs(10),
        "a_config_that_is_a_character_device_is_refused_rather_than_read",
        || {
            // `/dev/zero` reads successfully and never ends. With no bound this is not
            // a hang that looks like a hang: memory climbs until the kernel intervenes.
            // Measured: 19.9 s to an out-of-memory kill, no child.
            let load = Config::load(Path::new("/dev/zero"));
            let problem = load.problem.expect("a character device must be refused");
            assert!(
                problem.to_string().contains("not a regular file"),
                "the reason must name the cause: {problem}"
            );
            assert!(load.config.secrets.is_empty());
        },
    );
}

#[test]
fn a_config_over_the_cap_is_refused_and_the_defaults_still_load() {
    within(
        PATIENCE,
        "a_config_over_the_cap_is_refused_and_the_defaults_still_load",
        || {
            let dir = scratch("config-too-big");
            let path = dir.join("config.json");
            std::fs::write(&path, vec![b'x'; 2 * 1024 * 1024]).expect("write a big file");
            let load = Config::load(&path);
            let problem = load.problem.expect("over the cap must be refused");
            assert!(problem.to_string().contains("cap"), "{problem}");
        },
    );
}

#[test]
fn the_ordinary_config_still_loads_unchanged() {
    within(
        PATIENCE,
        "the_ordinary_config_still_loads_unchanged",
        || {
            // The negative control for the three above. Without it, a `read_config_file`
            // that refused everything would pass all of them.
            let dir = scratch("config-ordinary");
            let path = dir.join("config.json");
            std::fs::write(&path, br#"{"secrets":{"DECOY":{}}}"#).expect("write config");
            let load = Config::load(&path);
            assert!(load.problem.is_none(), "{:?}", load.problem);
            assert!(load.loaded);
            assert!(load.config.secrets.contains_key("DECOY"));
        },
    );
}

// -------------------------------------------------------------------------
// Read: a number the config names, and the bound it is held to.
// -------------------------------------------------------------------------

#[test]
fn a_daemon_timeout_from_config_is_clamped() {
    within(PATIENCE, "a_daemon_timeout_from_config_is_clamped", || {
        // `stores.daemon.timeout_ms` had no upper bound, so a config could name a
        // day. A config is not a trusted input — `--config` and `KEYLESS_CONFIG`
        // both name one — and an unbounded deadline is a wedged terminal written as
        // a number.
        let parsed: Config = serde_json::from_str(
            r#"{"stores":{"daemon":{"enabled":true,"socket":"/tmp/d.sock","timeout_ms":86400000}}}"#,
        )
        .expect("valid config");
        assert_eq!(
            parsed.stores.daemon.timeout(),
            Duration::from_millis(MAX_TIMEOUT_MS)
        );

        // The negative control: a sane value is untouched.
        let sane: Config = serde_json::from_str(
            r#"{"stores":{"daemon":{"enabled":true,"socket":"/tmp/d.sock","timeout_ms":750}}}"#,
        )
        .expect("valid config");
        assert_eq!(sane.stores.daemon.timeout(), Duration::from_millis(750));
    });
}
