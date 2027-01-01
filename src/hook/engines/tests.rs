//! Selection and discovery, in process.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde_json::json;

use super::{Configured, Found, Mode, Plan, Source, configured_at, discover, plan};

pub fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "keyless-engines-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn the_engine_key_selects_exactly_three_words_and_anything_else_is_the_default() {
    let dir = scratch("select");
    let file = dir.join("hooks.json");
    assert_eq!(configured_at(&file), Configured::Unset);
    for (text, expected) in [
        (r#"{"engine": "python"}"#, Configured::Set(Mode::Python)),
        (r#"{"engine": "shadow"}"#, Configured::Set(Mode::Shadow)),
        (r#"{"engine": "rust"}"#, Configured::Set(Mode::Rust)),
        (
            r#"{"engine": "Rust"}"#,
            Configured::Unrecognized("Rust".into()),
        ),
        (r#"{"engine": 1}"#, Configured::Unrecognized("1".into())),
        (r#"{"enabled": true}"#, Configured::Unset),
        ("{ not json", Configured::Unset),
        ("[]", Configured::Unset),
    ] {
        write(&file, text);
        assert_eq!(configured_at(&file), expected, "{text}");
    }
    assert_eq!(Configured::Unset.mode(), Mode::Python);
    assert_eq!(Configured::Unrecognized("x".into()).mode(), Mode::Python);
    assert_eq!(Configured::Set(Mode::Rust).mode(), Mode::Rust);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn discovery_finds_only_keyless_engine_py_and_the_variable_before_the_receipt() {
    let dir = scratch("discover");
    let (pack, other) = (dir.join("pack"), dir.join("other"));
    let receipt = dir.join("setup-receipt.json");
    // The stub a registration names is never the engine.
    write(&pack.join("hooks/keyless_hook.py"), "stub");
    let found = discover(Some(pack.as_os_str()), &receipt);
    assert_eq!(found.found, None);
    assert_eq!(found.looked, [pack.join("hooks/keyless_engine.py")]);

    write(&pack.join("hooks/keyless_engine.py"), "engine");
    write(&other.join("hooks/keyless_engine.py"), "engine");
    write(
        &receipt,
        &json!({"version": 1, "pack_dir": other}).to_string(),
    );
    let found = discover(Some(pack.as_os_str()), &receipt).found.unwrap();
    assert_eq!(found.path, pack.join("hooks/keyless_engine.py"));
    assert_eq!(found.source, Source::Variable);

    for unset in [None, Some(OsStr::new(""))] {
        let found = discover(unset, &receipt).found.unwrap();
        assert_eq!(found.path, other.join("hooks/keyless_engine.py"));
        assert_eq!(found.source, Source::Receipt);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_relative_pack_dir_is_never_resolved_against_the_working_directory() {
    let dir = scratch("relative");
    let receipt = dir.join("setup-receipt.json");
    // `hooks/keyless_engine.py` exists relative to the crate root, where the
    // tests run, so a relative value resolved against the cwd would find it.
    assert!(Path::new("hooks/keyless_engine.py").is_file());
    assert_eq!(discover(Some(OsStr::new(".")), &receipt).found, None);
    write(&receipt, r#"{"pack_dir": "."}"#);
    assert_eq!(discover(None, &receipt).found, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_receipt_that_does_not_parse_or_lacks_the_key_finds_nothing() {
    let dir = scratch("receipt");
    let receipt = dir.join("setup-receipt.json");
    write(&dir.join("pack/hooks/keyless_engine.py"), "engine");
    let pack = dir.join("pack");
    for text in [
        "{ not json".to_owned(),
        r#"{"version": 1}"#.to_owned(),
        r#"{"pack_dir": ""}"#.to_owned(),
        r#"{"pack_dir": 3}"#.to_owned(),
        // The control: the same file with the key finds the engine.
        json!({"pack_dir": pack}).to_string(),
    ] {
        write(&receipt, &text);
        let expected = text.contains("pack_dir\":\"");
        assert_eq!(discover(None, &receipt).found.is_some(), expected, "{text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_mode_that_needs_python_and_has_none_is_the_rust_engine() {
    let found = Found {
        path: PathBuf::from("/p/hooks/keyless_engine.py"),
        source: Source::Variable,
    };
    assert_eq!(plan(Mode::Python, None), Plan::Rust);
    assert_eq!(plan(Mode::Shadow, None), Plan::Rust);
    assert_eq!(plan(Mode::Rust, Some(&found)), Plan::Rust);
    assert_eq!(
        plan(Mode::Python, Some(&found)),
        Plan::Python(found.path.clone())
    );
    assert_eq!(
        plan(Mode::Shadow, Some(&found)),
        Plan::Shadow(found.path.clone())
    );
}

#[test]
fn the_registered_limit_travels_to_python_as_seconds_it_reads_back_exactly() {
    for ms in [1, 999, 10_000, 60_000, 60_001, 86_400_000] {
        let text = super::python::seconds(ms);
        assert_eq!(
            crate::hook::deadline::registered_ms(Some(&text)),
            ms,
            "{text}"
        );
    }
}
