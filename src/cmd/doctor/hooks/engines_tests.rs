//! The engine rows over statuses built by hand, and the receipt's `pack_dir`
//! read back by the engines' own discovery.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::cmd::receipt::Receipt;
use crate::cmd::status::Mark;
use crate::hook::engines::shadowlog::Counts;
use crate::hook::engines::status::EngineStatus;
use crate::hook::engines::{Configured, Discovery, Found, Mode, Plan, Source, discover};

use super::rows;

fn status(configured: Configured, found: Option<Found>) -> EngineStatus {
    let mode = configured.mode();
    let plan = match (&found, mode) {
        (Some(f), Mode::Python) => Plan::Python(f.path.clone()),
        (Some(f), Mode::Shadow) => Plan::Shadow(f.path.clone()),
        _ => Plan::Rust,
    };
    EngineStatus {
        configured,
        config_path: PathBuf::from("/cfg/keyless/hooks.json"),
        mode,
        plan,
        python: Discovery {
            found,
            looked: vec![PathBuf::from("/src/keyless/hooks/keyless_engine.py")],
        },
        shadow: None,
        shadow_log: PathBuf::from("/state/keyless/hook-shadow.jsonl"),
    }
}

fn engine() -> Found {
    Found {
        path: PathBuf::from("/src/keyless/hooks/keyless_engine.py"),
        source: Source::Receipt,
    }
}

fn row<'a>(
    rows: &'a [crate::cmd::setup::register::Row],
    subject: &str,
) -> &'a crate::cmd::setup::register::Row {
    rows.iter()
        .find(|r| r.subject == subject)
        .unwrap_or_else(|| panic!("no {subject} row in {rows:#?}"))
}

#[test]
fn the_default_with_an_engine_found_is_python_deciding() {
    let found = rows(&status(Configured::Unset, Some(engine())));
    assert_eq!(row(&found, "engine").state, "proven");
    assert!(
        row(&found, "engine")
            .detail
            .contains("`python`, the default")
    );
    assert!(
        row(&found, "engine")
            .detail
            .contains("the Python engine at /src/keyless/hooks/keyless_engine.py decides")
    );
    assert_eq!(row(&found, "python").state, "proven");
    assert!(
        row(&found, "python")
            .detail
            .contains("found through setup receipt")
    );
    assert!(found.iter().all(|r| !r.mark.is_problem()), "{found:#?}");
}

#[test]
fn python_mode_with_no_engine_found_warns_that_rust_is_deciding() {
    for configured in [
        Configured::Unset,
        Configured::Set(Mode::Python),
        Configured::Set(Mode::Shadow),
    ] {
        let found = rows(&status(configured.clone(), None));
        let python = row(&found, "python");
        assert_eq!(python.mark, Mark::NotSetUp, "{configured:?}");
        assert!(python.detail.starts_with("WARNING:"), "{}", python.detail);
        assert!(
            python.detail.contains("the Rust engine decides every call"),
            "{}",
            python.detail
        );
        assert!(
            python
                .detail
                .contains("/src/keyless/hooks/keyless_engine.py"),
            "{}",
            python.detail
        );
    }
}

#[test]
fn rust_mode_needs_no_python_engine() {
    let found = rows(&status(Configured::Set(Mode::Rust), None));
    assert_eq!(row(&found, "python").mark, Mark::Off);
    assert!(found.iter().all(|r| !r.mark.is_problem()), "{found:#?}");
}

#[test]
fn an_unrecognized_engine_word_is_broken() {
    let found = rows(&status(
        Configured::Unrecognized("pyhton".into()),
        Some(engine()),
    ));
    let engine_row = row(&found, "engine");
    assert_eq!(engine_row.mark, Mark::Broken);
    assert!(
        engine_row.detail.contains("`engine` is `pyhton`"),
        "{}",
        engine_row.detail
    );
}

#[test]
fn the_shadow_counters_are_reported() {
    let mut shadowed = status(Configured::Set(Mode::Shadow), Some(engine()));
    shadowed.shadow = Some(Counts {
        since: "2000-01-01T00:00:00Z".into(),
        last: "2000-01-02T00:00:00Z".into(),
        calls: BTreeMap::from([("PreToolUse".into(), 30), ("PostToolUse".into(), 12)]),
        disagreements: BTreeMap::from([("PreToolUse".into(), 2)]),
    });
    let found = rows(&shadowed);
    let shadow = row(&found, "shadow");
    assert!(
        shadow
            .detail
            .starts_with("42 call(s) compared since 2000-01-01T00:00:00Z (30 PreToolUse)"),
        "{}",
        shadow.detail
    );
    assert!(
        shadow.detail.contains("2 disagreement(s)"),
        "{}",
        shadow.detail
    );
    // Shadow mode with nothing counted yet still gets its row.
    let quiet = rows(&status(Configured::Set(Mode::Shadow), Some(engine())));
    assert!(
        row(&quiet, "shadow")
            .detail
            .starts_with("no call compared yet")
    );
}

#[test]
fn the_receipts_pack_dir_is_what_the_engines_discovery_reads() {
    let dir = std::env::temp_dir().join(format!("keyless-pack-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("hooks")).expect("dir");
    std::fs::write(dir.join("hooks").join("keyless_engine.py"), "").expect("engine");
    let receipt_path = dir.join("setup-receipt.json");
    let receipt = Receipt {
        pack_dir: Some(dir.clone()),
        ..Receipt::default()
    };
    receipt.save(&receipt_path).expect("save");

    let found = discover(None, &receipt_path)
        .found
        .expect("found through the receipt");
    assert_eq!(found.source, Source::Receipt);
    assert_eq!(found.path, dir.join("hooks").join("keyless_engine.py"));
    let _ = std::fs::remove_dir_all(&dir);
}
