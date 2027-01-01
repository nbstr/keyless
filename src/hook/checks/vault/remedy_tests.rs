//! The vault gates never offer the file allow-list as their remedy, because no
//! row in `vault_verbs` or `vendor_runners` reads it: each names the key whose
//! row it matched instead, and a config that allows every path changes neither
//! verdict.

use serde_json::json;

use super::*;
use crate::hook::secretpaths::ALLOW_LIST_REMEDY;

/// An allow-list that exempts every path, by every spelling of "all".
fn allowing_everything() -> Config {
    Config {
        allowed: vec![json!("*"), json!("/*"), json!("**")],
        ..Config::default()
    }
}

fn names_its_own_key_and_never_the_allow_list(message: &str, key: &str) {
    assert!(
        message.contains(&format!("is in `{key}` in ~/.config/keyless/hooks.json")),
        "{message}"
    );
    assert!(!message.contains(ALLOW_LIST_REMEDY), "{message}");
    assert!(!message.contains("allowed_add"), "{message}");
    assert!(!message.contains("add it to `allowed`"), "{message}");
    assert!(
        message.contains("so putting this command there changes nothing."),
        "{message}"
    );
}

#[test]
fn kl_vault_names_vault_verbs_and_not_the_allow_list() {
    let (message, _) = vault("op read op://v/i/f", &Config::default()).unwrap();
    names_its_own_key_and_never_the_allow_list(&message, "vault_verbs");
}

#[test]
fn kl_runner_names_vendor_runners_and_not_the_allow_list() {
    let (message, _) = runner("infisical run --env=prod -- npm start", &Config::default()).unwrap();
    names_its_own_key_and_never_the_allow_list(&message, "vendor_runners");
}

#[test]
fn an_allow_list_that_exempts_every_path_refuses_both_the_same() {
    let cfg = allowing_everything();
    let plain = Config::default();
    assert_eq!(
        vault("op read op://v/i/f", &cfg),
        vault("op read op://v/i/f", &plain)
    );
    assert!(vault("op read op://v/i/f", &cfg).is_some());
    let cmd = "infisical run --env=prod -- npm start";
    assert_eq!(runner(cmd, &cfg), runner(cmd, &plain));
    assert!(runner(cmd, &cfg).is_some());
}

/// The refusals say no row here reads the allow list; this holds them to it.
/// Every source file of the vault arm, and the scan under it, is read for a
/// reach into `allowed` — the list itself, or either function that consults it.
#[test]
fn no_file_of_the_vault_arm_reaches_the_allow_list() {
    let sources = [
        ("vault_cli.rs", include_str!("vault_cli.rs")),
        ("vendor_runner.rs", include_str!("vendor_runner.rs")),
        ("table.rs", include_str!("table.rs")),
        ("mod.rs", include_str!("mod.rs")),
        ("vaultscan/mod.rs", include_str!("../../vaultscan/mod.rs")),
        (
            "vaultscan/functions.rs",
            include_str!("../../vaultscan/functions.rs"),
        ),
        ("vaultscan/kept.rs", include_str!("../../vaultscan/kept.rs")),
        (
            "vaultscan/texts.rs",
            include_str!("../../vaultscan/texts.rs"),
        ),
        (
            "vaultscan/verbs.rs",
            include_str!("../../vaultscan/verbs.rs"),
        ),
        (
            "vaultscan/piped/mod.rs",
            include_str!("../../vaultscan/piped/mod.rs"),
        ),
        (
            "vaultscan/piped/printer.rs",
            include_str!("../../vaultscan/piped/printer.rs"),
        ),
        (
            "vaultscan/seal/mod.rs",
            include_str!("../../vaultscan/seal/mod.rs"),
        ),
        (
            "vaultscan/seal/escapes.rs",
            include_str!("../../vaultscan/seal/escapes.rs"),
        ),
    ];
    for (name, text) in sources {
        for reach in ["cfg.allowed", ".allowed", "is_allowed", "is_protected"] {
            assert!(!text.contains(reach), "{name} names `{reach}`");
        }
    }
}
