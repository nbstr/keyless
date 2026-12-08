use super::{argv, pinned, store_from};
use crate::store::Store;
use crate::store::onepassword::environment::{PROBE_VAR, REFERENCE_SCHEME};
use std::ffi::OsStr;

// -----------------------------------------------------------------------
// The reference, and the invocation that resolves it.
// -----------------------------------------------------------------------

#[test]
fn a_reference_is_vault_id_and_field_with_the_section_between() {
    let store = pinned(r#"{"A":{"item":"Router"},"B":{"item":"Router","section":"other"}}"#);
    let a = store.routing.address("A").expect("a");
    assert_eq!(
        a.reference("company", "It3mOne"),
        "op://company/It3mOne/password"
    );
    let b = store.routing.address("B").expect("b");
    assert_eq!(
        b.reference("company", "It3mOne"),
        "op://company/It3mOne/other/password"
    );
}

#[test]
fn the_invocation_uses_run_and_no_verb_that_prints_a_value() {
    // The security property of this adapter, on the argv itself. `read`,
    // `item get` and `inject` print plaintext and are refused by the hook
    // pack; if one appears here this adapter has become the way around it.
    let store = pinned("{}");
    let argv = argv(&store.probe_command("op://company/I/password", &[]));
    assert_eq!(argv.get(1).map(String::as_str), Some("run"));
    assert!(argv.iter().any(|arg| arg == "--no-masking"), "{argv:?}");
    for forbidden in ["read", "get", "inject", "reveal", "--reveal"] {
        assert!(
            !argv.iter().any(|arg| arg == forbidden),
            "`{forbidden}` appeared in {argv:?}"
        );
    }
    let separator = argv
        .iter()
        .position(|arg| arg == "--")
        .expect("the child command is separated");
    let child: Vec<&str> = argv[separator + 1..].iter().map(String::as_str).collect();
    assert_eq!(child, ["/usr/bin/printenv", PROBE_VAR], "{argv:?}");
}

#[test]
fn the_reference_travels_in_the_environment_and_never_in_argv() {
    let store = pinned("{}");
    let command = store.probe_command("op://company/It3mOne/password", &[]);
    assert!(
        !argv(&command)
            .iter()
            .any(|arg| arg.contains(REFERENCE_SCHEME)),
        "the reference is in argv: {:?}",
        argv(&command)
    );
    let probe = command
        .get_envs()
        .find(|(name, _)| *name == OsStr::new(PROBE_VAR))
        .and_then(|(_, value)| value)
        .expect("the probe variable is set");
    assert_eq!(probe, "op://company/It3mOne/password");
}

#[test]
fn account_and_config_dir_reach_argv_only_when_configured_and_as_one_word() {
    let bare = pinned("{}");
    let rendered = argv(&bare.probe_command("op://company/I/password", &[]));
    assert!(!rendered.iter().any(|arg| arg.contains("--account")));
    assert!(!rendered.iter().any(|arg| arg.contains("--config")));

    let named = store_from(
        r#"{"stores":{"onepassword":{"enabled":true,"vault":"company","field":"password",
                                     "account":"-dashvault","config_dir":"/tmp/opcfg"}}}"#,
    );
    let rendered = argv(&named.probe_command("op://company/I/password", &[]));
    // `--flag=value` as one argument, so a value beginning with `-` is a
    // value and not a flag cluster. See `store::proton::flag_value`.
    assert!(
        rendered.iter().any(|arg| arg == "--account=-dashvault"),
        "{rendered:?}"
    );
    assert!(
        rendered.iter().any(|arg| arg == "--config=/tmp/opcfg"),
        "{rendered:?}"
    );
    // And on every verb, not only the probe.
    for command in [
        named.list_command("company", &[]),
        named.view_command("company", "It3mOne", &[]),
    ] {
        let rendered = argv(&command);
        assert!(
            rendered.iter().any(|arg| arg == "--account=-dashvault"),
            "{rendered:?}"
        );
    }
}

#[test]
fn the_listing_asks_one_vault_for_json_including_the_archive_and_never_for_content() {
    let store = pinned("{}");
    let rendered = argv(&store.list_command("company", &[]));
    assert_eq!(&rendered[1..3], ["item", "list"]);
    assert!(
        rendered.iter().any(|arg| arg == "--vault=company"),
        "{rendered:?}"
    );
    assert!(
        rendered.iter().any(|arg| arg == "--format=json"),
        "{rendered:?}"
    );
    assert!(
        rendered.iter().any(|arg| arg == "--include-archive"),
        "{rendered:?}"
    );
    assert!(!rendered.iter().any(|arg| arg == "get"), "{rendered:?}");
}

#[test]
fn no_verb_this_adapter_can_build_reads_the_vault_record() {
    // `op vault get` is gone, and this is what keeps it gone. It was the
    // health check, it is the one verb no lookup runs, and a login granted
    // `--vault <name>:read_items` can be refused it while every lookup
    // works — or allowed it while every lookup is refused, which is the
    // direction that printed green over a dead store.
    //
    // Asserted over every command this adapter can build, so a health check
    // that grows a second, private round trip is caught too.
    let store = pinned("{}");
    for command in [
        store.probe_command("op://company/I/password", &[]),
        store.list_command("company", &[]),
        store.view_command("company", "It3mOne", &[]),
    ] {
        let rendered = argv(&command);
        assert!(
            !rendered.iter().any(|arg| arg == "vault"),
            "a verb reads the vault record: {rendered:?}"
        );
    }
}

#[test]
fn the_view_addresses_one_item_by_id_inside_the_pinned_vault() {
    let store = pinned("{}");
    let rendered = argv(&store.view_command("company", "-Kx7Qm2Za", &[]));
    assert_eq!(&rendered[1..4], ["item", "get", "-Kx7Qm2Za"]);
    assert!(
        rendered.iter().any(|arg| arg == "--vault=company"),
        "{rendered:?}"
    );
    assert!(
        !rendered.iter().any(|arg| arg == "--reveal"),
        "{rendered:?}"
    );
}

#[test]
fn a_missing_binary_degrades_rather_than_panicking() {
    let store = pinned(r#"{"DECOY":{}}"#);
    let error = store
        .resolve("DECOY")
        .expect_err("a missing binary must error");
    assert!(error.to_string().contains("unavailable"), "{error}");
    assert!(store.health().is_err());
}
