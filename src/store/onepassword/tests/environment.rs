use super::pinned;
use crate::store::onepassword::environment::{
    FORWARDED_EXACT, PROBE_VAR, forwarded_from, is_forwarded,
};
use std::ffi::OsString;

#[test]
fn the_vendor_is_handed_only_the_forwarded_variables_and_the_probe() {
    // The clearing is what makes `printenv` exact: nothing this process
    // carries can come back as a value, and no ambient `op://` can cost a
    // read nobody asked for.
    let store = pinned("{}");
    let command = store.probe_command("op://company/I/password", &[]);
    for (name, _) in command.get_envs() {
        let name = name.to_string_lossy().into_owned();
        assert!(
            is_forwarded(&name) || name == PROBE_VAR,
            "`{name}` was handed to the vendor and is neither forwarded nor the probe"
        );
    }
    // And the listing hands over even less: no probe.
    let command = store.list_command("company", &[]);
    for (name, _) in command.get_envs() {
        let name = name.to_string_lossy().into_owned();
        assert!(is_forwarded(&name), "`{name}` reached the listing");
    }
}

#[test]
fn the_forwarded_set_is_the_documented_one() {
    assert!(is_forwarded("HOME"));
    assert!(is_forwarded("PATH"));
    assert!(is_forwarded("XDG_CONFIG_HOME"));
    assert!(is_forwarded("OP_SERVICE_ACCOUNT_TOKEN"));
    assert!(is_forwarded("OP_SESSION_my"));
    assert!(!is_forwarded("DATABASE_URL"));
    assert!(
        !is_forwarded(PROBE_VAR),
        "the probe must never be forwarded"
    );
    assert_eq!(FORWARDED_EXACT.len(), 10);
}

#[test]
fn a_forwarded_variable_holding_a_reference_is_dropped_by_its_value() {
    // The gap the prefix leaves. `OP_*` is forwarded BY NAME because
    // `OP_SESSION_<account>` cannot be spelled in advance, so an
    // `OP_ANYTHING=op://…` in the caller's shell walks through the clear —
    // and `op run` resolves every reference it finds in the whole
    // environment, buying a read nobody asked for and a refusal that names
    // a variable unrelated to the lookup.
    let env = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(name, value)| (OsString::from(*name), OsString::from(*value)))
            .collect::<Vec<_>>()
    };
    let kept: Vec<String> = forwarded_from(env(&[
        ("OP_SERVICE_ACCOUNT_TOKEN", "ops_decoy"),
        ("OP_ACCOUNT", "demo"),
        ("OP_SESSION_my", "sess_decoy"),
        ("HOME", "/decoy/home"),
        ("OP_STRAY", "op://company/Router/password"),
        ("SOMETHING", "op://company/Router/password"),
        ("DATABASE_URL", "postgres://decoy"),
    ]))
    .into_iter()
    .map(|(name, _)| name.to_string_lossy().into_owned())
    .collect();

    assert!(!kept.contains(&"OP_STRAY".to_owned()), "{kept:?}");
    // The controls, and they are the point: every LOGIN variable survives,
    // because none of their values is a reference. A fix that narrowed the
    // prefix instead would have taken `OP_SESSION_my` with it, and this is
    // what says so.
    for name in [
        "OP_SERVICE_ACCOUNT_TOKEN",
        "OP_ACCOUNT",
        "OP_SESSION_my",
        "HOME",
    ] {
        assert!(
            kept.contains(&name.to_owned()),
            "`{name}` was dropped: {kept:?}"
        );
    }
    // And the name rule still bites on its own, so this did not replace it.
    for name in ["SOMETHING", "DATABASE_URL"] {
        assert!(!kept.contains(&name.to_owned()), "{kept:?}");
    }
}
