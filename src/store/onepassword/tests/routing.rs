use super::{pinned, store_from};
use crate::store::Store;
use crate::store::discover::Discover;
use crate::store::onepassword::routing::Routing;
use std::collections::BTreeMap;

// -----------------------------------------------------------------------
// The vault: one, named once, never guessed and never widened.
// -----------------------------------------------------------------------

#[test]
fn a_store_with_no_vault_looks_nothing_up_and_says_which_key_to_set() {
    let store = store_from(
        r#"{"stores":{"onepassword":{"enabled":true,"field":"password",
                                     "binary":"/nonexistent/keyless-test/op"}},
            "secrets":{"DECOY":{}}}"#,
    );
    let said = store
        .resolve("DECOY")
        .expect_err("no vault means no lookup")
        .to_string();
    // `was not asked` is the Misconfigured wording: nothing was spawned.
    // A store that reached for the absent binary would say `unavailable`.
    assert!(said.contains("was not asked"), "{said}");
    assert!(said.contains("stores.onepassword.vault"), "{said}");
    assert!(store.health().is_err());
    assert!(Discover::items(&store, None).is_err());
}

#[test]
fn an_empty_vault_is_no_vault_and_not_a_pin_that_happens_to_be_blank() {
    // `""` is the spelling that looks answered in a config file and is not.
    // Left unfiltered it walks past the one refusal this design rests on:
    // the reference becomes `op:///<id>/<field>`, `--vault=` is spawned at
    // the vendor, and the sentence naming the config key never fires.
    //
    // `item` and `field` are the control: both already filter `""`, which
    // is why an empty vault reads as an omission rather than as a rule.
    let store = store_from(
        r#"{"stores":{"onepassword":{"enabled":true,"vault":"","field":"password",
                                     "binary":"/nonexistent/keyless-test/op"}},
            "secrets":{"DECOY":{"item":"Router"}}}"#,
    );
    let said = store
        .resolve("DECOY")
        .expect_err("an empty vault is not a vault")
        .to_string();
    // `was not asked` is the Misconfigured wording: nothing was spawned, so
    // no `--vault=` reached the vendor and no reference was built.
    assert!(said.contains("was not asked"), "{said}");
    assert!(said.contains("stores.onepassword.vault"), "{said}");
    assert!(store.routing.vault().is_err());
    assert!(store.health().is_err());
    assert!(Discover::items(&store, None).is_err());

    // And a name that declares a vault of its own is not told it is
    // "widening" a pin that does not exist — the sentence a reader gets
    // must be the one about the store's own missing key.
    let store = store_from(
        r#"{"stores":{"onepassword":{"enabled":true,"vault":"","field":"password",
                                     "binary":"/nonexistent/keyless-test/op"}},
            "secrets":{"ELSEWHERE":{"vault":"personal","item":"Router"}}}"#,
    );
    let said = store
        .resolve("ELSEWHERE")
        .expect_err("an empty vault is not a vault")
        .to_string();
    assert!(said.contains("stores.onepassword.vault"), "{said}");
    assert!(!said.contains("pinned to ``"), "{said}");
}

#[test]
fn a_name_that_declares_another_vault_is_refused_before_anything_is_spawned() {
    // The scoping rule at the one place a config entry could reach around
    // it: a per-name `vault` must not widen the store.
    let store = pinned(r#"{"ELSEWHERE":{"vault":"personal","item":"Router"}}"#);
    let said = store
        .resolve("ELSEWHERE")
        .expect_err("another vault is not this store's")
        .to_string();
    assert!(said.contains("was not asked"), "{said}");
    assert!(said.contains("pinned to `company`"), "{said}");
    assert!(said.contains("personal"), "{said}");
}

#[test]
fn a_name_that_restates_the_pinned_vault_is_an_ordinary_name() {
    let store = pinned(r#"{"SAME":{"vault":"company","item":"Router"}}"#);
    let address = store.routing.address("SAME").expect("agrees with the pin");
    assert_eq!(address.item, "Router");
    assert_eq!(address.field, "password");
}

#[test]
fn a_listing_refuses_any_vault_but_the_pinned_one() {
    // Enumerating a vault the store was pinned away from is the scoping
    // being bypassed, one verb over.
    let store = pinned("{}");
    let said = Discover::items(&store, Some("personal"))
        .expect_err("another vault must not be listed")
        .to_string();
    assert!(said.contains("pinned to vault `company`"), "{said}");
    assert!(said.contains("personal"), "{said}");
    // The negative control: the pinned vault, and no vault, both reach for
    // the vendor — which is absent, so they say so.
    for vault in [Some("company"), None] {
        let said = Discover::items(&store, vault)
            .expect_err("the binary does not exist")
            .to_string();
        assert!(said.contains("unavailable"), "{said}");
    }
}

// -----------------------------------------------------------------------
// The field: never guessed by keyless, stated once by an operator.
// -----------------------------------------------------------------------

#[test]
fn a_name_with_no_field_anywhere_is_refused_and_told_where_to_put_one() {
    let store = store_from(
        r#"{"stores":{"onepassword":{"enabled":true,"vault":"company",
                                     "binary":"/nonexistent/keyless-test/op"}},
            "secrets":{"DECOY":{}}}"#,
    );
    let said = store
        .resolve("DECOY")
        .expect_err("a field is the coordinate that must not be guessed")
        .to_string();
    assert!(said.contains("was not asked"), "{said}");
    assert!(said.contains("\"field\""), "{said}");
    assert!(said.contains("stores.onepassword.field"), "{said}");
    assert!(said.contains("fields onepassword"), "{said}");
}

#[test]
fn a_names_own_field_outranks_the_store_wide_one() {
    let store = pinned(r#"{"OWN":{"field":"credential"},"LOOSE":{}}"#);
    assert_eq!(
        store.routing.address("OWN").expect("own").field,
        "credential"
    );
    assert_eq!(
        store.routing.address("LOOSE").expect("store-wide").field,
        "password"
    );
}

#[test]
fn an_undeclared_name_is_its_own_title_at_the_store_wide_field() {
    // The vault is fixed by the store, so a title is the only coordinate
    // left to guess — and guessing it costs a listing, never a read.
    let store = pinned("{}");
    let address = store.routing.address("INVENTED").expect("addressable");
    assert_eq!(address.item, "INVENTED");
    assert_eq!(address.field, "password");
    assert!(address.section.is_none());
}

#[test]
fn a_slash_or_query_in_a_field_or_section_is_refused() {
    // Either would move a boundary inside the reference, so the vendor
    // would be handed a different address than the one written down.
    for extra in [
        r#""field":"a/b""#,
        r#""field":"otp?attribute=otp""#,
        r#""section":"x/y""#,
    ] {
        let store = pinned(&format!(r#"{{"WEIRD":{{{extra}}}}}"#));
        let said = store
            .routing
            .address("WEIRD")
            .expect_err("a boundary character must be refused");
        assert!(said.contains("may not contain"), "{said}");
        assert!(said.contains("\"section\""), "{said}");
    }
}

#[test]
fn the_proton_reference_form_is_refused_rather_than_read() {
    let store = pinned(r#"{"REF":{"reference":"pass://S/I/password"}}"#);
    let said = store
        .routing
        .address("REF")
        .expect_err("a pass:// reference is not a 1Password address");
    assert!(said.contains("Proton form"), "{said}");
    assert!(said.contains("\"item\""), "{said}");
}

#[test]
fn a_daemon_routing_is_built_from_the_same_projection_a_session_uses() {
    let mut secrets = BTreeMap::new();
    secrets.insert(
        "A".to_owned(),
        crate::config::SecretRoute {
            item: Some("Router".to_owned()),
            ..Default::default()
        },
    );
    let routing = Routing::new(
        &secrets,
        Some("company".to_owned()),
        Some("password".to_owned()),
    );
    assert_eq!(routing.vault().expect("pinned"), "company");
    assert_eq!(routing.address("A").expect("declared").item, "Router");
    assert_eq!(routing.address("B").expect("undeclared").item, "B");

    let unpinned = Routing::new(&secrets, None, None);
    assert!(unpinned.vault().is_err());
}
