//! What a change does to a name: the rule `--retarget` hangs on.

use serde_json::{Map, Value, json};

use super::super::change::{Change, carry_labels, classify};

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

const OLD: fn() -> Value = || {
    json!({"store": "proton", "vault": "Personal", "item": "Router", "field": "password",
           "note": "the router"})
};

#[test]
fn every_coordinate_is_a_retarget_and_only_labels_are_not() {
    let old = OLD();
    for (key, moved) in [
        ("store", "onepassword"),
        ("vault", "company"),
        ("item", "decoy"),
        // The case that matters most: the SAME item, another field. Another
        // field is another credential.
        ("field", "API Key"),
    ] {
        let mut new = object(old.clone());
        new.insert(key.to_owned(), json!(moved));
        assert_eq!(
            classify(Some(&old), &new),
            Change::Retargeted,
            "moving `{key}` was not classed as a retarget"
        );
    }
    for (key, moved) in [("note", "another sentence"), ("var", "DEMO_VAR")] {
        let mut new = object(old.clone());
        new.insert(key.to_owned(), json!(moved));
        assert_eq!(
            classify(Some(&old), &new),
            Change::Relabelled,
            "changing the label `{key}` was classed as a move"
        );
    }
    assert_eq!(
        classify(Some(&old), &object(old.clone())),
        Change::Unchanged
    );
    assert_eq!(classify(None, &object(old)), Change::Created);
}

#[test]
fn a_coordinate_this_build_does_not_know_still_counts() {
    // A key the loader ignores today may be a coordinate tomorrow. Dropping it
    // is a move, so it needs the flag that admits one.
    let old = json!({"store": "keychain", "account": "demo", "a-later-coordinate": "x"});
    let new = object(json!({"store": "keychain", "account": "demo"}));
    assert_eq!(classify(Some(&old), &new), Change::Retargeted);
}

#[test]
fn labels_are_carried_over_and_coordinates_never_are() {
    let old = json!({"store": "proton", "reference": "pass://S/I/F", "note": "kept",
                     "var": "DEMO_VAR"});
    let mut new = object(
        json!({"store": "proton", "vault": "Personal", "item": "Router",
                                "field": "password", "var": null}),
    );
    carry_labels(Some(&old), &mut new);
    assert_eq!(new.get("note"), Some(&json!("kept")), "{new:?}");
    // A label cleared with an empty string stays cleared, not carried back.
    assert!(!new.contains_key("var"), "{new:?}");
    // A stale `reference` would still be read first — the declaration would
    // keep its old address while reading as moved.
    assert!(!new.contains_key("reference"), "{new:?}");
}
