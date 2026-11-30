//! Which flags a store reads.

use super::super::shape::{ShapeError, entry};

#[test]
fn a_proton_declaration_needs_all_three_coordinates() {
    for missing in ["vault", "item", "field"] {
        let given: Vec<(&'static str, Option<&str>)> = ["vault", "item", "field"]
            .into_iter()
            .map(|key| (key, (key != missing).then_some("x")))
            .collect();
        assert_eq!(
            entry("proton", &given, &[]),
            Err(ShapeError::Missing {
                store: "proton".to_owned(),
                key: missing,
            }),
            "a proton entry without `{missing}` was accepted"
        );
    }
    // THE CONTROL: with all three, it is an entry — so the refusals above are
    // about the missing one and not about proton entries in general.
    let complete = entry(
        "proton",
        &[
            ("vault", Some("Personal")),
            ("item", Some("Router")),
            ("field", Some("password")),
        ],
        &[],
    )
    .expect("a complete proton entry");
    assert_eq!(complete.len(), 4, "{complete:?}");
}

#[test]
fn a_flag_the_store_does_not_read_is_refused_rather_than_written() {
    let refused = entry(
        "proton",
        &[
            ("vault", Some("Personal")),
            ("item", Some("Router")),
            ("field", Some("password")),
            ("env", Some("staging")),
        ],
        &[],
    );
    assert!(
        matches!(refused, Err(ShapeError::NotRead { key: "env", .. })),
        "{refused:?}"
    );
    // The same flag on the store that reads it is a coordinate.
    let infisical = entry("infisical", &[("env", Some("staging"))], &[]).expect("infisical env");
    assert_eq!(
        infisical.get("env").and_then(|v| v.as_str()),
        Some("staging")
    );
}

#[test]
fn an_empty_coordinate_is_refused_and_an_unknown_store_is_named() {
    assert_eq!(
        entry("keychain", &[("account", Some(""))], &[]),
        Err(ShapeError::Empty("account"))
    );
    assert_eq!(
        entry("daemon", &[], &[]),
        Err(ShapeError::UnknownStore("daemon".to_owned()))
    );
    assert!(entry("keychain", &[("account", Some("demo"))], &[]).is_ok());
}

#[test]
fn an_empty_label_is_carried_as_a_removal_and_a_given_one_as_itself() {
    let built = entry(
        "keychain",
        &[],
        &[("note", Some("")), ("var", Some("DEMO_VAR"))],
    )
    .expect("labels are not coordinates");
    assert_eq!(built.get("note"), Some(&serde_json::Value::Null));
    assert_eq!(built.get("var").and_then(|v| v.as_str()), Some("DEMO_VAR"));
}
