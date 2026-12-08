use crate::store::discover::FieldKind;
use crate::store::onepassword::item_view::ItemView;

// -----------------------------------------------------------------------
// `fields`: labels out, and never a value.
// -----------------------------------------------------------------------

/// The documented `item get --format json` shape, with a marker in every
/// value position so "no value reached the output" is an assertion.
fn item_view() -> String {
    r#"{"id":"It3mOne","title":"demo api key","version":2,
        "vault":{"id":"V1","name":"company"},"category":"API_CREDENTIAL",
        "sections":[{"id":"t","label":"other"}],
        "fields":[
          {"id":"username","type":"STRING","purpose":"USERNAME","label":"username",
           "value":"decoy-value-one","reference":"op://company/It3mOne/username"},
          {"id":"credential","type":"CONCEALED","label":"credential",
           "value":"decoy-value-two","reference":"op://company/It3mOne/credential"},
          {"id":"notesPlain","type":"STRING","purpose":"NOTES","label":"notesPlain",
           "value":"decoy-value-three"},
          {"id":"b","section":{"id":"t","label":"other"},"type":"CONCEALED",
           "label":"api key","value":"decoy-value-four"},
          {"id":"c","type":"STRING","value":"decoy-value-five"}
        ]}"#
    .to_owned()
}

#[test]
fn the_documented_view_shape_yields_the_labels_a_config_entry_needs() {
    let view = ItemView::parse(item_view().as_bytes()).expect("parses");
    let names = view.field_names();
    let labels: Vec<&str> = names.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(labels, ["username", "credential", "notesPlain", "api key"]);

    let by_name = |name: &str| names.iter().find(|f| f.name == name).expect(name);
    assert_eq!(by_name("username").kind, FieldKind::Builtin);
    assert_eq!(by_name("credential").kind, FieldKind::Custom);
    assert_eq!(
        by_name("credential").value_type.as_deref(),
        Some("CONCEALED")
    );
    assert_eq!(by_name("api key").path, "fields[3] in section \"other\"");
    assert_eq!(by_name("username").path, "fields[0]");
}

#[test]
fn no_extracted_field_name_is_ever_a_value() {
    let view = ItemView::parse(item_view().as_bytes()).expect("parses");
    let rendered = format!("{:?}", view.field_names());
    assert!(
        !rendered.contains("decoy-value"),
        "a value leaked: {rendered}"
    );
    assert_eq!(format!("{view:?}"), "ItemView(<redacted>)");
}

#[test]
fn a_view_with_no_fields_array_yields_nothing_rather_than_panicking() {
    let view = ItemView::parse(br#"{"id":"It3mOne","title":"demo api key"}"#).expect("parses");
    assert!(view.field_names().is_empty());
    assert!(ItemView::parse(b"not json").is_err());
}
