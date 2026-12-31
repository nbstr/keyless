use super::{Json, parse, render};

#[test]
fn a_round_trip_keeps_every_key_where_the_file_had_it() {
    // Deliberately out of alphabetical order at every level: a sorted map
    // would rewrite each of these, and the person's file with them.
    let text = r#"{
  "zeta": 1,
  "alpha": {
    "y": [
      true,
      null,
      "s"
    ],
    "b": 2.5
  },
  "mid": []
}
"#;
    let value = parse(text).expect("parses");
    assert_eq!(render(&value).expect("renders"), text);
}

#[test]
fn set_replaces_in_place_and_appends_what_is_new() {
    let mut value = parse(r#"{"a": 1, "b": 2}"#).expect("parses");
    value.set("a", Json::seconds(9));
    value.set("c", Json::Null);
    assert_eq!(
        render(&value).expect("renders"),
        "{\n  \"a\": 9,\n  \"b\": 2,\n  \"c\": null\n}\n"
    );
}

#[test]
fn a_duplicate_key_keeps_its_first_place_and_its_last_value() {
    let value = parse(r#"{"a": 1, "b": 2, "a": 3}"#).expect("parses");
    assert_eq!(
        render(&value).expect("renders"),
        "{\n  \"a\": 3,\n  \"b\": 2\n}\n"
    );
}

#[test]
fn seconds_are_read_only_from_a_positive_number() {
    assert_eq!(Json::seconds(60).as_seconds(), Some(60.0));
    assert_eq!(parse("0").expect("parses").as_seconds(), None);
    assert_eq!(parse("\"60\"").expect("parses").as_seconds(), None);
}
