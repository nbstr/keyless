//! The document Python's `json.loads` reads, rule by rule.

use super::{Dups, Json, parse};

fn obj(text: &str, dups: Dups) -> Option<Json> {
    parse(text, dups, false)
}

#[test]
fn a_repeated_key_is_refused_kept_or_last_as_asked() {
    let text = r#"{"a": 1, "b": 2, "a": 3}"#;
    assert_eq!(obj(text, Dups::Refuse), None);
    let last = obj(text, Dups::LastWins).unwrap();
    assert_eq!(last.get("a"), Some(&Json::Int("3".into())));
    let Json::Object(pairs) = last else { panic!() };
    assert_eq!(pairs.len(), 2);
    assert_eq!(
        pairs[0].0, "a",
        "the first key keeps its place, as a dict does"
    );
    let Json::Object(kept) = obj(text, Dups::Keep).unwrap() else {
        panic!()
    };
    assert_eq!(kept.len(), 3);
}

#[test]
fn non_finite_constants_parse_only_when_allowed() {
    for word in ["NaN", "Infinity", "-Infinity"] {
        assert_eq!(parse(word, Dups::Refuse, false), None, "{word}");
        assert!(
            matches!(parse(word, Dups::Refuse, true), Some(Json::Float(_))),
            "{word}"
        );
    }
}

#[test]
fn ints_and_floats_are_different_types() {
    assert_eq!(parse("1", Dups::Refuse, false), Some(Json::Int("1".into())));
    assert_eq!(
        parse("-0", Dups::Refuse, false),
        Some(Json::Int("0".into()))
    );
    assert_eq!(parse("1.0", Dups::Refuse, false), Some(Json::Float(1.0)));
    assert_eq!(parse("1e2", Dups::Refuse, false), Some(Json::Float(100.0)));
    assert_ne!(
        parse("1", Dups::Refuse, false).unwrap().canonical(),
        parse("1.0", Dups::Refuse, false).unwrap().canonical()
    );
    assert_ne!(
        parse("true", Dups::Refuse, false).unwrap().canonical(),
        parse("1", Dups::Refuse, false).unwrap().canonical()
    );
}

#[test]
fn what_python_refuses_does_not_parse() {
    for bad in [
        "",
        "{",
        "[1,]",
        "{\"a\":1,}",
        "01",
        "1.",
        ".5",
        "+1",
        "'a'",
        "\u{feff}{}",
        "{} x",
        "\"a\u{1}b\"",
        "\"\\x\"",
        "nul",
        "[1 2]",
        "{\"a\" 1}",
        "{1: 2}",
    ] {
        assert_eq!(parse(bad, Dups::LastWins, true), None, "{bad:?}");
    }
    for good in [
        " {} ",
        "\n[ ]\t",
        "\"\\u00e9\\ud83d\\ude00\"",
        "[1,2.5,\"x\",null,true,false]",
    ] {
        assert!(parse(good, Dups::LastWins, true).is_some(), "{good:?}");
    }
}

#[test]
fn escapes_decode_as_python_decodes_them() {
    assert_eq!(
        parse(
            r#""a\"\\\/\b\f\n\r\t\u0041\ud83d\ude00""#,
            Dups::Refuse,
            false
        ),
        Some(Json::Str("a\"\\/\u{8}\u{c}\n\r\tA😀".into()))
    );
}

#[test]
fn nesting_past_the_bound_is_python_running_out_of_stack() {
    let deep = format!(
        "{}{}",
        "[".repeat(super::MAX_DEPTH + 2),
        "]".repeat(super::MAX_DEPTH + 2)
    );
    assert_eq!(parse(&deep, Dups::Refuse, false), None);
    let fine = format!("{}{}", "[".repeat(50), "]".repeat(50));
    assert!(parse(&fine, Dups::Refuse, false).is_some());
}

#[test]
fn canonical_ignores_key_order_and_spacing() {
    let a = parse(
        r#"{"b": [1, {"y": 2, "x": 1}], "a": "s"}"#,
        Dups::Refuse,
        false,
    )
    .unwrap();
    let b = parse(r#"{"a":"s","b":[1,{"x":1,"y":2}]}"#, Dups::Refuse, false).unwrap();
    assert_eq!(a.canonical(), b.canonical());
    assert_eq!(a.canonical(), r#"{"a":"s","b":[1,{"x":1,"y":2}]}"#);
}
