use super::super::lexer::tokenize;
use super::super::token::{FPart, StrTok, Tok};

fn one(text: &str) -> StrTok {
    match tokenize(text).unwrap().into_iter().next().unwrap() {
        Tok::Str(s) => s,
        other => panic!("{other:?}"),
    }
}

fn parts(text: &str) -> Vec<FPart> {
    match one(text) {
        StrTok::Fmt { parts, .. } => parts,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_backslash_keeps_the_quote_it_escapes() {
    assert_eq!(one(r#"'\''"#), StrTok::Plain("'".into()));
    assert_eq!(one(r#"r'\''"#), StrTok::Plain("\\'".into()));
    assert!(tokenize(r#"br"\""#).is_err());
}

#[test]
fn single_quoted_strings_end_at_the_line() {
    assert!(tokenize("'a\nb'").is_err());
    assert_eq!(one("'a\\\nb'"), StrTok::Plain("ab".into()));
    assert_eq!(one("r'a\\\nb'"), StrTok::Plain("a\\\nb".into()));
    assert_eq!(one("'''a\nb'''"), StrTok::Plain("a\nb".into()));
    assert!(tokenize("'''a").is_err());
}

#[test]
fn bytes_are_ascii_and_not_kept() {
    assert_eq!(one("b'a'"), StrTok::Bytes);
    assert!(tokenize("b'é'").is_err());
    assert!(tokenize("b'\\x4'").is_err());
    assert_eq!(one("b'\\u1234'"), StrTok::Bytes);
}

#[test]
fn fstring_braces_double_and_fields_split() {
    assert_eq!(parts("f'{{x}}'"), vec![FPart::Lit("{x}".into())]);
    let p = parts("f'a{x}b'");
    assert_eq!(p.len(), 3);
    assert!(tokenize("f'{x}}'").is_err(), "a single brace");
    assert!(tokenize("f'{}'").is_err(), "an empty field");
}

#[test]
fn a_field_ends_at_a_top_level_terminator_only() {
    let FPart::Field(f) = &parts("f'{a[1:2]}'")[0] else {
        panic!()
    };
    assert!(f.spec.is_none(), "a colon in brackets is a slice");
    let FPart::Field(f) = &parts("f'{x:=5}'")[0] else {
        panic!()
    };
    assert_eq!(f.spec, Some(vec![FPart::Lit("=5".into())]));
    let FPart::Field(f) = &parts("f'{a!=b}'")[0] else {
        panic!()
    };
    assert_eq!(f.conversion, -1);
    let FPart::Field(f) = &parts("f'{a==b}'")[0] else {
        panic!()
    };
    assert!(f.debug.is_none());
}

#[test]
fn debug_text_and_its_default_conversion() {
    let FPart::Field(f) = &parts("f'{ x = }'")[0] else {
        panic!()
    };
    assert_eq!(f.debug.as_deref(), Some(" x = "));
    assert_eq!(f.conversion, 114);
    let FPart::Field(f) = &parts("f'{x=:>4}'")[0] else {
        panic!()
    };
    assert_eq!(f.conversion, -1);
    let FPart::Field(f) = &parts("f'{x=!s}'")[0] else {
        panic!()
    };
    assert_eq!(f.conversion, 115);
}

#[test]
fn conversions_are_s_r_a_right_after_the_bang() {
    assert!(tokenize("f'{x!z}'").is_err());
    assert!(tokenize("f'{x! r}'").is_err());
    assert!(tokenize("f'{x!rr}'").is_err());
    assert!(tokenize("f'{x!}'").is_err());
    assert!(tokenize("f'{x!r }'").is_ok());
    assert!(tokenize("f'{x!r=}'").is_err());
}

#[test]
fn format_specs_nest_two_deep() {
    assert!(tokenize("f'{x:{y:{z}}}'").is_ok());
    assert!(tokenize("f'{x:{y:{z:{w}}}}'").is_err());
    assert!(
        tokenize("f'{x:\n}'").is_err(),
        "a newline in a single-quoted spec"
    );
    assert!(tokenize("f'''{x:\n}'''").is_ok());
}

#[test]
fn fields_hold_any_quote_comments_and_newlines() {
    assert!(tokenize("f\"{\"a\"}\"").is_ok());
    assert!(tokenize("f'{x\n}'").is_ok());
    assert!(tokenize("f'{x # c\n}'").is_ok());
    assert!(tokenize("f'a\nb'").is_err());
}

#[test]
fn backslashes_before_braces_and_named_escapes() {
    assert_eq!(parts("f'\\{x}'")[0], FPart::Lit("\\".into()));
    assert!(
        tokenize("f'\\N{BULLET}'").is_err(),
        "named escapes fail closed"
    );
    assert_eq!(parts("rf'\\N{x}'")[0], FPart::Lit("\\N".into()));
}

#[test]
fn fstrings_nest_up_to_cpythons_limit() {
    let nest = |n: usize| format!("{}x{}", "f'{".repeat(n), "}'".repeat(n));
    assert!(tokenize(&nest(3)).is_ok());
    assert!(tokenize(&nest(200)).is_err());
}
