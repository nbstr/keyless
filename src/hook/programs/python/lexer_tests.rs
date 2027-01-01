use super::*;

fn toks(text: &str) -> Vec<Tok> {
    tokenize(text).unwrap()
}

#[test]
fn a_line_ends_with_newline_even_without_one() {
    assert_eq!(
        toks("x"),
        vec![Tok::Name("x".into()), Tok::Newline, Tok::End]
    );
    assert_eq!(toks(""), vec![Tok::End]);
    assert_eq!(
        toks("# c\n\n   \n"),
        vec![Tok::End],
        "blank and comment lines emit nothing"
    );
}

#[test]
fn carriage_returns_are_newlines() {
    assert_eq!(toks("x\r\ny"), toks("x\ny"));
    assert_eq!(toks("x\ry"), toks("x\ny"));
    let plain = |t: &str| toks(t).into_iter().find(|t| matches!(t, Tok::Str(_)));
    let want = Some(Tok::Str(super::super::token::StrTok::Plain("a\nb".into())));
    assert_eq!(
        plain("x = '''a\r\nb'''"),
        want,
        "one newline, inside a string too"
    );
    assert_eq!(plain("x = '''a\rb'''"), want);
}

#[test]
fn indentation_emits_indent_and_dedent() {
    let t = toks("if x:\n  y\nz");
    assert!(t.contains(&Tok::Indent));
    assert!(t.contains(&Tok::Dedent));
    assert!(
        tokenize("if x:\n  y\n z").is_err(),
        "unindent to no outer level"
    );
    assert!(
        tokenize("  x").is_ok(),
        "the parser, not the tokenizer, refuses a first-line indent"
    );
}

#[test]
fn tabs_must_agree_with_spaces_both_ways() {
    assert!(tokenize("if x:\n\ty\n        z").is_err());
    assert!(tokenize("if x:\n        y\n\tz").is_err());
    assert!(tokenize("if x:\n\t  y\n\t  z").is_ok());
    assert!(
        tokenize("if x:\n    if y:\n\tz").is_err(),
        "deeper with tabs at 8, shallower at 1"
    );
    assert!(
        tokenize("if x:\n \x0c y\n z").is_ok(),
        "a form feed resets the column"
    );
}

#[test]
fn indentation_stops_at_one_hundred_levels() {
    let program = |n: usize| -> String {
        (0..n)
            .map(|i| format!("{}if x:\n", " ".repeat(i)))
            .collect::<String>()
            + &" ".repeat(n)
            + "pass\n"
    };
    assert!(tokenize(&program(99)).is_ok());
    assert!(tokenize(&program(100)).is_err());
}

#[test]
fn brackets_join_lines_and_must_balance() {
    assert!(
        !toks("x = (1,\n 2)")
            .iter()
            .filter(|t| **t == Tok::Newline)
            .nth(1)
            .is_some()
    );
    assert!(tokenize("x = (1,").is_err());
    assert!(tokenize("x = 1)").is_err());
    assert!(tokenize("x = (1]").is_err());
    let deep = |n: usize| format!("{}{}", "(".repeat(n), ")".repeat(n));
    assert!(tokenize(&deep(200)).is_ok());
    assert!(tokenize(&deep(201)).is_err());
    let across = |outer: usize, inner: usize| {
        format!(
            "{}f\"{{{}x{}}}\"{}",
            "(".repeat(outer),
            "(".repeat(inner),
            ")".repeat(inner),
            ")".repeat(outer)
        )
    };
    assert!(
        tokenize(&across(0, 199)).is_ok(),
        "a field's brace is a level"
    );
    assert!(tokenize(&across(0, 200)).is_err());
    assert!(
        tokenize(&across(199, 1)).is_err(),
        "one limit across the f-string"
    );
    assert!(
        tokenize(&"()".repeat(300)).is_ok(),
        "a closed bracket gives its level back"
    );
    assert!(
        tokenize(&"f'{x}'".repeat(300)).is_ok(),
        "and so does a closed field"
    );
}

#[test]
fn a_backslash_continues_a_line_and_nothing_else() {
    assert_eq!(toks("x = 1 + \\\n 2"), toks("x = 1 + 2"));
    assert!(tokenize("x = 1 \\").is_err());
    assert!(tokenize("x\\\n").is_err());
    assert!(tokenize("x = 1 \\ \ny").is_err());
}

#[test]
fn operators_are_longest_first() {
    assert_eq!(toks("a **= b")[1], Tok::Op("**="));
    assert_eq!(toks("a ... b")[1], Tok::Op("..."));
    assert_eq!(toks("~a")[0], Tok::Op("~"));
    assert_eq!(toks("a->b")[1], Tok::Op("->"));
    assert!(tokenize("a ! b").is_err());
    assert!(tokenize("a $ b").is_err());
    assert!(tokenize("`a`").is_err());
}

#[test]
fn non_ascii_outside_strings_and_comments_fails_closed() {
    assert!(tokenize("ｏｐｅｎ('x')").is_err());
    assert!(tokenize("café = 1").is_err());
    assert!(tokenize("x = 1 \u{a0}").is_err());
    assert!(tokenize("x = 'café' # é").is_ok());
    assert!(tokenize("x = 1\0").is_err());
}

#[test]
fn prefixes_combine_as_cpython_allows() {
    for ok in ["rb''", "Br''", "f''", "rF''", "t''", "Rt''", "u''", "b''"] {
        assert!(matches!(toks(ok)[0], Tok::Str(_)), "{ok}");
    }
    for name in ["ur''", "ub''", "bu''", "ft''", "bf''", "tb''"] {
        assert!(
            !matches!(toks(name)[0], Tok::Str(_)),
            "{name} is a name then a string"
        );
    }
}

#[test]
fn numbers_follow_cpython() {
    for ok in [
        "00",
        "0_0",
        "09.5",
        "09j",
        "0x_1",
        "1_000",
        "1.e5",
        "1e5_0",
        "0o17",
        "0b101",
        ".5",
        "5.",
        "1E-5j",
        "1if x else 2",
        "1else",
        "0x1for x in y",
        "1..real",
    ] {
        assert!(tokenize(ok).is_ok(), "{ok}");
    }
    for bad in [
        "012", "1__0", "1_", "0x", "0xg", "0b12", "0o8", "1e", "1e_5", "1_.5", "1._5", "1.real",
        "1abc", "0x1j", "1e+x",
    ] {
        assert!(tokenize(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_number_knows_when_it_is_zero() {
    let zero = |t: &str| matches!(toks(t)[0], Tok::Num { zero: true, .. });
    for z in [
        "0", "00", "0_0", "0x0", "0o0", "0b00", "0.0", "0e5", "1e-400", "0j", ".0",
    ] {
        assert!(zero(z), "{z}");
    }
    for nz in ["1", "0x1", "0.5", "1e-300", "1j", "10"] {
        assert!(!zero(nz), "{nz}");
    }
    assert!(matches!(toks("2j")[0], Tok::Num { imag: true, .. }));
    assert!(matches!(toks("2.0")[0], Tok::Num { imag: false, .. }));
}
