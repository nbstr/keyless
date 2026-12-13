use super::*;

#[test]
fn pythons_whitespace_counts_the_information_separators() {
    for c in [
        '\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}', ' ', '\t', '\u{a0}', '\u{3000}',
    ] {
        assert!(py_space(c), "{c:?}");
    }
    for c in ['a', '\u{1b}', '\u{200b}', '\u{feff}'] {
        assert!(!py_space(c), "{c:?}");
    }
}

#[test]
fn strip_and_split_use_pythons_whitespace() {
    assert_eq!(py_strip("\u{1c} a b \u{a0}"), "a b");
    assert_eq!(py_split_count(" a\u{1f}b  c "), 3);
    assert_eq!(py_split_count("   "), 0);
}

#[test]
fn a_cursor_indexes_code_points_and_answers_in_bytes() {
    let t = Chars::new("é.x");
    assert_eq!(t.len(), 3);
    assert_eq!(t.byte(1), 2);
    assert_eq!(t.byte(3), 4);
    assert_eq!(t.byte(9), 4, "past the end clamps, as a Python slice does");
    assert_eq!(t.index(2), 1);
    assert_eq!(t.slice(1, 3), ".x");
}

#[test]
fn a_blanked_character_keeps_every_byte_offset() {
    let t = Chars::new("é;日");
    let view = t.render(&[true, false, true]);
    assert_eq!(view, "  ;   ");
    assert_eq!(view.len(), "é;日".len());
}
