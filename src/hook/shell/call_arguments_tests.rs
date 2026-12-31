use super::*;

#[test]
fn strings_and_comments_are_blanked_one_space_per_character() {
    let p = Program::new(Language::Python, "x = 'a\\tb' # c\ny = r'q'");
    assert_eq!(p.view, "x =           \ny = r   ");
    assert!(p.is_text(4) && !p.is_text(3));
}

#[test]
fn a_call_hands_its_literals_and_names() {
    let mut p = Program::new(Language::Python, "f('a ' + b, c, d=1)");
    assert_eq!(
        p.call(1),
        [
            ("a _".to_owned(), None),
            (String::new(), Some("c".to_owned()))
        ]
    );
}

#[test]
fn a_name_bound_to_a_literal_is_followed() {
    let mut p = Program::new(Language::Python, "cmd = 'zz rd'; x == 1");
    assert_eq!(p.bound("cmd"), [("zz rd".to_owned(), None)]);
    assert!(p.bound("x").is_empty());
}

#[test]
fn offsets_are_code_points() {
    let p = Program::new(Language::Python, "'é' + x");
    assert_eq!(p.view, "    + x");
    assert_eq!(p.code_index(4), 3);
    assert_eq!(p.view_index(4), 4);
}
