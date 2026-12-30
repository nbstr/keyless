//! The whole-environment expressions, each alternative of Python's `_WHOLE_ENV`
//! against Python's own `finditer` spans (converted to bytes).

use super::expressions;

fn spans(s: &str) -> Vec<(usize, usize)> {
    expressions(s)
}

#[test]
fn process_env_is_whole_unless_a_key_follows() {
    assert_eq!(spans("process.env"), [(0, 11)]);
    assert_eq!(spans("process.env  )"), [(0, 11)]);
    assert!(spans("process.env.HOME").is_empty());
    assert!(spans("process.env ['X']").is_empty());
}

#[test]
fn os_environ_is_whole_unless_a_key_or_call_follows() {
    assert_eq!(spans("os.environ"), [(0, 10)]);
    assert!(spans("os.environ.get('x')").is_empty());
    assert!(spans("os.environ (x)").is_empty());
}

#[test]
fn a_copy_call_is_tried_after_the_bare_name_refuses_it() {
    assert_eq!(spans("os.environ.copy()"), [(0, 17)]);
    assert_eq!(spans("dict(os.environ)"), [(0, 16)]);
}

#[test]
fn ruby_env_methods_need_a_word_boundary_before() {
    assert_eq!(
        spans("ENV.to_h ENV.each xENV.to_a _ENV.inspect .ENV.to_a"),
        [(0, 8), (9, 17), (42, 50)]
    );
}

#[test]
fn perl_and_php_forms_need_their_boundaries() {
    assert_eq!(
        spans("%ENV %ENVX $_ENV $_ENV2 getenv() xgetenv() getenv( ) getenv('A')"),
        [(0, 4), (11, 16), (24, 32), (43, 52)]
    );
    assert_eq!(
        spans("System.getenv() System.getenv(  )"),
        [(0, 15), (16, 33)]
    );
}

#[test]
fn a_non_ascii_letter_is_a_word_character_and_offsets_are_bytes() {
    // Python: [[1, 5]] in code points; `é` is two bytes.
    assert_eq!(spans("é%ENV ENVé"), [(2, 6)]);
    assert!(spans("éENV.to_h").is_empty());
}

#[test]
fn text_with_no_env_has_no_expression() {
    assert!(spans("nothing here").is_empty());
}
