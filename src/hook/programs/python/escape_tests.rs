use super::*;

#[test]
fn simple_escapes() {
    assert_eq!(
        decode(r"\n\t\r\a\b\f\v\\\'\x22", false).unwrap(),
        "\n\t\r\x07\x08\x0c\x0b\\'\""
    );
    assert_eq!(decode("a\\\nb", false).unwrap(), "ab");
}

#[test]
fn octal_takes_up_to_three_digits() {
    assert_eq!(decode(r"\176", false).unwrap(), "~");
    assert_eq!(decode(r"\08", false).unwrap(), "\u{0}8");
    assert_eq!(decode(r"\777", false).unwrap(), "\u{1ff}");
    assert!(decode(r"\777", true).is_ok(), "bytes wrap");
}

#[test]
fn hex_escapes_need_every_digit() {
    assert_eq!(decode(r"\x7e\u007e\U0000007e", false).unwrap(), "~~~");
    assert!(decode(r"\x7", false).is_err());
    assert!(decode(r"\u12", false).is_err());
    assert!(decode(r"\U00110000", false).is_err());
}

#[test]
fn unknown_escapes_keep_their_backslash() {
    assert_eq!(decode(r"\d\8", false).unwrap(), "\\d\\8");
    assert_eq!(
        decode(r"\u1234", true).unwrap(),
        "\\u1234",
        "no \\u in bytes"
    );
    assert_eq!(
        decode("x\\", false).unwrap(),
        "x\\",
        "a trailing lone backslash"
    );
}

#[test]
fn what_python_accepts_and_this_refuses() {
    assert!(decode(r"\N{BULLET}", false).is_err());
    assert!(decode(r"\ud800", false).is_err());
    assert!(decode(r"\N{x}", true).is_ok(), "bytes keep it");
}
