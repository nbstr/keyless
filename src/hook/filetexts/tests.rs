//! `bind_names`: a variable assigned once, to one word, is put in place.

use super::bind_names;

#[test]
fn a_variable_assigned_once_is_bound() {
    let bind = bind_names("F=\"$ROOT/app.cfg\"\ncat \"$F\"");
    assert_eq!(bind("cat \"$F\""), "cat \"$ROOT/app.cfg\"");
    assert_eq!(bind("cat ${F}"), "cat $ROOT/app.cfg");
    let bind = bind_names("export A=x; local B='y'; readonly C=z\necho $A $B $C");
    assert_eq!(bind("echo $A $B $C"), "echo x y z");
}

#[test]
fn a_variable_assigned_twice_or_to_more_than_a_word_is_not() {
    let bind = bind_names("F=a\nF=b\ncat $F");
    assert_eq!(bind("cat $F"), "cat $F");
    let bind = bind_names("F+=a\nG=x\ncat $F $G");
    assert_eq!(bind("cat $F $G"), "cat $F x");
    let bind = bind_names("F=a b\ncat $F");
    assert_eq!(bind("cat $F"), "cat $F");
    let bind = bind_names("F=$(x)\ncat $F");
    assert_eq!(bind("cat $F"), "cat $F");
}

#[test]
fn the_value_ends_where_python_backtracks_to() {
    // `a#b c`: the longest value is followed by ` c`; Python backtracks to `a`,
    // which a `#` follows.
    let bind = bind_names("F=a#b#c\necho $F");
    assert_eq!(
        bind("echo $F"),
        "echo a#b#c",
        "the longest value that ends a binding"
    );
    let bind = bind_names("F=a#b c\necho $F");
    assert_eq!(bind("echo $F"), "echo a");
    let bind = bind_names("x;F=v|y\necho $F");
    assert_eq!(bind("echo $F"), "echo v");
    let bind = bind_names("echo F=v\necho $F");
    assert_eq!(bind("echo $F"), "echo $F", "not at a statement's start");
    let bind = bind_names("$F=v\necho $F");
    assert_eq!(bind("echo $F"), "echo $F");
}
