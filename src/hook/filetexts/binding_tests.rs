//! A script's variables bound once. Expected answers are Python's
//! `filetexts.bind_names(text)(stmt)`.

use super::bind_names;

#[test]
fn a_variable_a_script_assigns_once_to_one_word_is_put_back_where_it_is_used() {
    for (text, stmt, expected) in [
        (
            "ENV_FILE=\"$ROOT/.env\"\ncat \"$ENV_FILE\"",
            "cat \"$ENV_FILE\"",
            "cat \"$ROOT/.env\"",
        ),
        ("F=.env\nF=x\ncat $F", "cat $F", "cat $F"),
        ("export F=.env; cat ${F}", "cat ${F}", "cat .env"),
        ("F=.env x\ncat $F", "cat $F", "cat $F"),
        ("a;F=.env # c\ncat $F", "cat $F", "cat .env"),
        ("F+=x\nF=.env\ncat $F", "cat $F", "cat $F"),
        ("local F='.env'\ncat $F $G", "cat $F $G", "cat .env $G"),
        ("XF=.env\ncat $XF $F", "cat $XF $F", "cat .env $F"),
        ("$F=.env\ncat $F", "cat $F", "cat $F"),
        ("(F=.env)\ncat $F", "cat $F", "cat $F"),
        ("F=$(x)\ncat $F", "cat $F", "cat $F"),
    ] {
        assert_eq!(bind_names(text).apply(stmt), expected, "{text:?}");
    }
}
