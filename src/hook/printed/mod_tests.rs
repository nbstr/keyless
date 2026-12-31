//! Which statements print. Expected answers are Python's
//! `printed.printed_texts(text, ["/s"])` on the same text, each text with its
//! kind; every directory is `/s`, since no case moves.

use super::{printed_texts, prints_operands};
use crate::hook::localtexts::Kind;
use crate::hook::pyos::Host;

fn host() -> Host {
    Host {
        home_var: Some("/h".into()),
        cwd: Some("/".into()),
    }
}

#[test]
fn each_statement_prints_only_where_its_output_reaches_the_transcript() {
    type Expected<'a> = Vec<(Option<Kind>, &'a str)>;
    let cases: Vec<(&str, Expected<'_>)> = vec![
        ("cat .env", vec![(None, "cat .env")]),
        ("cat .env > out", vec![(None, "              ")]),
        (
            "cat .env | docker login",
            vec![(None, "         | docker login")],
        ),
        ("cat .env | grep X", vec![(None, "cat .env | grep X")]),
        ("cat .env | grep -q X", vec![(None, "         | grep -q X")]),
        ("TOKEN=$(grep T .env)", vec![(None, "TOKEN=$XXXXXXXXXXXXX")]),
        (
            "echo \"$(cat .env)\"",
            vec![
                (None, "echo \"$XXXXXXXXXX\""),
                (Some(Kind::Substitution), "cat .env"),
            ],
        ),
        (
            "f() { cat .env; }\nls",
            vec![(None, "f() {         ; }\nls")],
        ),
        ("f() { cat .env; }\nf", vec![(None, "f() { cat .env; }\nf")]),
        ("{ cat .env; } > log", vec![(None, "{         ; }      ")]),
        ("exec > log\ncat .env", vec![(None, "          \n        ")]),
        ("cat .env 2>&1 | tail", vec![(None, "cat .env      | tail")]),
        (
            "bash -c 'cat .env'",
            vec![
                (None, "bash -c 'cat .env'"),
                (Some(Kind::ShellCode), "cat .env"),
            ],
        ),
        ("cd /x && cat .env", vec![(None, "cd /x && cat .env")]),
        ("source .env", vec![(None, "source .env")]),
        (
            "cat .env | cut -d= -f1",
            vec![(None, "         | cut -d= -f1")],
        ),
        (
            "for x in a; do cat .env; done | wc",
            vec![(None, "for x in a;            ;      | wc")],
        ),
        ("A=(env x)", vec![(None, "A=(     )")]),
        (
            "cat .env >/dev/stderr",
            vec![(None, "cat .env >/dev/stderr")],
        ),
        (
            "function g { cat .env; }\ng",
            vec![(None, "function g { cat .env; }\ng")],
        ),
        (
            "bash <<EOF\ncat .env\nEOF",
            vec![
                (None, "bash      \n        \nEOF"),
                (Some(Kind::Fed), "cat .env"),
            ],
        ),
        (
            "while read l; do echo $l; done < .env | sort",
            vec![(None, "while read l;           ; done < .env | sort")],
        ),
        (
            "cat .env | sed 's/=.*//'",
            vec![(None, "         | sed 's/=.*//'")],
        ),
        (
            "cat .env | awk -F= '{print $1}'",
            vec![(None, "         | awk -F= '{print $1}'")],
        ),
        (
            "find . -exec sh -c 'cat .env' \\;",
            vec![
                (None, "find . -exec sh -c 'cat .env' \\;"),
                (Some(Kind::ShellCode), "cat .env"),
            ],
        ),
        (
            "find . -exec echo \"$(cat .env)\" \\;",
            vec![
                (None, "find . -exec echo \"$XXXXXXXXXX\" \\;"),
                (Some(Kind::Substitution), "cat .env"),
            ],
        ),
    ];
    for (text, expected) in cases {
        let got: Vec<(Option<Kind>, String)> = printed_texts(text, &vec!["/s".to_owned()], &host())
            .unwrap()
            .into_iter()
            .map(|t| {
                assert_eq!(t.cwds, vec!["/s".to_owned()], "{text:?}");
                (t.kind, t.text)
            })
            .collect();
        let expected: Vec<(Option<Kind>, String)> = expected
            .into_iter()
            .map(|(k, t)| (k, t.to_owned()))
            .collect();
        assert_eq!(got, expected, "{text:?}");
    }
}

#[test]
fn a_statement_prints_its_operands_only_through_a_reader_that_shows_values() {
    for (stmt, expected) in [
        ("cat .env", true),
        ("grep -q X .env", false),
        ("grep X .env", true),
        ("sed -i s/a/b/ .env", false),
        ("sed -n p .env", true),
        ("tee .env", false),
        ("diff a .env", true),
        ("cut -d= -f1 .env", false),
        ("awk -F= \"{print $1}\" .env", false),
        ("awk -F= \"{print $2}\" .env", true),
        ("ls .env", false),
        ("sed s/=.*// .env", false),
        ("sed \"s/=.*/&/\" .env", true),
        ("rg -l X .env", false),
        ("zcat .env.gz", true),
        ("cut -d= -f1,2 .env", true),
    ] {
        let head = crate::hook::shell::head_of(stmt);
        assert_eq!(prints_operands(stmt, &head), expected, "{stmt:?}");
    }
}
