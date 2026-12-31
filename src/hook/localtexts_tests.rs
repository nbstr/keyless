//! Every text a local shell runs. Expected answers are Python's
//! `localtexts.local_texts(cmd, ["/s"])` on the same command.

use super::{Kind, local_texts};
use crate::hook::pyos::Host;

#[test]
fn each_text_a_local_shell_runs_comes_with_its_kind_and_directories() {
    let host = Host {
        home_var: Some("/h".into()),
        cwd: Some("/".into()),
    };
    type Expected<'a> = Vec<(Kind, &'a str, Vec<&'a str>)>;
    let cases: Vec<(&str, Expected<'_>)> = vec![
        ("cat .env", vec![(Kind::Call, "cat .env", vec!["/s"])]),
        (
            "echo \"$(cat .env)\"",
            vec![
                (Kind::Call, "echo \"$(cat .env)\"", vec!["/s"]),
                (Kind::Substitution, "cat .env", vec!["/s"]),
            ],
        ),
        (
            "echo '$(cat .env)'",
            vec![(Kind::Call, "echo '$(cat .env)'", vec!["/s"])],
        ),
        (
            "bash -c 'cat .env'",
            vec![
                (Kind::Call, "bash -c 'cat .env'", vec!["/s"]),
                (Kind::ShellCode, "cat .env", vec!["/s"]),
            ],
        ),
        (
            "cd /x && bash -c 'cat a'",
            vec![
                (Kind::Call, "cd /x && bash -c 'cat a'", vec!["/s"]),
                (Kind::ShellCode, "cat a", vec!["/x"]),
            ],
        ),
        (
            "bash <<EOF\ncat .env\nEOF",
            vec![
                (Kind::Call, "bash <<EOF\ncat .env\nEOF", vec!["/s"]),
                (Kind::Fed, "cat .env", vec!["/s"]),
            ],
        ),
        (
            "cat <<EOF | sh\ncat .env\nEOF",
            vec![
                (Kind::Call, "cat <<EOF | sh\ncat .env\nEOF", vec!["/s"]),
                (Kind::Fed, "cat .env", vec!["/s"]),
            ],
        ),
        (
            "bash x.sh <<EOF\ncat .env\nEOF",
            vec![(Kind::Call, "bash x.sh <<EOF\ncat .env\nEOF", vec!["/s"])],
        ),
        (
            "cat > n.md <<EOF\ncat .env\nEOF",
            vec![(Kind::Call, "cat > n.md <<EOF\ncat .env\nEOF", vec!["/s"])],
        ),
        (
            "ssh h 'cat .env'",
            vec![(Kind::Call, "ssh h 'cat .env'", vec!["/s"])],
        ),
        (
            "bash -c 'echo $(cat .env)'",
            vec![
                (Kind::Call, "bash -c 'echo $(cat .env)'", vec!["/s"]),
                (Kind::ShellCode, "echo $(cat .env)", vec!["/s"]),
                (Kind::Substitution, "cat .env", vec!["/s"]),
            ],
        ),
        (
            "cd /x; echo `cat a`",
            vec![
                (Kind::Call, "cd /x; echo `cat a`", vec!["/s"]),
                (Kind::Substitution, "cat a", vec!["/x", "/s"]),
            ],
        ),
        (
            "eval 'cat .env'",
            vec![
                (Kind::Call, "eval 'cat .env'", vec!["/s"]),
                (Kind::ShellCode, "cat .env", vec!["/s"]),
            ],
        ),
        (
            "bash -c \"bash -c 'bash -c \\\"bash -c cat\\\"'\"",
            vec![
                (
                    Kind::Call,
                    "bash -c \"bash -c 'bash -c \\\"bash -c cat\\\"'\"",
                    vec!["/s"],
                ),
                (
                    Kind::ShellCode,
                    "bash -c 'bash -c \\\"bash -c cat\\\"'",
                    vec!["/s"],
                ),
                (
                    Kind::ShellCode,
                    "bash -c 'bash -c \"bash -c cat\"'",
                    vec!["/s"],
                ),
                (Kind::ShellCode, "bash -c \\\"bash -c cat\\\"", vec!["/s"]),
                (Kind::ShellCode, "bash -c \"bash -c cat\"", vec!["/s"]),
                (Kind::ShellCode, "\"bash", vec!["/s"]),
                (Kind::ShellCode, "bash -c cat", vec!["/s"]),
            ],
        ),
    ];
    for (cmd, expected) in cases {
        let got: Vec<(Kind, String, Vec<String>)> = local_texts(cmd, &vec!["/s".to_owned()], &host)
            .unwrap()
            .into_iter()
            .map(|t| (t.kind.unwrap(), t.text, t.cwds))
            .collect();
        let expected: Vec<(Kind, String, Vec<String>)> = expected
            .into_iter()
            .map(|(k, t, c)| (k, t.to_owned(), c.into_iter().map(str::to_owned).collect()))
            .collect();
        assert_eq!(got, expected, "{cmd:?}");
    }
}
