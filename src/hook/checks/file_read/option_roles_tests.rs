//! Which option values are patterns or messages. Expected answers are Python's
//! `optionvalues.option_value_roles(stmt, head_of(stmt))`.

use super::{Role, option_value_roles};
use crate::hook::shell::head_of;

#[test]
fn an_option_value_is_a_pattern_or_a_message_by_the_program_that_takes_it() {
    let cases: Vec<(&str, Vec<(usize, Role)>)> = vec![
        ("grep --regexp=.npmrc x", vec![(5, Role::Pattern)]),
        ("grep -e .env f", vec![(8, Role::Pattern)]),
        ("grep --exclude=.* -r x .", vec![(5, Role::Pattern)]),
        ("grep --exclude .* x", vec![]),
        ("git log --grep=.env", vec![(8, Role::Pattern)]),
        ("git commit -m \"read .env\"", vec![(14, Role::Message)]),
        ("git -C /r commit -m .env", vec![(20, Role::Message)]),
        (
            "gh pr create --title .env --body x",
            vec![(21, Role::Message), (33, Role::Message)],
        ),
        ("rg -g !.env x", vec![(6, Role::Pattern)]),
        ("rg -g .env x", vec![]),
        ("rg --glob=!.env x", vec![(3, Role::Pattern)]),
        ("grep -ie .env f", vec![(9, Role::Pattern)]),
        ("grep -ve .env f", vec![(9, Role::Pattern)]),
        ("grep -A3 -e .env f", vec![(12, Role::Pattern)]),
        ("grep -- -e .env", vec![]),
        ("git grep -e .env", vec![(12, Role::Pattern)]),
        ("egrep -e.env f", vec![(6, Role::Pattern)]),
        ("grep -5e .env f", vec![]),
    ];
    for (stmt, expected) in cases {
        let mut got: Vec<(usize, Role)> = option_value_roles(stmt, &head_of(stmt))
            .into_iter()
            .collect();
        got.sort_by_key(|&(at, _)| at);
        assert_eq!(got, expected, "{stmt:?}");
    }
}
