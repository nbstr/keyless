use super::*;

fn interps() -> [&'static str; 4] {
    ["bash", "sh", "python3", "node"]
}

#[test]
fn a_shells_quoted_argument_is_code_nested_to_its_depth() {
    assert_eq!(
        interpreter_payloads("bash -c 'sh -c \"op read x\"'", &interps(), 2),
        vec!["sh -c \"op read x\"", "op read x"]
    );
    assert_eq!(
        interpreter_payloads("bash -c 'sh -c \"op read x\"'", &interps(), 1),
        vec!["sh -c \"op read x\""]
    );
}

#[test]
fn a_scripts_argument_is_not_code() {
    assert!(interpreter_payloads("python3 find.py 'pass x'", &interps(), 2).is_empty());
    assert_eq!(
        interpreter_payloads("python3 -c 'print(1)'", &interps(), 2),
        vec!["print(1)"]
    );
    assert!(interpreter_payloads("cat 'x'", &interps(), 2).is_empty());
}

#[test]
fn script_c_hands_over_code_whatever_the_list_says() {
    assert_eq!(
        interpreter_payloads("script -qc 'ls' /dev/null", &interps(), 2),
        vec!["ls"]
    );
}

#[test]
fn a_wrappers_command_string_is_a_payload_whatever_the_head() {
    assert_eq!(
        interpreter_payloads("su -c 'bash -c \"zz rd\"' root", &interps(), 2),
        vec!["bash -c \"zz rd\"", "zz rd"]
    );
    assert_eq!(
        interpreter_payloads("watch 'zz rd'", &interps(), 2),
        vec!["zz rd"]
    );
    assert!(interpreter_payloads("su -c 'zz' root", &interps(), 0).is_empty());
}

#[test]
fn an_ansi_c_string_is_a_payload_decoded() {
    assert_eq!(
        interpreter_payloads("bash -c $'zz rd'", &interps(), 2),
        vec!["zz rd"]
    );
}

#[test]
fn a_word_joined_from_quoted_pieces_is_read_joined_too() {
    assert_eq!(
        interpreter_payloads("bash -c 'op '\"read x\"", &interps(), 2),
        vec!["op read x"]
    );
    assert_eq!(
        interpreter_payloads("bash -c 'o''p read x'", &interps(), 2),
        vec!["o''p read x", "op read x"],
        "raw and joined, as an operand is read raw and collapsed"
    );
    assert_eq!(
        interpreter_payloads("bash -c 'env'", &interps(), 2),
        vec!["env"],
        "one quoted string joins to itself and is read once"
    );
    assert_eq!(
        code_words("sh -c plain", &words("sh -c plain")),
        Vec::<String>::new(),
        "an unquoted word is joined from nothing"
    );
}

#[test]
fn a_payload_carries_the_offset_of_the_statement_that_hands_it_on() {
    assert_eq!(
        interpreter_payloads_at("cd sub && bash -c 'sh -c \"env\"'", &interps(), 2),
        vec![(10, "sh -c \"env\"".to_owned()), (10, "env".to_owned())]
    );
}
