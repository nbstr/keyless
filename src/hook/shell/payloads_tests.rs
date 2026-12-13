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
fn an_earlier_literal_assignment_expands_and_nothing_else_does() {
    assert_eq!(
        expand_local_assignments("F=.env; cat $F ${F}", EXPAND_LIMIT),
        "F=.env\ncat .env .env"
    );
    assert_eq!(
        expand_local_assignments("cat $F; F=x", EXPAND_LIMIT),
        "cat $F\nF=x"
    );
    assert_eq!(
        expand_local_assignments("F=$(x); cat $F", EXPAND_LIMIT),
        "F=$(\nx\ncat $F"
    );
    assert_eq!(
        expand_local_assignments("no dollar", EXPAND_LIMIT),
        "no dollar"
    );
}

#[test]
fn the_name_limit_also_stops_a_reassignment() {
    assert_eq!(
        expand_local_assignments("A=1; B=2; echo $A$B", 1),
        "A=1\nB=2\necho 1$B"
    );
    assert_eq!(
        expand_local_assignments("A=1; A=2; echo $A", 1),
        "A=1\nA=2\necho 1"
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
