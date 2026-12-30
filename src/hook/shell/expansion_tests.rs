use super::*;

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
fn an_expansion_keeps_every_separator_in_place() {
    assert_eq!(
        expansion("F=.env; cat $F | wc").as_deref(),
        Some("F=.env; cat .env | wc")
    );
    assert_eq!(
        expansion("echo $(cat $F)").as_deref(),
        Some("echo $(cat $F)")
    );
    assert_eq!(expansion("plain").as_deref(), Some("plain"));
}

#[test]
fn another_reading_of_a_statement_is_expanded_once() {
    assert_eq!(
        expand_local_assignments("F=x; sudo --frob y cat $F", EXPAND_LIMIT),
        "F=x\nsudo --frob y cat x"
    );
}

#[test]
fn an_expansion_stops_at_its_growth_bound() {
    let cmd = format!("F={}; echo {}", "a".repeat(1000), "$F ".repeat(70));
    assert_eq!(expansion(&cmd), None);
    let short = format!("F={}; echo {}", "a".repeat(1000), "$F ".repeat(60));
    assert!(expansion(&short).is_some());
}
