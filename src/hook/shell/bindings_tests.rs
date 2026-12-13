use super::*;

fn bound(text: &str) -> Vec<(String, String, usize)> {
    literal_bindings(text)
        .into_iter()
        .map(|(k, b)| (k, b.value, b.end))
        .collect()
}

#[test]
fn a_literal_assigned_once_unconditionally_binds() {
    assert_eq!(
        bound("P=/a; kubectl get --raw \"$P/x\""),
        vec![("P".into(), "/a".into(), 4)]
    );
    assert_eq!(
        bound("export P='x'; echo ${P}"),
        vec![("P".into(), "x".into(), 12)]
    );
}

#[test]
fn anything_that_could_rebind_out_of_sight_binds_nothing() {
    for text in [
        "true && P=/a; echo $P",
        "P=/a; read P; echo $P",
        "P=/a; for x in 1; do :; done; echo $P",
        "P=/a; P=/b; echo $P",
        "P=$x; echo $P",
        "P=/a; (echo $P)",
        "P=/a; echo ${P:-x}",
        "P=/a | cat; echo $P",
        "P=/a; source f; echo $P",
        "export P\"\"Q=x; echo $PQ",
    ] {
        assert_eq!(bound(text), Vec::new(), "{text}");
    }
}

#[test]
fn a_bare_use_of_the_name_defeats_the_binding() {
    assert_eq!(bound("P=/a; printf -v P x; echo $P"), Vec::new());
    assert_eq!(
        bound("P=/a; echo $P ${P}"),
        vec![("P".into(), "/a".into(), 4)]
    );
}

#[test]
fn a_binding_applies_only_after_its_statement_ends() {
    let b = literal_bindings("P=/a; echo $P");
    assert_eq!(resolve("echo $P ${P} $Px", &b, 4), "echo /a /a $Px");
    assert_eq!(resolve("echo $P", &b, 3), "echo $P");
    assert!(only_reads_elsewhere("P=1 $P ${P}", "P", 0));
    assert!(!only_reads_elsewhere("P=1 P", "P", 0));
}
