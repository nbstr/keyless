//! The kubectl verb path. Expected answers are Python's `kubectl.py`.

use super::{kubectl_args, kubectl_path, opaque_substitutions};

fn path(cmd: &str) -> Option<String> {
    let toks: Vec<&str> = cmd.split(' ').collect();
    let (head, rest) = toks.split_first().unwrap();
    kubectl_path(head, rest)
}

#[test]
fn a_secret_type_in_any_spelling_or_slot_is_moved_after_the_verb() {
    assert_eq!(
        path("kubectl get secret db -o yaml").unwrap(),
        "get secret db"
    );
    assert_eq!(
        path("kubectl -n prod get Secrets.v1. db").unwrap(),
        "get secret db"
    );
    assert_eq!(path("kubectl get cm,secret").unwrap(), "get secret");
    assert_eq!(
        path("kubectl get pod/a secret/b").unwrap(),
        "get secret pod/a"
    );
    assert_eq!(path("kubectl get pod db -o yaml").unwrap(), "get pod db");
    assert_eq!(path("kubectl get all").unwrap(), "get all");
}

#[test]
fn a_type_or_verb_decided_at_run_time_is_read_as_the_secret_read() {
    assert_eq!(path("kubectl get $2 db -o json").unwrap(), "get secret db");
    assert_eq!(path("kubectl $V secret").unwrap(), "get secret");
    // A NAME through a variable names a pod whatever it holds.
    assert_eq!(path("kubectl get pod $P").unwrap(), "get pod $P");
}

#[test]
fn a_raw_path_reads_a_secret_when_it_names_one_or_is_not_literal() {
    assert_eq!(
        path("kubectl get --raw /api/v1/secrets").unwrap(),
        "get secret"
    );
    assert_eq!(path("kubectl get --raw=/x/$NS").unwrap(), "get secret");
    assert_eq!(path("kubectl get --raw /x/proxy?q=$Q").unwrap(), "get");
}

#[test]
fn an_unknown_flag_before_the_type_is_also_read_as_taking_an_operand() {
    assert_eq!(path("kubectl get --weird x secret").unwrap(), "get secret");
    assert_eq!(path("kubectl get --weird secret").unwrap(), "get secret");
}

#[test]
fn porter_hands_kubectl_what_follows_its_own_flags_or_its_dashdash() {
    assert_eq!(
        kubectl_args(
            "porter",
            &["--project", "p", "kubectl", "--", "get", "secret"]
        )
        .unwrap(),
        ["get", "secret"]
    );
    assert_eq!(
        kubectl_args("porter", &["kubectl", "--cluster", "c", "get", "secret"]).unwrap(),
        ["get", "secret"]
    );
    assert!(kubectl_args("porter", &["apply"]).is_none());
    assert!(kubectl_args("oc", &["get"]).is_none());
    assert_eq!(
        path("kubectl apply view-last-applied secret x").unwrap(),
        "apply view-last-applied secret x"
    );
}

#[test]
fn a_substitution_becomes_one_opaque_word() {
    assert_eq!(
        opaque_substitutions("kubectl get $(echo s) db"),
        "kubectl get $SUBST db"
    );
    assert_eq!(opaque_substitutions("a `b` c $(d)"), "a $SUBST c $SUBST");
    assert_eq!(opaque_substitutions("plain"), "plain");
}
