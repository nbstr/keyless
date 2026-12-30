use crate::hook::shell::head::{head_walk, wrapper_command_strings};

fn names(stmt: &str) -> Vec<Option<String>> {
    head_walk(stmt)
        .readings
        .into_iter()
        .map(|r| r.head.map(|w| w.name))
        .collect()
}

fn some(names: &[&str]) -> Vec<Option<String>> {
    names.iter().map(|n| Some((*n).to_owned())).collect()
}

#[test]
fn a_value_option_takes_the_next_word_or_the_rest_of_its_cluster() {
    assert_eq!(names("sudo -u x cat"), some(&["cat"]));
    assert_eq!(names("sudo -ux cat"), some(&["cat"]));
    assert_eq!(names("sudo -Eu x cat"), some(&["cat"]), "after a flag");
}

#[test]
fn an_attached_command_string_starts_after_its_letter() {
    assert_eq!(wrapper_command_strings("su -lc'id' root"), vec!["id"]);
    assert_eq!(wrapper_command_strings("su -c id root"), vec!["id"]);
}

#[test]
fn an_optional_value_is_only_ever_attached() {
    assert_eq!(names("xargs -i cat"), some(&["cat"]));
    assert_eq!(names("xargs -iR cat"), some(&["cat"]));
}

#[test]
fn a_dropping_option_turns_the_login_word_off() {
    assert_eq!(names("runuser -u bob cat"), some(&["cat"]));
    assert_eq!(names("runuser bob cat"), some(&["cat"]), "the login word");
}

#[test]
fn nice_takes_a_number_as_its_option() {
    assert_eq!(names("nice -5 cat"), some(&["cat"]));
    assert_eq!(
        names("nice -²5 cat"),
        some(&["cat"]),
        "isdigit, as Python's"
    );
    let cat = Some("cat".to_owned());
    assert_eq!(
        names("timeout -5 1 cat"),
        vec![cat.clone(), None, cat],
        "`-5` a flag; or `-5` taking `1`, which leaves `cat` as the duration, read both ways"
    );
}

#[test]
fn an_unknown_letter_forks_on_the_rest_of_its_cluster_or_the_next_word() {
    let cat = Some("cat".to_owned());
    assert_eq!(
        names("sudo -Zx cat"),
        vec![cat.clone(), None, cat],
        "`x` a flag, `x` taking `cat`, and `Z` taking `x`"
    );
    assert_eq!(names("sudo -Z x cat"), some(&["x", "cat"]));
}

#[test]
fn a_long_option_carries_its_value_attached_known_or_not() {
    assert_eq!(names("sudo --frob=x cat"), some(&["cat"]));
    assert_eq!(names("sudo --user x cat"), some(&["cat"]));
    assert_eq!(names("sudo --login x"), some(&["x"]));
    assert_eq!(wrapper_command_strings("su --command=id root"), vec!["id"]);
    assert_eq!(wrapper_command_strings("su --command id root"), vec!["id"]);
}
