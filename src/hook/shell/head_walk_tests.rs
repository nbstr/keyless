use super::*;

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
fn a_known_option_gives_one_reading() {
    assert_eq!(names("sudo -u x cat f"), some(&["cat"]));
}

#[test]
fn an_unknown_option_is_read_both_ways_primary_as_a_flag() {
    assert_eq!(names("sudo --frob x cat f"), some(&["x", "cat"]));
    assert_eq!(names("sudo -Z x cat f"), some(&["x", "cat"]));
}

#[test]
fn an_ambiguous_option_is_read_both_ways() {
    assert_eq!(names("sudo -h x cat"), some(&["x", "cat"]));
}

#[test]
fn readings_are_deduplicated_so_they_stay_linear() {
    let stmt = format!("sudo {}cat", "-Z ".repeat(12));
    let walk = head_walk(&stmt);
    assert_eq!(
        walk.readings.len(),
        13,
        "one reading per option, not one per path"
    );
}

#[test]
fn a_malformed_positional_is_also_read_as_the_command() {
    assert_eq!(names("timeout 5 cat"), some(&["cat"]));
    assert_eq!(names("timeout cat f"), some(&["f", "cat"]));
}

#[test]
fn a_wrapper_left_with_nothing_after_it_reads_no_head() {
    let walk = head_walk("env");
    assert_eq!(walk.readings.len(), 1);
    assert_eq!(walk.readings[0].head, None);
    let wrapper = walk.readings[0].last_wrapper.clone().unwrap();
    assert_eq!((wrapper.name.as_str(), wrapper.end), ("env", 3));
    assert_eq!(walk.readings[0].wrapped_at, Some(0));
}

#[test]
fn values_hold_option_values_and_positionals_never_redirect_targets() {
    let walk = head_walk("timeout -s KILL 5 cat > out");
    assert_eq!(walk.values.into_iter().collect::<Vec<_>>(), vec![11, 16]);
}

#[test]
fn watch_joins_everything_from_its_command_to_the_end() {
    let walk = head_walk("watch -n 1 ls -l");
    assert_eq!(
        walk.strings,
        vec![CommandString {
            start: 11,
            end: 16,
            joined: true
        }]
    );
}

#[test]
fn a_runner_sits_between_wrappers_and_ends_their_grammar() {
    assert_eq!(names("sudo cq run -- -u cat"), some(&["cat"]));
    assert_eq!(names("cq run -- sudo -u x cat"), some(&["cat"]));
}

#[test]
fn a_flag_with_no_wrapper_before_it_is_skipped() {
    assert_eq!(names("-x cat"), some(&["cat"]));
    assert_eq!(names("sudo -- -u cat"), some(&["cat"]), "options end at --");
}
