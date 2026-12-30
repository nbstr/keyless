//! The scan's bounds: a call that grows past them is an overrun, and the
//! paths a hostile call could stretch stay linear.

use super::*;

#[test]
fn a_variable_that_names_itself_is_an_overrun_not_a_hang() {
    within(a_variable_that_names_itself_is_an_overrun_not_a_hang_body);
}

fn a_variable_that_names_itself_is_an_overrun_not_a_hang_body() {
    for cmd in ["F='$F$F'; cat $F", "F='$F$F$F$F'; echo $F"] {
        let found = scan(&bash_in(cmd, ""), &Config::default()).unwrap();
        assert!(found.reading.overrun, "{cmd}");
    }
    // An ordinary literal is substituted in place, separators kept.
    assert!(has("X=op; $X read x", "op", "read x"));
}

#[test]
fn a_long_stack_of_keyless_runs_is_walked_once() {
    within(a_long_stack_of_keyless_runs_is_walked_once_body);
}

fn a_long_stack_of_keyless_runs_is_walked_once_body() {
    let cmd = format!("{}railway variables", "keyless run -s A -- ".repeat(2000));
    let started = std::time::Instant::now();
    assert!(has(&cmd, "railway", "variables"));
    let sealed = format!("keyless run --sealed -- {cmd}");
    let found = scan(&bash_in(&sealed, ""), &Config::default()).unwrap();
    assert!(found.acts.iter().all(|a| a.head != "railway"));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn one_expansion_past_its_growth_budget_is_an_overrun_inside_the_work_bound() {
    let cmd = format!("A={}; echo {}", "x".repeat(1000), "$A ".repeat(70));
    let found = scan(&bash_in(&cmd, ""), &Config::default()).unwrap();
    assert!(found.reading.overrun);
    // Under the budget, the same shape is substituted and read.
    let small = format!("A={}; echo {}", "x".repeat(1000), "$A ".repeat(10));
    assert!(
        !scan(&bash_in(&small, ""), &Config::default())
            .unwrap()
            .reading
            .overrun
    );
}
