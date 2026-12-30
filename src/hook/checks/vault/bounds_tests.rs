//! The work bound: a call that unfolds past it is refused, a call within it
//! is read whole, and the hot paths a hostile call could stretch stay linear.

use serde_json::json;

use super::*;
use crate::hook::vaultscan::tests::within;

#[test]
fn a_call_that_unfolds_past_the_work_bound_is_refused_rather_than_cut_short() {
    within(a_call_that_unfolds_past_the_work_bound_is_refused_rather_than_cut_short_body);
}

fn a_call_that_unfolds_past_the_work_bound_is_refused_rather_than_cut_short_body() {
    let value = "x".repeat(2000);
    let refs = vec!["$A"; 200].join(" ");
    let cmd = format!("A={value}; echo {refs}; keyless run -- echo $A");
    let (message, detail) = runner(&cmd, &Config::default()).unwrap();
    assert!(
        message.starts_with("[KL-RUNNER] This command unfolds into more command text"),
        "{message}"
    );
    assert_eq!(detail, json!({"overrun": true}));
    // The same shape, small, is read whole and says nothing.
    assert!(
        runner(
            "A=x; echo $A $A; keyless run -- echo $A",
            &Config::default()
        )
        .is_none()
    );
}

#[test]
fn each_script_read_brings_its_own_work_bound() {
    within(each_script_read_brings_its_own_work_bound_body);
}

fn each_script_read_brings_its_own_work_bound_body() {
    let dir = std::env::temp_dir().join(format!("kl-bound-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let padding = "echo padding line\n".repeat(13_800);
    std::fs::write(dir.join("a.sh"), &padding).unwrap();
    std::fs::write(dir.join("b.sh"), format!("{padding}keyless run -- true\n")).unwrap();
    let call = bash_in("bash a.sh; bash b.sh", dir.to_str().unwrap());
    let verdict = vendor_runner::run(&call, &Config::default()).unwrap();
    assert!(
        verdict.is_none(),
        "two scripts under the byte bound overran: {verdict:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_call_running_hundreds_of_scripts_is_read_in_time() {
    within(a_call_running_hundreds_of_scripts_is_read_in_time_body);
}

fn a_call_running_hundreds_of_scripts_is_read_in_time_body() {
    let dir = std::env::temp_dir().join(format!("kl-many-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cmd = Vec::new();
    for k in 0..400 {
        std::fs::write(dir.join(format!("s{k}.sh")), "true\n").unwrap();
        cmd.push(format!("bash s{k}.sh"));
    }
    std::fs::write(dir.join("s399.sh"), "doppler run -- env\n").unwrap();
    let started = std::time::Instant::now();
    let call = bash_in(&cmd.join("; "), dir.to_str().unwrap());
    assert!(
        vendor_runner::run(&call, &Config::default())
            .unwrap()
            .is_some()
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
