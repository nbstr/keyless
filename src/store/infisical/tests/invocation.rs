use super::{argv, store_from, store_from_with_env};
use crate::store::Store;
use crate::store::infisical::commands::TELEMETRY_OFF;
use crate::store::infisical::failure::CHILD_EXIT_MARKER;

#[test]
fn the_invocation_uses_run_and_no_verb_that_prints_a_value() {
    // The security property of this adapter, asserted on the argv itself.
    // `secrets`, `export` and `secrets get` all write plaintext to stdout
    // and are denied at the harness level; if one ever appears here, this
    // adapter has become the way around that.
    let store = store_from(r#"{"secrets":{"DECOY":{"env":"dev"}}}"#);
    let argv = argv(&store, "DECOY");
    assert_eq!(argv.get(1).map(String::as_str), Some("run"));
    for forbidden in ["secrets", "export", "get", "read", "reveal"] {
        assert!(
            !argv.iter().any(|arg| arg == forbidden),
            "`{forbidden}` appeared in {argv:?}"
        );
    }
}

#[test]
fn telemetry_is_switched_off_on_every_call() {
    // The vendor CLI defaults telemetry ON. Shelling out with default flags
    // would make `keyless` the reason a report leaves the machine, which
    // its own README forbids.
    let store = store_from_with_env("{}", "dev");
    assert!(argv(&store, "ANY").iter().any(|arg| arg == TELEMETRY_OFF));
}

#[test]
fn the_log_destination_is_pinned_so_an_env_var_cannot_poison_the_probe() {
    // The CLI reads its log destination from LOG_DESTINATION as well as
    // from the flag. With that set to `stdout`, log lines would interleave
    // with the value being read. The explicit flag wins — measured.
    let store = store_from_with_env("{}", "dev");
    let argv = argv(&store, "ANY");
    assert!(argv.iter().any(|arg| arg == "--log-destination=stderr"));
    assert!(argv.iter().any(|arg| arg == "--silent"));
}

#[test]
fn the_key_is_an_argument_to_the_probe_and_never_shell_text() {
    // A name with shell metacharacters must arrive as one argv element.
    // There is no shell in this pipeline, and this asserts it stays that
    // way: `-c`, `sh` or a joined command string would all show up here.
    let store = store_from(r#"{"secrets":{"WEIRD":{"env":"dev","key":"A; rm -rf /"}}}"#);
    let argv = argv(&store, "WEIRD");
    assert_eq!(argv.last().map(String::as_str), Some("A; rm -rf /"));
    assert!(!argv.iter().any(|arg| arg == "-c"));
}

#[test]
fn the_separator_precedes_the_probe_binary() {
    // Without `--`, the CLI parses the probe's own arguments as its own.
    let store = store_from_with_env("{}", "dev");
    let argv = argv(&store, "ANY");
    let separator = argv
        .iter()
        .position(|arg| arg == "--")
        .expect("the invocation must separate the child command");
    assert!(
        argv.get(separator + 1)
            .is_some_and(|arg| arg.contains("printenv"))
    );
}

#[test]
fn project_coordinates_are_passed_only_when_configured() {
    let bare = store_from_with_env("{}", "dev");
    assert!(
        !argv(&bare, "ANY")
            .iter()
            .any(|arg| arg.contains("projectId"))
    );

    let pinned = store_from_with_env(
        r#"{"stores":{"infisical":{"project_id":"abc-123","config_dir":"/tmp/proj"}}}"#,
        "dev",
    );
    let argv = argv(&pinned, "ANY");
    assert!(argv.iter().any(|arg| arg == "--projectId=abc-123"));
    assert!(argv.iter().any(|arg| arg == "/tmp/proj"));
}

#[test]
fn a_missing_binary_degrades_rather_than_panicking() {
    // An environment is supplied, so the adapter genuinely reaches for the
    // binary. Without one it would refuse before spawning and this test
    // would pass for the wrong reason.
    let store = store_from_with_env(
        r#"{"stores":{"infisical":{"binary":"/nonexistent/keyless-test/infisical"}}}"#,
        "dev",
    );
    let error = store
        .resolve("ANY")
        .expect_err("a missing binary must error");
    assert!(error.to_string().contains("unavailable"));
    assert!(store.health().is_err());
}

#[test]
fn the_child_exit_marker_is_what_separates_absent_from_broken() {
    // A guard on the one string this adapter reads out of vendor output. It
    // is documented as measured; if someone edits it to something the CLI
    // never prints, every unset name starts reporting as a backend failure.
    assert_eq!(CHILD_EXIT_MARKER, "exit status");
    assert!("failed to wait for command termination: exit status 1".contains(CHILD_EXIT_MARKER));
    assert!(
        !"Please either run infisical init to connect to a project".contains(CHILD_EXIT_MARKER)
    );
}
