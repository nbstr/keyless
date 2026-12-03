use super::KeychainManager;
use crate::config::{Config, SecretRoute};
use crate::secret::Secret;
use crate::store::manage::Manage;
use std::path::PathBuf;

// -----------------------------------------------------------------------
// Writing. The value goes on stdin, twice, and never into an argument.
// -----------------------------------------------------------------------

fn manager_from(json: &str) -> KeychainManager {
    let config: Config = serde_json::from_str(json).expect("valid config");
    KeychainManager::from_config(&config)
}

fn route(json: &str) -> SecretRoute {
    serde_json::from_str(json).expect("valid route")
}

/// A `security` stand-in that records its argv and its stdin.
fn stub_security(dir: &std::path::Path, exit: i32, complaint: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).expect("mkdir");
    let stub = dir.join("security-record");
    // The complaint goes through a file rather than into the script body:
    // `security`'s real wording is `passwords don't match`, and an apostrophe
    // inside a single-quoted shell string is a syntax error. Inlining it made
    // this stub fail to parse, and the adapter then reported the shell's error
    // instead of the vendor's — a fixture bug that reads as a real refusal.
    let complaint_file = dir.join("complaint");
    std::fs::write(&complaint_file, complaint).expect("write the complaint");
    // `find-generic-password` answers with the first line the write was fed,
    // which is what a real keychain holds after `security` took its value from
    // stdin. The write records its process group too, so a test can tell
    // whether the child was given a session of its own.
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = find-generic-password ]; then\n\
           [ -f '{stdin}' ] || exit 44\n\
           head -n 1 '{stdin}'\n\
           exit 0\n\
         fi\n\
         printf '%s\\n' \"$@\" > '{argv}'\n\
         ps -o pgid= -p $$ | tr -d ' ' > '{pgid}'\n\
         echo $$ > '{pid}'\n\
         cat > '{stdin}'\n\
         cat '{complaint}' >&2\n\
         exit {exit}\n",
        argv = dir.join("argv").display(),
        stdin = dir.join("stdin").display(),
        pgid = dir.join("pgid").display(),
        pid = dir.join("pid").display(),
        complaint = complaint_file.display(),
    );
    std::fs::write(&stub, body).expect("write stub");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    stub
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "keyless-kcw-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn the_value_reaches_stdin_twice_and_never_an_argument() {
    // Both halves matter. `security` asks for the password and then asks
    // again; a single line makes it read end of input for the second, the two
    // disagree, and it exits 0 having stored an empty value.
    let dir = scratch("stdin");
    let stub = stub_security(&dir, 0, "");
    let manager = manager_from(&format!(
        r#"{{"stores":{{"keychain":{{"service":"svc","binary":"{}"}}}}}}"#,
        stub.display()
    ));

    let value = "decoy-keychain-write-3131";
    let stored = manager
        .store("DECOY", &route("{}"), &Secret::new(value.to_owned()))
        .expect("the stub must accept the write");
    assert_eq!(stored.location, "keychain svc/DECOY");

    let seen = std::fs::read_to_string(dir.join("stdin")).expect("the stub read stdin");
    assert_eq!(
        seen,
        format!("{value}\n{value}\n"),
        "the value must arrive twice, because `security` asks twice"
    );

    let argv = std::fs::read_to_string(dir.join("argv")).expect("the stub recorded its argv");
    assert!(
        !argv.contains(value),
        "the value reached the command line: {argv}"
    );
    assert!(argv.lines().any(|arg| arg == "-w"), "{argv}");
    assert!(
        argv.lines().any(|arg| arg == "-U"),
        "without -U a second write fails instead of rotating: {argv}"
    );
    // `-w` must be the LAST argument: `security` reads its value from the next
    // one, so anything after it would be taken as the password.
    assert_eq!(argv.lines().last(), Some("-w"), "{argv}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_write_runs_in_a_session_of_its_own_so_no_terminal_can_answer_for_stdin() {
    // `security` reads its password from the controlling terminal when there
    // is one and ignores the piped value. Only a child that leads its own
    // session has no controlling terminal, and a session leader is the
    // leader of its process group: pgid == pid is the observable proof.
    let dir = scratch("session");
    let stub = stub_security(&dir, 0, "");
    let manager = manager_from(&format!(
        r#"{{"stores":{{"keychain":{{"binary":"{}"}}}}}}"#,
        stub.display()
    ));
    manager
        .store(
            "DECOY",
            &route("{}"),
            &Secret::new("decoy-session-4242".to_owned()),
        )
        .expect("the stub must accept the write");
    let pid = std::fs::read_to_string(dir.join("pid")).expect("the stub recorded its pid");
    let pgid = std::fs::read_to_string(dir.join("pgid")).expect("the stub recorded its pgid");
    assert_eq!(
        pid.trim(),
        pgid.trim(),
        "`security` shared keyless's process group, so it can still reach the terminal"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `security` whose write exits 0 and whose read-back prints `held`, the
/// way the real one behaves after it answered its prompts from somewhere
/// other than the value it was fed.
fn stub_security_holding(dir: &std::path::Path, held: Option<&str>) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).expect("mkdir");
    let stub = dir.join("security-holding");
    let find = match held {
        Some(held) => {
            std::fs::write(dir.join("held"), format!("{held}\n")).expect("write held");
            format!("cat '{}'; exit 0", dir.join("held").display())
        }
        None => "exit 44".to_owned(),
    };
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = find-generic-password ]; then {find}; fi\n\
         cat > /dev/null\n\
         exit 0\n"
    );
    std::fs::write(&stub, body).expect("write stub");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    stub
}

#[test]
fn a_write_that_did_not_land_is_refused_even_though_security_exits_zero() {
    // The incident: `security` exited 0 with nothing on stderr and the item
    // held an empty value. Only reading the item back can see that.
    for (tag, held, expected) in [
        ("held-empty", Some(""), "empty"),
        ("held-other", Some("some-other-value"), "different value"),
        ("held-none", None, "no item"),
    ] {
        let dir = scratch(tag);
        let stub = stub_security_holding(&dir, held);
        let manager = manager_from(&format!(
            r#"{{"stores":{{"keychain":{{"binary":"{}"}}}}}}"#,
            stub.display()
        ));
        let error = manager
            .store(
                "DECOY",
                &route("{}"),
                &Secret::new("decoy-landed-5151".to_owned()),
            )
            .map(|_| String::new())
            .unwrap_or_else(|error| error.to_string());
        assert!(error.contains("reported the write"), "{tag}: {error}");
        assert!(error.contains(expected), "{tag}: {error}");
        assert!(
            !error.contains("decoy-landed-5151"),
            "{tag}: the error carried the value: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn the_identity_says_there_is_no_separate_manager_here() {
    // Honest rather than symmetrical. The login keychain has one owner and
    // every session already has it, so claiming a manager identity would be a
    // claim about a boundary that does not exist.
    let identity = manager_from("{}").identity();
    assert!(identity.contains("no separate manager"), "{identity}");
    assert!(!identity.contains("(manager)"), "{identity}");
}

#[test]
fn a_value_with_a_line_break_is_refused_rather_than_cut_in_half() {
    // `security` reads one line, so storing this would keep only the first —
    // a credential silently truncated, which fails later and somewhere else.
    let dir = scratch("newline");
    let stub = stub_security(&dir, 0, "");
    let manager = manager_from(&format!(
        r#"{{"stores":{{"keychain":{{"binary":"{}"}}}}}}"#,
        stub.display()
    ));
    for awkward in ["first\nsecond", "trailing\r"] {
        let error = manager
            .store("DECOY", &route("{}"), &Secret::new(awkward.to_owned()))
            .map(|_| String::new())
            .unwrap_or_else(|error| error.to_string());
        assert!(error.contains("line break"), "{error}");
    }
    assert!(
        !dir.join("stdin").exists(),
        "the refusal still spawned `security`"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_empty_value_is_refused_before_anything_is_spawned() {
    let dir = scratch("empty");
    let stub = stub_security(&dir, 0, "");
    let manager = manager_from(&format!(
        r#"{{"stores":{{"keychain":{{"binary":"{}"}}}}}}"#,
        stub.display()
    ));
    let error = manager
        .store("DECOY", &route("{}"), &Secret::new(String::new()))
        .map(|_| String::new())
        .unwrap_or_else(|error| error.to_string());
    assert!(error.contains("empty"), "{error}");
    assert!(!dir.join("stdin").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_confirmation_mismatch_is_refused_even_though_security_exits_zero() {
    // Measured 2026-08-08: fed one line, `security` complains, re-prompts,
    // accepts two empty answers and exits 0 with an EMPTY item stored. Exit
    // status alone is therefore not evidence that anything was written.
    let dir = scratch("mismatch");
    // The vendor's exact wording, apostrophe included.
    let stub = stub_security(&dir, 0, "passwords don't match");
    assert!(dir.join("complaint").exists());
    let manager = manager_from(&format!(
        r#"{{"stores":{{"keychain":{{"binary":"{}"}}}}}}"#,
        stub.display()
    ));
    let error = manager
        .store(
            "DECOY",
            &route("{}"),
            &Secret::new("decoy-value-77".to_owned()),
        )
        .map(|_| String::new())
        .unwrap_or_else(|error| error.to_string());
    assert!(error.contains("different"), "{error}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_route_overrides_the_service_and_the_account_on_a_write_too() {
    let dir = scratch("routed");
    let stub = stub_security(&dir, 0, "");
    let manager = manager_from(&format!(
        r#"{{"stores":{{"keychain":{{"service":"base","binary":"{}"}}}}}}"#,
        stub.display()
    ));
    let stored = manager
        .store(
            "DECOY",
            &route(r#"{"service":"other","account":"acct"}"#),
            &Secret::new("decoy-value-88".to_owned()),
        )
        .expect("write");
    assert_eq!(stored.location, "keychain other/acct");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_backend_failure_is_reported_from_stderr_only() {
    let dir = scratch("failure");
    let stub = stub_security(&dir, 51, "security: User interaction is not allowed.");
    let manager = manager_from(&format!(
        r#"{{"stores":{{"keychain":{{"binary":"{}"}}}}}}"#,
        stub.display()
    ));
    let error = manager
        .store(
            "DECOY",
            &route("{}"),
            &Secret::new("decoy-value-99".to_owned()),
        )
        .map(|_| String::new())
        .unwrap_or_else(|error| error.to_string());
    assert!(error.contains("User interaction"), "{error}");
    assert!(
        !error.contains("decoy-value-99"),
        "the error carried the value: {error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
