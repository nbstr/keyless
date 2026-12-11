//! A required run: `keyless run --require` refuses, rather than degrades, on
//! every path that would otherwise start the child without a value it named.
//!
//! Each case asks only what a caller sees: whether the child started (a marker
//! file it writes, which a refused run never creates), the exit code, the
//! state, and whether stderr names the secret and why. Every refusal case has a
//! control beside it in `never_block.rs`, `hostile.rs` or `daemon_degraded.rs`
//! that runs the same fixture WITHOUT `--require` and sees the child start —
//! and the healthy control here proves a required run still injects.

mod support;

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use keyless::State;
use keyless::cmd::run::{Binding, Outcome, RunRequest, TtyPolicy, Unresolved, run_as};
use keyless::error::StoreError;
use keyless::secret::Secret;
use keyless::store::keychain::KeychainStore;
use keyless::store::{self, Invocation, Registry, Store};

use support::always_errors::AlwaysErrors;
use support::{
    DECOY_VALUE, PATIENCE, Stub, client_config, install_executable, scratch, short_socket_path,
    stub_security, within, witness, witnessed,
};

const EX_USAGE: i32 = 64;

/// Run `specs` as a required run, with `unusable` standing for requests that
/// never parsed.
fn run_required(
    registry: &Registry,
    specs: &[&str],
    unusable: &[String],
    argv: &[OsString],
) -> (Outcome, String) {
    let bindings: Vec<Binding> = specs
        .iter()
        .map(|spec| Binding::parse(spec).expect("test specs are well formed"))
        .collect();
    let mut notes: Vec<u8> = Vec::new();
    let outcome = run_as(
        RunRequest {
            bindings: &bindings,
            unusable,
            argv,
            registry,
            audit: None,
            warnings: &[],
            tty: TtyPolicy::Pipes,
        },
        Unresolved::Refuse,
        &mut notes,
    )
    .expect("a refusal is an outcome, never an error");
    (outcome, String::from_utf8_lossy(&notes).into_owned())
}

/// The three things every refusal here must be: no child, exit 64, `REFUSED`,
/// and a line on stderr naming `name` with `why` in it.
fn assert_refused(outcome: &Outcome, notes: &str, marker: &Path, name: &str, why: &str) {
    assert!(!marker.exists(), "the child started: {notes}");
    assert_eq!(outcome.exit_code, EX_USAGE, "{notes}");
    assert_eq!(outcome.state, State::Refused, "{notes}");
    assert!(
        notes.contains("REFUSED") && notes.contains("the command was not run"),
        "no refusal banner: {notes}"
    );
    let line = notes
        .lines()
        .find(|line| line.contains(&format!("`{name}`: required, and")))
        .unwrap_or_else(|| panic!("no line names `{name}` as required: {notes}"));
    assert!(
        line.contains(why),
        "the line does not say why ({why}): {line}"
    );
    assert!(
        !notes.contains("DEGRADED"),
        "a refused run degraded: {notes}"
    );
}

/// A backend that hands back exactly the value it was built with.
struct Hands(&'static str, String);

impl Store for Hands {
    fn id(&self) -> &str {
        self.0
    }
    fn resolve(&self, _name: &str) -> Result<Option<Secret>, StoreError> {
        Ok(Some(Secret::new(self.1.clone())))
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

fn keychain(binary: std::path::PathBuf) -> Box<dyn Store> {
    Box::new(KeychainStore::new(binary, "keyless".to_owned()))
}

// ---------------------------------------------------------------------------
// The control: a required run whose names all arrive is an injected run.
// ---------------------------------------------------------------------------

#[test]
fn a_required_run_whose_store_answers_injects_and_runs_the_child() {
    let dir = scratch("required-healthy");
    let marker = dir.join("witness");
    let registry = Registry::new(vec![keychain(stub_security(
        &dir,
        &Stub::Returns(DECOY_VALUE),
    ))]);

    let (outcome, notes) = run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

    assert_eq!(witnessed(&marker), DECOY_VALUE, "{notes}");
    assert_eq!(outcome.state, State::Injected);
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(notes, "", "a successful required run says nothing at all");
}

// ---------------------------------------------------------------------------
// `Resolution::Failed`: unreachable, erroring, silent, daemon absent.
// ---------------------------------------------------------------------------

#[test]
fn a_required_run_refuses_when_its_store_cannot_be_reached() {
    let dir = scratch("required-unreachable");
    let marker = dir.join("witness");
    let registry = Registry::new(vec![keychain(dir.join("there-is-no-security-here"))]);

    let (outcome, notes) = run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

    assert_refused(&outcome, &notes, &marker, "DECOY", "unavailable");
    assert_eq!(outcome.unresolved, vec!["DECOY".to_owned()]);
}

#[test]
fn a_required_run_refuses_when_its_store_errors() {
    let dir = scratch("required-errors");
    let marker = dir.join("witness");
    let registry = Registry::new(vec![Box::new(AlwaysErrors("broken"))]);

    let (outcome, notes) = run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

    assert_refused(&outcome, &notes, &marker, "DECOY", "deliberately broken");
}

#[test]
fn a_required_run_refuses_when_its_store_is_silent() {
    within(
        PATIENCE,
        "a_required_run_refuses_when_its_store_is_silent",
        || {
            let dir = scratch("required-silent");
            let marker = dir.join("witness");
            let silent = install_executable(&dir.join("security-silent"), "#!/bin/sh\nsleep 30\n");
            let registry = Registry::new(vec![Box::new(
                KeychainStore::new(silent, "keyless".to_owned())
                    .with_timeout(Duration::from_millis(300)),
            )]);

            let (outcome, notes) =
                run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

            assert_refused(&outcome, &notes, &marker, "DECOY", "no answer within");
        },
    );
}

#[test]
fn a_required_run_refuses_when_its_daemon_is_absent() {
    let dir = scratch("required-daemon-absent");
    let marker = dir.join("witness");
    let absent = short_socket_path(&dir);
    let _ = std::fs::remove_file(&absent);
    let built = store::build(&client_config(&absent, 2_000), &Invocation::default());

    let (outcome, notes) = run_required(
        &built.registry,
        &["DECOY"],
        &[],
        &witness(&marker, "DECOY", 0),
    );

    assert_refused(&outcome, &notes, &marker, "DECOY", "daemon");
}

// ---------------------------------------------------------------------------
// `Resolution::Ambiguous`: the route, not the store.
// ---------------------------------------------------------------------------

#[test]
fn a_required_run_refuses_when_its_route_is_ambiguous() {
    let dir = scratch("required-ambiguous");
    let marker = dir.join("witness");
    let registry = Registry::new(vec![
        Box::new(Hands("first", DECOY_VALUE.to_owned())),
        Box::new(Hands("second", DECOY_VALUE.to_owned())),
    ]);

    let (outcome, notes) = run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

    assert_refused(&outcome, &notes, &marker, "DECOY", "first");
}

// ---------------------------------------------------------------------------
// A value no environment can hold.
// ---------------------------------------------------------------------------

#[test]
fn a_required_run_refuses_when_its_value_holds_a_nul_byte() {
    let dir = scratch("required-nul");
    let marker = dir.join("witness");
    let registry = Registry::new(vec![Box::new(Hands(
        "hands",
        format!("decoy-{}NUL-inside-0042", '\0'),
    ))]);

    let (outcome, notes) = run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

    assert_refused(&outcome, &notes, &marker, "DECOY", "NUL byte");
}

#[test]
fn a_required_run_refuses_when_the_kernel_will_not_start_the_child_with_its_value() {
    within(
        PATIENCE,
        "a_required_run_refuses_when_the_kernel_will_not_start_the_child_with_its_value",
        || {
            // Past what `execve` accepts, so the first spawn fails with `E2BIG`
            // and an ordinary run would spawn again without the value — see
            // `a_value_too_large_for_arg_max_degrades_instead_of_killing_the_run`.
            let dir = scratch("required-too-large");
            let marker = dir.join("witness");
            let registry =
                Registry::new(vec![Box::new(Hands("hands", "z".repeat(2 * 1024 * 1024)))]);

            let (outcome, notes) =
                run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

            assert_refused(&outcome, &notes, &marker, "DECOY", "could not be started");
        },
    );
}

// ---------------------------------------------------------------------------
// A request that never parsed.
// ---------------------------------------------------------------------------

#[test]
fn a_required_run_refuses_when_a_request_is_unusable() {
    let dir = scratch("required-unusable");
    let marker = dir.join("witness");
    let registry = Registry::new(Vec::new());

    let (outcome, notes) = run_required(
        &registry,
        &[],
        &["PATH=DECOY".to_owned()],
        &witness(&marker, "PATH", 0),
    );

    assert_refused(&outcome, &notes, &marker, "PATH=DECOY", "names no secret");
}

// ---------------------------------------------------------------------------
// All or nothing, and the store's own refusal is unchanged.
// ---------------------------------------------------------------------------

#[test]
fn one_missing_name_refuses_a_required_run_whose_other_names_arrived() {
    let dir = scratch("required-partial");
    let marker = dir.join("witness");
    let registry = Registry::new(vec![keychain(stub_security(
        &dir,
        &Stub::Returns(DECOY_VALUE),
    ))])
    .with_routes(
        [("BROKEN".to_owned(), "elsewhere".to_owned())]
            .into_iter()
            .collect(),
    );

    let (outcome, notes) = run_required(
        &registry,
        &["DECOY", "BROKEN"],
        &[],
        &witness(&marker, "DECOY", 0),
    );

    assert_refused(&outcome, &notes, &marker, "BROKEN", "elsewhere");
    assert!(
        !notes.contains("`DECOY`: required"),
        "a name that arrived was reported as missing: {notes}"
    );
    assert!(
        !notes.contains(DECOY_VALUE),
        "a value reached stderr: {notes}"
    );
}

#[test]
fn a_name_its_store_does_not_hold_refuses_a_required_run_as_it_refuses_any_run() {
    let dir = scratch("required-not-found");
    let marker = dir.join("witness");
    let registry = Registry::new(vec![keychain(stub_security(&dir, &Stub::NotFound))]);

    let (outcome, notes) = run_required(&registry, &["DECOY"], &[], &witness(&marker, "DECOY", 0));

    assert!(!marker.exists(), "the child started: {notes}");
    assert_eq!(outcome.exit_code, EX_USAGE);
    assert_eq!(outcome.state, State::Refused);
    assert!(
        !notes.contains("required, and"),
        "the store's own refusal must read as it always has: {notes}"
    );
}

// ---------------------------------------------------------------------------
// The flag, through the binary.
// ---------------------------------------------------------------------------

/// Run the binary with a config whose only store is a keychain `security` that
/// is not there, recording to an audit log beside it.
fn binary_run(dir: &Path, flags: &[&str], marker: &Path) -> std::process::Output {
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        format!(
            r#"{{"stores":{{"keychain":{{"enabled":true,"binary":"{}","timeout_ms":60000}}}}}}"#,
            dir.join("there-is-no-security-here").display()
        ),
    )
    .expect("write config");
    std::process::Command::new(env!("CARGO_BIN_EXE_keyless"))
        .arg("--config")
        .arg(&config)
        .env("KEYLESS_AUDIT", dir.join("audit.log"))
        .arg("run")
        .args(flags)
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("printf ran > \"$1\"; exit 33")
        .arg("sh")
        .arg(marker)
        .output()
        .expect("the binary must run")
}

#[test]
fn require_on_the_command_line_refuses_and_names_the_secret() {
    let dir = scratch("required-cli");
    let marker = dir.join("witness");

    let output = binary_run(&dir, &["--require", "-s", "DECOY"], &marker);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(!marker.exists(), "the child started: {stderr}");
    assert_eq!(output.status.code(), Some(EX_USAGE), "{stderr}");
    assert!(
        stderr.contains("`DECOY`: required, and store `keychain` is unavailable"),
        "stderr must name the secret and why: {stderr}"
    );
    let audit = std::fs::read_to_string(dir.join("audit.log")).expect("an audit row");
    assert!(
        audit.contains("REFUSED"),
        "the row must say REFUSED: {audit}"
    );
}

#[test]
fn the_same_command_line_without_require_still_runs_the_child() {
    let dir = scratch("required-cli-control");
    let marker = dir.join("witness");

    let output = binary_run(&dir, &["-s", "DECOY"], &marker);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        std::fs::read_to_string(&marker).ok().as_deref(),
        Some("ran"),
        "{stderr}"
    );
    assert_eq!(output.status.code(), Some(33), "{stderr}");
    assert!(stderr.contains("DEGRADED"), "{stderr}");
}

#[test]
fn require_refuses_a_secret_flag_that_is_not_utf8() {
    use std::os::unix::ffi::OsStringExt as _;

    let dir = scratch("required-cli-not-utf8");
    let marker = dir.join("witness");
    let config = dir.join("config.json");
    std::fs::write(&config, br#"{"stores":{"keychain":{"enabled":false}}}"#).expect("config");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_keyless"))
        .arg("--config")
        .arg(&config)
        .arg("--no-audit")
        .arg("run")
        .arg("--require")
        .arg("-s")
        .arg(OsString::from_vec(vec![0x41, 0xff, 0xfe, 0x42]))
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("printf ran > \"$1\"; exit 33")
        .arg("sh")
        .arg(&marker)
        .output()
        .expect("the binary must run");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(!marker.exists(), "the child started: {stderr}");
    assert_eq!(output.status.code(), Some(EX_USAGE), "{stderr}");
    assert!(stderr.contains("names no secret"), "{stderr}");
}
