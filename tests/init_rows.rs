//! `keyless init` — what each backend's detection row says.

mod init_support;
mod support;

use keyless::cmd::init::{Finding, detect};
use keyless::cmd::status::Mark;

use init_support::{Backing, Machine, drive, flat, request};

// ---------------------------------------------------------------------------
// what a row says, per backend
// ---------------------------------------------------------------------------

#[test]
fn a_usable_row_is_the_only_kind_init_will_write() {
    // `is_usable` is the whole of the filter that decides what gets offered and
    // what gets written, and it could be replaced by a constant `true`, a
    // constant `false`, or its own negation with nothing failing. Asserted
    // against every mark rather than against the two that happen to be common,
    // so a fourth mark added later is a compile error here and not a silent
    // widening of what counts as provable.
    let finding = |mark| Finding {
        store: "keychain",
        mark,
        state: "whatever",
        detail: String::new(),
        next: None,
    };
    assert!(finding(Mark::Proven).is_usable(), "a proven row is usable");
    for mark in [Mark::Unproven, Mark::NotSetUp, Mark::Broken, Mark::Off] {
        assert!(
            !finding(mark).is_usable(),
            "`init` would write a config against a {mark:?} store"
        );
    }
}

#[test]
fn every_proven_row_says_which_read_path_answered() {
    // Each sentence is a different backend's proof, and each was replaceable by
    // the empty string, by a placeholder, or by the NEXT backend's sentence —
    // the last being the one that reads as correct. A single `contains` over
    // the whole report cannot tell those apart, so this asserts the detail per
    // row, verbatim.
    let machine = Machine::fresh("proven-details");
    machine.write_config(
        Backing::Answers,
        Backing::Answers,
        Backing::Answers,
        Backing::Answers,
    );

    let findings = detect(&machine.config());
    let detail = |store: &str| {
        findings
            .iter()
            .find(|f| f.store == store)
            .unwrap_or_else(|| panic!("no `{store}` row"))
    };

    for store in ["keychain", "infisical", "onepassword", "proton"] {
        assert_eq!(
            detail(store).mark,
            Mark::Proven,
            "`{store}` did not prove against its stub: {}",
            detail(store).detail
        );
        assert_eq!(detail(store).state, "proven");
        assert!(
            detail(store).next.is_none(),
            "a proven row was given a next step"
        );
    }

    assert_eq!(
        detail("keychain").detail,
        "the login keychain answered a search"
    );
    assert_eq!(
        detail("infisical").detail,
        "the CLI fetched a non-credential key"
    );
    assert_eq!(
        detail("onepassword").detail,
        "the login can see the pinned vault"
    );
    assert_eq!(detail("proton").detail, "the session listed its vaults");
}

#[test]
fn every_row_that_is_not_proven_names_the_one_step_that_moves_it() {
    // The same shape as the case above, on the other side. A `setup_step` that
    // returns the empty string leaves an arrow pointing at nothing; one whose
    // `keychain` arm is deleted sends a macOS user to `pass-cli`. Both looked
    // identical to the suite.
    let machine = Machine::fresh("next-steps-per-store");
    machine.write_config(
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
    );

    let findings = detect(&machine.config());
    let step = |store: &str| {
        findings
            .iter()
            .find(|f| f.store == store)
            .unwrap_or_else(|| panic!("no `{store}` row"))
            .next
            .clone()
            .unwrap_or_else(|| panic!("`{store}` is not usable and was given no next step"))
    };

    assert_eq!(
        step("keychain"),
        "the login keychain must be present and unlocked; open Keychain Access"
    );
    assert_eq!(
        step("infisical"),
        "`infisical login`, then add \"project_id\" under `stores.infisical` and an \"env\" on each name"
    );
    assert_eq!(
        step("onepassword"),
        "`op signin`, then set `stores.onepassword.vault` to the ONE vault this machine may \
         read, and `stores.onepassword.account` if you have more than one account"
    );
    assert_eq!(
        step("proton"),
        "`PROTON_PASS_SESSION_DIR=<the session directory you chose> pass-cli login`, then set \
         `stores.proton.session_dir` to that same directory — the variable is not optional, a \
         bare `pass-cli login` logs into the DEFAULT session and reports success"
    );

    // And the step reaches the report, not just the struct.
    let paths = machine.paths();
    let (_, out, _) = drive(&request(&paths, false), "");
    assert!(
        flat(&out).contains("open Keychain Access"),
        "the keychain's next step never reached the report:\n{out}"
    );
}
