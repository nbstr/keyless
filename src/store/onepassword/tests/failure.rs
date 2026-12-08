use super::pinned;
use crate::store::onepassword::failure::{refused_login, vendor_said};
use crate::store::onepassword::resolve::{looks_concealed, looks_unresolved};

// -----------------------------------------------------------------------
// What comes back, and what is refused.
// -----------------------------------------------------------------------

#[test]
fn a_reference_read_back_unresolved_is_refused_rather_than_injected() {
    assert!(looks_unresolved(b"op://company/I/password"));
    assert!(!looks_unresolved(b"decoy-value"));
}

#[test]
fn a_concealed_value_is_refused_rather_than_injected() {
    assert!(looks_concealed(b"<concealed by 1Password>"));
    assert!(!looks_concealed(b"decoy-value"));
}

#[test]
fn the_vendors_log_prefix_is_stripped_and_nothing_else_is() {
    // Measured wording, 2.39.0.
    assert_eq!(
        vendor_said(
            b"[ERROR] 2001/01/01 00:00:00 multiple accounts found. Use the --account flag\n"
        ),
        "multiple accounts found. Use the --account flag"
    );
    // A line that is not in that format is quoted as it is.
    assert_eq!(
        vendor_said(b"something else entirely\n"),
        "something else entirely"
    );
    assert_eq!(vendor_said(b"[ERROR] not a timestamp\n"), "not a timestamp");
}

#[test]
fn a_refused_login_is_told_apart_from_a_missing_name() {
    for said in [
        "account is not signed in",
        "multiple accounts found. Use the --account flag",
        "failed to DecodeSACredentials: invalid character",
        "(401) Unauthorized",
    ] {
        assert!(refused_login(said), "{said}");
    }
    assert!(!refused_login(
        "\"Router\" isn't an item in the \"company\" vault"
    ));

    // And the remedy names the login the caller has, not the other one.
    let session = pinned("{}");
    let said = session.explained("account is not signed in");
    assert!(said.contains("op signin"), "{said}");
    assert!(!said.contains("credential"), "{said}");
    assert!(said.contains("not a missing name"), "{said}");
}
