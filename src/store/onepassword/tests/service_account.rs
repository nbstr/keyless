use crate::store::onepassword::service_account::ServiceAccount;
use std::collections::BTreeMap;

// -----------------------------------------------------------------------
// The daemon's login.
// -----------------------------------------------------------------------

#[test]
fn a_credential_variable_outside_the_vendors_prefix_is_refused() {
    let names: BTreeMap<String, String> = [
        ("PATH".to_owned(), "X".to_owned()),
        ("OP_SERVICE_ACCOUNT_TOKEN".to_owned(), "Y".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(ServiceAccount::refused(&names), ["PATH"]);
}
