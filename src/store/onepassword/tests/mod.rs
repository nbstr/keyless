mod environment;
mod failure;
mod invocation;
mod item_view;
mod listing;
mod routing;
mod service_account;

use crate::config::Config;
use crate::store::onepassword::store::OnePasswordStore;
use std::ffi::OsStr;

pub(super) fn config_from(json: &str) -> Config {
    serde_json::from_str(json).expect("valid config")
}

pub(super) fn store_from(json: &str) -> OnePasswordStore {
    OnePasswordStore::from_config(&config_from(json))
}

/// A store pinned to a vault, with a store-wide field, and a binary that
/// does not exist — so a lookup that reaches for the vendor is visible as
/// `unavailable` rather than as anything it did.
pub(super) fn pinned(secrets: &str) -> OnePasswordStore {
    store_from(&format!(
        r#"{{"stores":{{"onepassword":{{"enabled":true,"vault":"company","field":"password",
                          "binary":"/nonexistent/keyless-test/op"}}}},
            "secrets":{secrets}}}"#
    ))
}

/// The rendered argv of a command.
pub(super) fn argv(command: &std::process::Command) -> Vec<String> {
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(OsStr::to_string_lossy)
        .map(std::borrow::Cow::into_owned)
        .collect()
}
