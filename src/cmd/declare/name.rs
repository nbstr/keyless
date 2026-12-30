//! Which names a declaration may carry.

use crate::shown::shown_request;

/// Why a name cannot be declared, or `None`.
///
/// Deliberately loose: names like `stripe-live` are in real configs and are
/// reached as `-s VAR=stripe-live`, so this refuses only what no lookup and no
/// `-s` spelling could ever use.
pub(super) fn name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("the name is empty, so it names nothing".to_owned());
    }
    if name.contains('=') {
        return Some(format!(
            "`{}` contains `=`, which `keyless run -s ENV=NAME` reads as a separator, so no \
             run could ever ask for it",
            shown_request(name)
        ));
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Some(format!(
            "`{}` contains whitespace or a control character",
            shown_request(name)
        ));
    }
    None
}
