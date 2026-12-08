mod credentials;
mod invocation;
mod listing;
mod routing;

use super::InfisicalStore;
use crate::config::Config;
use std::ffi::OsStr;

fn config_from(json: &str) -> Config {
    serde_json::from_str(json).expect("valid config")
}

fn store_from(json: &str) -> InfisicalStore {
    InfisicalStore::from_config(&config_from(json), None)
}

fn store_from_with_env(json: &str, env: &str) -> InfisicalStore {
    InfisicalStore::from_config(&config_from(json), Some(env))
}

/// The rendered argv of the command the adapter would run.
///
/// Panics when the name has no environment, which is deliberate: every test
/// that reads an argv is asserting something about an invocation that
/// happens, and one that silently rendered a command for a lookup the
/// adapter refuses to make would assert nothing.
fn argv(store: &InfisicalStore, name: &str) -> Vec<String> {
    let at = store
        .coordinates(name)
        .expect("this fixture must supply an environment");
    let command = store.probe_command(&at, &[]);
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(OsStr::to_string_lossy)
        .map(std::borrow::Cow::into_owned)
        .collect()
}
