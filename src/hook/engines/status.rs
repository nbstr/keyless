//! What `keyless doctor` reports about the engines: the mode the person's
//! `hooks.json` names, which engine that means on this machine, where the
//! Python engine was found or every place it was looked for, and the shadow
//! counters.

use std::ffi::OsStr;
use std::path::PathBuf;

use super::shadowlog::{Counts, ShadowLog};
use super::{Configured, Discovery, Mode, Plan, configured, discover, plan};
use crate::hook::env::Env;

/// The engines, as one call made now would find them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineStatus {
    /// What `hooks.json` says, and where that file is.
    pub configured: Configured,
    pub config_path: PathBuf,
    /// The mode `configured` selects.
    pub mode: Mode,
    /// What a call runs: the Rust engine, where the mode needs a Python engine
    /// and none was found.
    pub plan: Plan,
    /// The search for the Python engine. Run whatever the mode, so `doctor` can
    /// say whether `"python"` or `"shadow"` would find one.
    pub python: Discovery,
    /// The shadow counters, when there are any.
    pub shadow: Option<Counts>,
    /// The disagreement log.
    pub shadow_log: PathBuf,
}

/// [`status`], with `KEYLESS_PACK_DIR` given rather than read, for a test.
#[must_use]
pub fn status_with(env: &Env, pack_dir: Option<&OsStr>) -> EngineStatus {
    let configured = configured(env);
    let mode = configured.mode();
    let python = discover(pack_dir, &env.paths.receipt.path);
    let log = ShadowLog::for_process(env.paths.hooks_state.path.clone());
    EngineStatus {
        config_path: env.config_path(),
        mode,
        plan: plan(mode, python.found.as_ref()),
        python,
        shadow: log.counts(),
        shadow_log: log.log_path(),
        configured,
    }
}

/// The engines for this process's environment.
#[must_use]
pub fn status(env: &Env) -> EngineStatus {
    status_with(env, std::env::var_os(super::PACK_DIR_ENV).as_deref())
}
