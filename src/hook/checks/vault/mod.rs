//! KL-VAULT and KL-RUNNER: a store's value is neither printed by its CLI nor
//! handed to a child whose output reaches the transcript.
//!
//! Both read one scan of the call ([`crate::hook::vaultscan`]): which vault
//! binary each statement it runs invokes, with which subcommand, including the
//! statements of every script file it runs. They differ only in the table they
//! look the answer up in, [`table`]. KL-VAULT runs first and keeps its scan for
//! KL-RUNNER, as the Python engine does, so reading the scripts is paid once
//! and both gates judge the SAME files: a script edited between two reads must
//! not clear one gate and not the other.

mod table;
pub mod vault_cli;
pub mod vendor_runner;

use std::cell::RefCell;
use std::rc::Rc;

use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::pyos::Raised;
use crate::hook::vaultscan::{Scan, scan};

/// What a kept scan was computed for: the call and config it was handed, by
/// address, and the two fields of the call it reads, by value, so a later
/// call at a recycled address with other content can never be handed it.
#[derive(PartialEq, Eq)]
struct Key {
    call: usize,
    cfg: usize,
    command: String,
    cwd: String,
}

impl Key {
    fn of(call: &Call, cfg: &Config) -> Self {
        Key {
            call: std::ptr::from_ref(call).addr(),
            cfg: std::ptr::from_ref(cfg).addr(),
            command: call.command.clone(),
            cwd: call.cwd.clone(),
        }
    }
}

thread_local! {
    static KEPT: RefCell<Option<(Key, Rc<Scan>)>> = const { RefCell::new(None) };
    static SCRIPTS: RefCell<Option<(Key, Rc<Scan>)>> = const { RefCell::new(None) };
}

/// The call's scan for KL-SWITCH's script reader: the one KL-RUNNER took, when
/// it is this call's, or a fresh one. Taken once, like KL-RUNNER's.
///
/// # Errors
///
/// Where the scan raises; see [`scan`].
pub(crate) fn scan_for_scripts(call: &Call, cfg: &Config) -> Result<Rc<Scan>, Raised> {
    let key = Key::of(call, cfg);
    let kept = SCRIPTS.with(|k| k.borrow_mut().take());
    if let Some((kept_key, found)) = kept
        && kept_key == key
    {
        return Ok(found);
    }
    Ok(Rc::new(scan(call, cfg)?))
}

/// The call's scan. KL-VAULT (`fresh`) always computes it and keeps it;
/// KL-RUNNER takes the kept one when it is this call's, and computes its own
/// otherwise, as it must when KL-VAULT failed before scanning.
///
/// # Errors
///
/// Where the scan raises; see [`scan`].
fn scan_for(call: &Call, cfg: &Config, fresh: bool) -> Result<Rc<Scan>, Raised> {
    let key = Key::of(call, cfg);
    if !fresh {
        let kept = KEPT.with(|k| k.borrow_mut().take());
        if let Some((kept_key, found)) = kept
            && kept_key == key
        {
            // Handed on once more, to KL-SWITCH's script reader.
            SCRIPTS.with(|k| *k.borrow_mut() = Some((key, Rc::clone(&found))));
            return Ok(found);
        }
    }
    let found = Rc::new(scan(call, cfg)?);
    if fresh {
        KEPT.with(|k| *k.borrow_mut() = Some((key, Rc::clone(&found))));
    }
    Ok(found)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
