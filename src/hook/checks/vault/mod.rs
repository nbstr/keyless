//! KL-VAULT and KL-RUNNER: a store's value is neither printed by its CLI nor
//! handed to a child whose output reaches the transcript.
//!
//! Both read one scan of the call ([`crate::hook::vaultscan`]): which vault
//! binary each statement it runs invokes, with which subcommand, including the
//! statements of every script file it runs. They differ only in the table they
//! look the answer up in, [`table`]. Both take the scan KL-FILE kept for the
//! call ([`kept_scan`]), as the Python engine shares one, so reading the
//! scripts is paid once and every gate judges the SAME files: a script edited
//! between two reads must not clear one gate and not the other.

mod table;
pub mod vault_cli;
pub mod vendor_runner;

use std::rc::Rc;

use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::pyos::Raised;
use crate::hook::vaultscan::{Scan, Use, kept_scan};

/// The call's scan, the one KL-FILE kept when it is this call's
/// ([`kept_scan`]): every gate judges the SAME files.
///
/// # Errors
///
/// Where the scan raises; see [`crate::hook::vaultscan::scan`].
fn scan_for(call: &Call, cfg: &Config) -> Result<Rc<Scan>, Raised> {
    kept_scan(call, cfg, Use::Reuse)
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
