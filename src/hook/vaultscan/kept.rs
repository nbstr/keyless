//! One scan per evaluation, shared by every check that reads it.
//!
//! KL-FILE, KL-VAULT, KL-RUNNER and KL-ENV each ask what one call's scripts
//! hold, and reading them is the expensive half of a Bash call. The Python
//! engine scans once per payload; so does this. KL-FILE, the first of them in
//! the registry, always scans and keeps the result; KL-VAULT and KL-RUNNER
//! reuse it, as does KL-ENV; KL-SWITCH's script reader, the last, takes it,
//! so no evaluation hands its scan to the next. Every gate judges the SAME files: a script edited between two
//! reads must not clear one gate and not the other.

use std::cell::RefCell;
use std::rc::Rc;

use super::{Scan, scan};
use crate::hook::call::Call;
use crate::hook::config::Config;
use crate::hook::pyos::Raised;

/// How a check uses the kept scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Scan, and keep the scan for the checks after this one.
    Fresh,
    /// Take the kept scan when it is this call's, and keep it.
    Reuse,
    /// Take the kept scan when it is this call's, and keep nothing.
    Last,
}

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
}

/// The call's scan, kept or computed as `how` says.
///
/// # Errors
///
/// Where the scan raises; see [`scan`].
pub fn kept_scan(call: &Call, cfg: &Config, how: Use) -> Result<Rc<Scan>, Raised> {
    let key = Key::of(call, cfg);
    if how != Use::Fresh {
        let kept = KEPT.with(|k| {
            let mut slot = k.borrow_mut();
            let hit = slot.as_ref().is_some_and(|(kept_key, _)| *kept_key == key);
            match (hit, how) {
                (true, Use::Last) => slot.take().map(|(_, found)| found),
                (true, _) => slot.as_ref().map(|(_, found)| Rc::clone(found)),
                (false, _) => None,
            }
        });
        if let Some(found) = kept {
            return Ok(found);
        }
    }
    let found = Rc::new(scan(call, cfg)?);
    if how != Use::Last {
        KEPT.with(|k| *k.borrow_mut() = Some((key, Rc::clone(&found))));
    }
    Ok(found)
}
