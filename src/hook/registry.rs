//! Every check, its id, its event and its tier. One table, no discovery.
//!
//! A check that is not in [`CHECKS`] does not run, so "is this gate enforcing?"
//! is answered by reading one table. The checks are ported from the Python
//! engine one family at a time, each behind the parity harness; until a family
//! lands, its rows stay in `hooks/keyless_hooks/registry.py` and this table runs
//! without them.

use super::call::Call;
use super::checks::vault::{vault_cli, vendor_runner};
use super::checks::writes::{assign, heredoc, literal, seen};
use super::checks::{self, env_dump};
use super::config::Config;
use super::event::Event;
use super::pyos::Raised;
use super::verdict::Opinion;

/// What a check is licensed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// May deny, rewrite or warn.
    Block,
    /// May rewrite or warn. A deny from it is degraded to advice.
    Rewrite,
    /// May warn. A deny from it is degraded to advice; a rewrite is dropped.
    Warn,
    /// A `block` check held in record-only mode while it earns promotion.
    Observe,
}

impl Tier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Tier::Block => "block",
            Tier::Rewrite => "rewrite",
            Tier::Warn => "warn",
            Tier::Observe => "observe",
        }
    }
}

/// A check reads the call and the rule lists, and has an opinion or none.
///
/// [`Raised`] is a ported function failing where its Python original raised:
/// the check fails as a whole, gives no opinion and leaves the same `error` row
/// a panicking check leaves, which is what the Python engine does with a check
/// that raises. It is how a check fails that way without panicking.
pub type Run = fn(&Call, &Config) -> Result<Option<Opinion>, Raised>;

/// One registry row.
#[derive(Clone, Copy)]
pub struct Check {
    pub id: &'static str,
    pub event: Event,
    pub tier: Tier,
    pub run: Run,
}

impl std::fmt::Debug for Check {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Check")
            .field("id", &self.id)
            .field("event", &self.event)
            .field("tier", &self.tier)
            .finish_non_exhaustive()
    }
}

/// The production table, in the order the checks run, which is the Python
/// registry's order: the first deny returns above every check not yet run, so
/// a row in a different place changes which check answers. A family ported
/// later goes where `hooks/keyless_hooks/registry.py` has it.
pub const CHECKS: &[Check] = &[
    Check {
        id: checks::file_read::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: checks::file_read::run,
    },
    Check {
        id: vault_cli::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: vault_cli::run,
    },
    Check {
        id: vendor_runner::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: vendor_runner::run,
    },
    Check {
        id: env_dump::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: env_dump::run,
    },
    Check {
        id: env_dump::named_var::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Warn,
        run: env_dump::named_var::run,
    },
    Check {
        id: assign::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: assign::run,
    },
    Check {
        id: heredoc::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: heredoc::run,
    },
    // BLOCK rather than REWRITE: where the reader does not resolve `${NAME}`
    // the check must refuse, and a REWRITE-tier deny is degraded to advice.
    Check {
        id: literal::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: literal::run,
    },
    // After KL-WRITE, whose rewrite of a protected file's creation a deny here
    // would discard.
    Check {
        id: checks::dest_write::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: checks::dest_write::run,
    },
    Check {
        id: checks::clobber::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: checks::clobber::run,
    },
    Check {
        id: checks::switch::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: checks::switch::run,
    },
    Check {
        id: checks::run_config::CHECK,
        event: Event::PreToolUse,
        tier: Tier::Block,
        run: checks::run_config::run,
    },
    Check {
        id: seen::CHECK,
        event: Event::PostToolUse,
        tier: Tier::Warn,
        run: seen::run,
    },
];

/// The id of the test-only check that always panics. See [`for_process`].
pub const PANICKING_CHECK: &str = "KL-TEST-PANIC";

/// The checks this process runs.
///
/// In a debug build, `KEYLESS_HOOK_TEST_PANICKING_CHECK=1` registers a check that
/// always panics ahead of every other, which is how the parity harness and this
/// crate's own tests prove that a panicking check costs that check alone. A
/// release build has no such row and reads no such variable.
#[must_use]
pub fn for_process() -> Vec<Check> {
    let mut checks = Vec::with_capacity(CHECKS.len() + 1);
    if crate::panics::panicking_check_requested() {
        for event in [Event::PreToolUse, Event::PostToolUse] {
            checks.push(Check {
                id: PANICKING_CHECK,
                event,
                tier: Tier::Block,
                run: always_panics,
            });
        }
    }
    checks.extend_from_slice(CHECKS);
    checks
}

#[allow(clippy::panic)]
fn always_panics(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    panic!("{PANICKING_CHECK} panics on every call, by design")
}
