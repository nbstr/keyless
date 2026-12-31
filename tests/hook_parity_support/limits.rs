//! What ends an engine process that does not finish a case.
//!
//! A deadline read off the wall clock cannot tell a hung engine from one
//! waiting for a processor. The heaviest case,
//! `battery/test_failopen._child_cpu#e1715ff065bb`, costs the Python engine
//! 953 ms of CPU at the median on a quiet host and 981 ms under a CPU burn and
//! a fork storm, while its wall time went from 1.5 s to 13.5 s. Under the
//! utility QoS the machine's job queue runs jobs at, a full pass took up to
//! 1.95 s of CPU on one case and up to 80 s of wall, and the seeded passes
//! went past 30 s under load: a fixed 30 s on the wall failed with nothing
//! wrong. So two limits end a case, and neither is one that load reaches:
//!
//! - a runaway spends CPU, and the kernel stops it at [`CPU_BUDGET_SECS`]
//!   through `RLIMIT_CPU`, which no amount of waiting for a processor reaches;
//! - a hang that spends nothing is ended at [`BACKSTOP`] on the wall.
//!
//! Reading "CPU time stands still" as a hang does not work: under that QoS an
//! engine's CPU stood still for 9.9 s while it waited for a processor, and
//! with no thread runnable either it sat 8.0 s at the host's own load and
//! 21.8 s under added load, so a stall threshold is a bet the host's load
//! decides. Every pass reports its
//! heaviest CPU and its longest wall against these limits, so the margin is
//! read on each run rather than assumed.

use std::time::Duration;

/// CPU seconds one engine process may spend on one case: five times the
/// heaviest case's 1.95 s at utility QoS.
pub const CPU_BUDGET_SECS: u64 = 10;
/// Wall time after which a case that is still running is ended: more than ten
/// times the longest case measured in a full pass.
pub const BACKSTOP: Duration = Duration::from_secs(900);

/// The limit every engine is told its entry registered, in seconds: its
/// deadline, four fifths of this, falls after [`BACKSTOP`]. The deadline reads
/// the wall clock, which load stretches (above), so a production limit would
/// answer a slow case with "too long to judge" on one engine and not the other.
/// The deadline is driven in `tests/hook_deadline.rs`, not here.
pub const REGISTERED_TIMEOUT: &str = "1200";
