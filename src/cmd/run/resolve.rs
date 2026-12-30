//! Asking the stores for every requested name, and sorting what came back by
//! what each answer does to the run.

use std::io::Write;
use std::thread;

use super::{Binding, RunRequest};
use crate::NAME;
use crate::audit::Failure;
use crate::secret::Secret;
use crate::shown::{WITHHELD_ADVICE, hidden_in, reads_like_a_name, shown_request, spellings};
use crate::store::address::{retry_line, write_table};
use crate::store::{Registry, Resolution};

/// What a run does about one name, read off the store's verdict on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// The value goes into the child's environment.
    Inject,
    /// The child runs without the value: nothing was decided about the name.
    Degrade,
    /// The child never starts: a store declined the request, or holds no such
    /// name.
    Refuse,
}

/// The one place a verdict becomes a fate.
///
/// A store's own position on the request refuses: a name it does not hold, a
/// name it will not look up, or a caller it will not serve. Failing to get a
/// position degrades instead — silence, a store or daemon that errors, and an
/// ambiguity in routing, which is this machine's config rather than the name.
fn fate(resolution: &Resolution) -> Fate {
    match resolution {
        Resolution::Found { .. } => Fate::Inject,
        Resolution::Refused { .. } | Resolution::NotFound { .. } => Fate::Refuse,
        Resolution::Failed(_) | Resolution::Ambiguous { .. } => Fate::Degrade,
    }
}

/// What the stores answered, split into what injects, what degrades and what
/// refuses.
pub(super) struct Gathered {
    pub(super) resolved: Vec<(Vec<String>, Secret)>,
    pub(super) injected_names: Vec<String>,
    pub(super) unresolved: Vec<String>,
    pub(super) reasons: Vec<String>,
    /// Every name that did not arrive, refused or degraded, for the audit row.
    pub(super) failures: Vec<Failure>,
    /// What was asked for and is not shown, in every spelling a message could
    /// carry it. The audit row is masked with these; the child's output is not,
    /// because nothing resolved and there is no value of a store's to protect.
    pub(super) hidden: Vec<Secret>,
    pub(super) identities: Vec<String>,
    /// One line per refused request, as the caller spelled it. Any entry
    /// refuses the whole run.
    pub(super) refusals: Vec<String>,
    /// One line per request that degrades, as the caller spelled it, worded as
    /// a refusal. Read only by a required run, where any entry refuses it; an
    /// ordinary run degrades on the same requests and never prints these.
    pub(super) withheld: Vec<String>,
}

/// Resolve every request and sort each answer by whether it can be injected.
pub(super) fn gather(
    request: &RunRequest<'_>,
    plans: Vec<Vec<String>>,
    notes: &mut dyn Write,
) -> Gathered {
    let mut resolved: Vec<(Vec<String>, Secret)> = Vec::new();
    let mut injected_names: Vec<String> = Vec::new();
    let mut unresolved: Vec<String> = request
        .unusable
        .iter()
        .map(|spec| shown_request(spec))
        .collect();
    let mut hidden: Vec<Secret> = request
        .unusable
        .iter()
        .flat_map(|spec| hidden_in(spec))
        .collect();
    let mut reasons: Vec<String> = Vec::new();
    // Which backends answered, for the audit row. A `run` can only ever reach a
    // reader — the write identities are not in a `Registry` and cannot be —
    // so the row says `<store> (reader)` and a row that ever said `(manager)`
    // could not have come from here.
    let mut identities: Vec<String> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();
    let mut failures: Vec<Failure> = request
        .unusable
        .iter()
        // Never the request itself: a value pasted where a name belongs is one
        // way to write a request that does not parse, and nothing resolved
        // that could mask it.
        .map(|_| {
            Failure::new(
                "(unusable request)",
                "unusable-request",
                "it names no secret that can be looked up",
            )
        })
        .collect();
    // A request that never parsed was already explained by a warning printed
    // before anything was resolved, and that warning is the only place its
    // reason is kept.
    let mut withheld: Vec<String> = request
        .unusable
        .iter()
        .map(|spec| {
            let spec = shown_request(spec);
            format!("`{spec}`: required, and it names no secret that can be looked up; the warning above says why")
        })
        .collect();

    for ((binding, plan), resolution) in request.bindings.iter().zip(plans).zip(resolve_all(
        request.registry,
        request.bindings,
        notes,
    )) {
        if !reads_like_a_name(&binding.env) {
            hidden.extend(spellings(&binding.env).map(Secret::new));
        }
        // No store answered, and it does not read like a name. Every sentence
        // built from it goes too: a store quotes what it was asked, and the
        // nearest served names are the ones that begin as it does.
        let withheld_name =
            fate(&resolution) != Fate::Inject && !request.registry.may_show(&binding.name);
        let explained = if withheld_name {
            hidden.extend(spellings(&binding.name).map(Secret::new));
            format!(
                "no store answered for it ({}). {WITHHELD_ADVICE}",
                resolution.kind()
            )
        } else {
            resolution.reason()
        };
        let addresses = || {
            if withheld_name {
                String::new()
            } else {
                addresses_of(request.registry, binding)
            }
        };
        if fate(&resolution) != Fate::Inject {
            failures.push(Failure::new(
                request.registry.shown(&binding.name),
                resolution.kind(),
                &explained,
            ));
        }
        if fate(&resolution) == Fate::Refuse {
            refusals.push(format!(
                "`{}`: {}{}",
                binding.spelled(request.registry),
                explained,
                addresses()
            ));
            continue;
        }
        match resolution {
            Resolution::Found { store, secret } => {
                let usable = !secret.expose().as_bytes().contains(&0);
                // Kept in `resolved` either way, because `resolved` is what the
                // masker is compiled from and a value that resolved is a value
                // worth redacting whether or not it can be injected.
                injected_names.push(binding.name.clone());
                resolved.push((plan, secret));
                if usable {
                    let identity = format!("{store} (reader)");
                    if !identities.contains(&identity) {
                        identities.push(identity);
                    }
                } else {
                    // An environment value is a NUL-terminated C string, so a
                    // value containing a NUL cannot be one. Reaching `execve`
                    // with it is not a degrade, it is `RunError::SpawnFailed`
                    // and exit 127 — the child never runs. Refused here, where
                    // it costs the documented degrade instead.
                    unresolved.push(binding.name.clone());
                    reasons.push(format!("{}: {NUL_IN_VALUE}", binding.name));
                    failures.push(Failure::new(&binding.name, "unusable-value", NUL_IN_VALUE));
                    withheld.push(format!(
                        "`{}`: required, and {NUL_IN_VALUE}",
                        binding.spelled(request.registry)
                    ));
                }
            }
            _ => {
                let name = request.registry.shown(&binding.name);
                unresolved.push(name.to_owned());
                let reason = format!("{explained}{}", addresses());
                withheld.push(format!(
                    "`{}`: required, and {reason}",
                    binding.spelled(request.registry)
                ));
                reasons.push(format!("{name}: {reason}"));
            }
        }
    }

    Gathered {
        resolved,
        injected_names,
        unresolved,
        reasons,
        failures,
        hidden,
        identities,
        refusals,
        withheld,
    }
}

/// Why a value holding a NUL byte cannot be injected.
const NUL_IN_VALUE: &str = "the value contains a NUL byte, which no environment variable can hold";

/// The lines that follow a refused or degraded name: its item's addresses
/// with their states, and the exact retry line.
///
/// Empty when no store can say which item the name belongs to. Asked only on
/// this path, so an injected run pays nothing for it.
fn addresses_of(registry: &Registry, binding: &Binding) -> String {
    let Some(listing) = registry.addresses(&binding.name) else {
        return String::new();
    };
    let Some(item) = listing.sole_item().map(str::to_owned) else {
        return String::new();
    };
    let mut table = Vec::new();
    if write_table(&listing.rows, &mut table).is_err() {
        return String::new();
    }
    let mut lines = String::new();
    for line in String::from_utf8_lossy(&table).lines() {
        lines.push_str(&format!("\n{NAME}:     {line}"));
    }
    let variable = (binding.env != binding.name).then_some(binding.env.as_str());
    lines.push_str(&format!("\n{NAME}:   {}", retry_line(variable, &item)));
    lines
}

/// Ask every backend for every name at once.
///
/// # Why this is not a loop
///
/// A lookup's deadline is per-lookup, so sequentially N names that each hit it
/// cost N × the deadline. Measured 2026-08-08 against a backend that never
/// answers: **three names took 36.03 seconds before the child ran.** Thirty
/// names is five minutes of a terminal doing nothing, and the run does still
/// happen at the end of it — which is worse than failing, because nothing on
/// screen says waiting is the correct thing to do.
///
/// Concurrently, N names cost one deadline. That is the difference between a
/// pause and a hang, and the never-block invariant is about the second.
///
/// A backend that the OS will not give a thread for is resolved on this thread
/// instead: slower is not a failure, and [`thread::Builder`] is what makes that
/// a branch rather than a panic.
///
/// Terminating signals are held off for the whole of it, on this thread and so
/// on every lookup thread spawned below, so a lookup's cleanup runs before a
/// `SIGTERM` takes effect. See [`crate::termination`].
fn resolve_all(
    registry: &Registry,
    bindings: &[Binding],
    notes: &mut dyn Write,
) -> Vec<Resolution> {
    let _held = crate::termination::defer();
    if bindings.len() < 2 {
        return bindings
            .iter()
            .map(|binding| registry.resolve(&binding.name))
            .collect();
    }

    // Once, before the threads: a backend that has to repair what every lookup
    // depends on does it while no lookup is running. See `Store::prepare`.
    let names: Vec<&str> = bindings
        .iter()
        .map(|binding| binding.name.as_str())
        .collect();
    registry.prepare(&names);

    let mut slots: Vec<Option<Resolution>> = bindings.iter().map(|_| None).collect();
    thread::scope(|scope| {
        let mut running = Vec::new();
        for (index, binding) in bindings.iter().enumerate() {
            let started = thread::Builder::new()
                .name(format!("keyless-resolve-{index}"))
                .spawn_scoped(scope, || registry.resolve(&binding.name));
            match started {
                Ok(handle) => running.push((index, handle)),
                Err(error) => {
                    let _ = writeln!(
                        notes,
                        "{NAME}: warning: cannot look `{}` up concurrently ({error}); \
                         doing it in turn",
                        registry.shown(&binding.name)
                    );
                    slots[index] = Some(registry.resolve(&binding.name));
                }
            }
        }
        for (index, handle) in running {
            slots[index] = Some(handle.join().unwrap_or_else(|_| {
                Resolution::Failed(vec![crate::error::StoreError::Unavailable {
                    store: "keyless".to_owned(),
                    detail: "the lookup ended unexpectedly".to_owned(),
                }])
            }));
        }
    });

    slots
        .into_iter()
        // Every slot is filled by one of the two arms above; this is the
        // expression that says so without an `unwrap`. `undeclared: false`
        // claims nothing about a config this expression never saw.
        .map(|slot| slot.unwrap_or(Resolution::NotFound { undeclared: false }))
        .collect()
}
