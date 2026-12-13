//! The environment `keyless` hands over, or refuses to build.
//!
//! [`hostile`](../hostile.rs) carries the threat model; this group is the two
//! stages that sit between a resolved value and a running child. A binding
//! decides WHICH variable a secret lands in, and `execve` decides whether the
//! environment built from it is one the kernel will accept at all — so an
//! attack here arrives with a perfectly good secret in hand and still ends in
//! no child and nothing on screen saying why.
//!
//! Bind comes before `execve` below because that is the order a run takes them
//! in. The file this group was split out of had them the other way round, which
//! was drafting order wearing a section number.

mod support;

use keyless::State;
use keyless::cmd::run::{Binding, TtyPolicy};
use keyless::error::StoreError;
use keyless::secret::Secret;
use keyless::store::{Registry, Store};

use support::{PATIENCE, run_with, scratch, within, witness, witnessed};

/// A backend that hands back exactly the value it was built with.
struct Hands(&'static str, String);

impl Store for Hands {
    fn id(&self) -> &str {
        self.0
    }
    fn resolve(&self, _name: &str) -> Result<Option<Secret>, StoreError> {
        Ok(Some(Secret::new(self.1.clone())))
    }
    fn health(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

// -------------------------------------------------------------------------
// Bind: a store VALUE choosing which program runs.
// -------------------------------------------------------------------------

#[test]
fn a_secret_cannot_be_bound_to_a_variable_that_chooses_the_program() {
    within(
        PATIENCE,
        "a_secret_cannot_be_bound_to_a_variable_that_chooses_the_program",
        || {
            for spec in [
                "PATH=DECOY",
                "IFS=DECOY",
                "ENV=DECOY",
                "BASH_ENV=DECOY",
                "SHELLOPTS=DECOY",
                "ZDOTDIR=DECOY",
                "CDPATH=DECOY",
                "LD_PRELOAD=DECOY",
                "LD_LIBRARY_PATH=DECOY",
                "LD_AUDIT=DECOY",
                "DYLD_INSERT_LIBRARIES=DECOY",
                "DYLD_LIBRARY_PATH=DECOY",
                // The bare form binds the name to itself, so it is the same hazard.
                "PATH",
                "LD_PRELOAD",
            ] {
                let refused = Binding::parse(spec)
                    .err()
                    .unwrap_or_else(|| panic!("`{spec}` must be refused"));
                assert!(
                    refused.contains("cannot be bound"),
                    "`{spec}` was refused for the wrong reason: {refused}"
                );
            }
        },
    );
}

#[test]
fn an_ordinary_variable_is_still_bindable() {
    within(PATIENCE, "an_ordinary_variable_is_still_bindable", || {
        // The negative control. A denylist that refused everything would pass the
        // test above and delete the product.
        for spec in [
            "GITHUB_TOKEN",
            "GH_TOKEN=work-pat",
            "DATABASE_URL",
            "STRIPE_KEY",
            // Near misses that must NOT be caught: a prefix rule that matched these
            // would refuse real names.
            "LDAP_PASSWORD",
            "PATHOLOGY_KEY",
            "MY_LD_PRELOAD",
        ] {
            assert!(
                Binding::parse(spec).is_ok(),
                "`{spec}` must remain bindable"
            );
        }
    });
}

#[test]
fn a_refused_binding_costs_a_degrade_and_never_the_command() {
    within(
        PATIENCE,
        "a_refused_binding_costs_a_degrade_and_never_the_command",
        || {
            // Refusing at parse time only helps if the refusal is a degrade. The child
            // must still run, with the REAL program — proved by the marker the real
            // `/bin/sh` writes, which a decoy on an injected `PATH` could not.
            let dir = scratch("path-binding-degrades");
            let marker = dir.join("witness");
            let registry = Registry::new(Vec::new());

            let mut notes: Vec<u8> = Vec::new();
            let unusable = vec!["PATH=DECOY".to_owned()];
            let outcome = keyless::cmd::run::run(
                keyless::cmd::run::RunRequest {
                    bindings: &[],
                    unusable: &unusable,
                    argv: &witness(&marker, "PATH", 31),
                    registry: &registry,
                    audit: None,
                    warnings: &["`PATH` cannot be bound to a secret".to_owned()],
                    tty: TtyPolicy::Pipes,
                },
                &mut notes,
            )
            .expect("a refused binding must not stop the command");

            assert_ne!(
                witnessed(&marker),
                "<unset>",
                "the child must inherit the real PATH"
            );
            assert_eq!(outcome.exit_code, 31);
            assert_eq!(outcome.state, State::Degraded);
        },
    );
}

// -------------------------------------------------------------------------
// Execve: the injected environment is what the kernel refuses.
// -------------------------------------------------------------------------

#[test]
fn a_value_with_a_nul_byte_degrades_instead_of_killing_the_run() {
    within(
        PATIENCE,
        "a_value_with_a_nul_byte_degrades_instead_of_killing_the_run",
        || {
            // std refuses a NUL in an environment value before `execve`, and the
            // resulting message names the COMMAND: `cannot execute /bin/sh: nul byte
            // found`, exit 127, no child. The command was never the problem.
            let dir = scratch("nul-in-value");
            let marker = dir.join("witness");
            let registry = Registry::new(vec![Box::new(Hands(
                "hands",
                format!("decoy-{}NUL-inside-0042", '\0'),
            ))]);

            let (outcome, notes) =
                run_with(&registry, &["DECOY"], &witness(&marker, "DECOY", 42), &[]);

            assert_eq!(
                witnessed(&marker),
                "<unset>",
                "the child must run with an unmodified environment"
            );
            assert_eq!(
                outcome.exit_code, 42,
                "the child's exit code must come back"
            );
            assert_eq!(outcome.state, State::Degraded);
            assert!(
                notes.contains("NUL"),
                "the reason must name the value, not the command: {notes}"
            );
            assert!(
                !notes.contains("cannot execute"),
                "the command must not be blamed: {notes}"
            );
        },
    );
}

#[test]
fn a_value_too_large_for_arg_max_degrades_instead_of_killing_the_run() {
    // The default bound, and it is the default DESPITE this being the most
    // expensive case in the file. Its cost is linear in the size of the value
    // and every byte of it is paid by an unoptimized build, so on a machine with
    // far more runnable work than cores its wall cost stretches without limit —
    // which is why it once carried a bespoke constant many times its own cost,
    // and why that constant lost anyway. [`support::within`] no longer bounds
    // wall time: it charges a body only for the share of the machine the body
    // was actually given, so the cost that stretches is no longer the cost being
    // measured, and the case that needs the widest bound is exactly the case
    // that needs no bespoke one.
    within(
        PATIENCE,
        "a_value_too_large_for_arg_max_degrades_instead_of_killing_the_run",
        || {
            // `E2BIG`, `Argument list too long`, exit 127, no child. Measured on macOS:
            // 1.0 MB runs, 1.5 MB does not. Deliberately NOT pre-checked — the true
            // limit counts argv, the inherited environment and the pointer array
            // together, so the kernel is allowed to be the judge and its refusal is
            // turned into the documented degrade.
            let dir = scratch("value-too-large");
            let marker = dir.join("witness");
            let registry =
                Registry::new(vec![Box::new(Hands("hands", "z".repeat(2 * 1024 * 1024)))]);

            let argv = witness(&marker, "DECOY", 42);
            let (outcome, notes) = run_with(&registry, &["DECOY"], &argv, &[]);

            assert_eq!(witnessed(&marker), "<unset>");
            assert_eq!(
                outcome.exit_code, 42,
                "the child's exit code must come back"
            );
            assert_eq!(outcome.state, State::Degraded);
            assert!(
                notes.contains("unmodified"),
                "the caller must be told the environment was dropped: {notes}"
            );
        },
    );
}
