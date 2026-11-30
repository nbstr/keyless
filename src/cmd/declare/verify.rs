//! Asking the store whether a declaration points at a value, without the
//! value leaving this module.
//!
//! The lookup is the one `keyless run` would make, through the same registry,
//! against a config that already carries the new declaration. So "verified"
//! means exactly "the next `run` of this name resolves", with no second
//! implementation of any store's addressing rules to drift from the real one.
//!
//! What comes back is a [`Verdict`], and the type is the guarantee: it has no
//! field a value or a length fits in. The [`crate::secret::Secret`] is dropped
//! — and zeroized — inside [`verify`], and the only fact taken from it first is
//! whether it was empty.

use crate::store::{Registry, Resolution};

/// What the store said about a declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A non-empty value came back, from this store.
    Resolved {
        /// The backend that answered.
        store: String,
    },
    /// A value came back, and it was empty: a blank field, not a credential.
    Empty,
    /// The store answered, and it holds nothing at this address.
    Absent(String),
    /// The store could not answer. Says nothing about the declaration.
    Unavailable(String),
}

impl Verdict {
    /// The exit code the verb ends with when it refuses on this verdict.
    ///
    /// `EX_DATAERR` for an address that is wrong, `EX_UNAVAILABLE` for a store
    /// that could not say — the two call for opposite acts: fix the flags, or
    /// try again later.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Verdict::Resolved { .. } => 0,
            Verdict::Empty | Verdict::Absent(_) => 65,
            Verdict::Unavailable(_) => 69,
        }
    }
}

/// Resolve `name` once and keep only the shape of the answer.
#[must_use]
pub fn verify(registry: &Registry, name: &str) -> Verdict {
    let resolution = registry.resolve(name);
    let reason = resolution.reason();
    match resolution {
        Resolution::Found { store, secret } => {
            if secret.is_empty() {
                Verdict::Empty
            } else {
                Verdict::Resolved { store }
            }
        }
        Resolution::NotFound { .. } | Resolution::Refused { .. } => Verdict::Absent(reason),
        Resolution::Failed(_) | Resolution::Ambiguous { .. } => Verdict::Unavailable(reason),
    }
}
