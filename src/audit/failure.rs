//! Why one requested name did not arrive, as a `run` row carries it.

use serde::Serialize;

use super::{MAX_REASON_CHARS, clip};
use crate::mask::Masker;

/// One name that did not arrive, and why.
#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    pub(super) name: String,
    kind: &'static str,
    /// Absent only where the row had no room left for it — see
    /// [`super::AuditLog`]'s size fallback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<String>,
}

impl Failure {
    /// `kind` is a short fixed word a reader groups rows by; `reason` is the
    /// sentence the caller was shown.
    #[must_use]
    pub fn new(name: &str, kind: &'static str, reason: &str) -> Self {
        Failure {
            name: name.to_owned(),
            kind,
            reason: Some(reason.to_owned()),
        }
    }

    /// Mask first and clip second: the other order can cut a value in half,
    /// and half a value is no longer something the masker recognises.
    pub(super) fn masked(mut self, masker: &Masker) -> Self {
        self.reason = self
            .reason
            .map(|reason| clip(&masker.mask_str(&reason), MAX_REASON_CHARS).0);
        self
    }

    pub(super) fn without_reason(&self) -> Self {
        Failure {
            reason: None,
            ..self.clone()
        }
    }
}
