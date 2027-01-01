//! The credential-literal family: KL-ASSIGN, KL-HEREDOC, KL-WRITE and KL-SEEN.
//!
//! All four decide on [`crate::hook::fingerprint`], the shape of a literal in
//! text, and differ in where they read the text and what they may do about
//! it:
//!
//! ```text
//! KL-ASSIGN   a value in a shell assignment       deny
//! KL-HEREDOC  a here-document's body              deny or note, by destination
//! KL-WRITE    a write tool's content              rewrite, deny or note
//! KL-SEEN     a tool's output, after the call     note
//! ```

pub mod assign;
pub mod heredoc;
mod heredoc_text;
pub mod literal;
mod literal_text;
pub mod seen;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
#[path = "remedy_tests.rs"]
mod remedy_tests;
