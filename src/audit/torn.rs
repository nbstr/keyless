//! Reading a line that holds more than one row.
//!
//! The writer before schema version 2 wrote a row and its newline in two
//! `write` calls. A process killed between them left a whole row with no
//! newline, and the next append landed on the same line. That line is a
//! **torn line**: two or more whole rows joined end to end, each carrying its
//! own correct hash. See `docs/adr/0005-one-write-per-row.md` for what such a
//! line proves and what it does not.
//!
//! This module splits a line into rows and checks each row against its OWN
//! `prev` field. Whether those rows chain into the log is the verifier's
//! question, not this module's.

use super::{PAYLOAD_OFFSET, chain_hash};

/// One whole row found on a line.
#[derive(Debug)]
pub(super) struct Found<'a> {
    /// The row's recorded chain hash.
    pub hash: &'a str,
    /// The `prev` the row itself carries.
    pub prev: String,
    /// The row's payload: everything after `{"hash":"<64 hex>",`.
    pub payload: &'a str,
}

/// Split a line into consecutive whole rows, each of whose recorded hash is
/// `sha256(its own prev || its own payload)`.
///
/// `None` unless the WHOLE line is consumed by such rows, with nothing before,
/// between or after them. A row cut by another row, a row whose contents were
/// edited, and a row with no `prev` all make the line unsplittable.
pub(super) fn split(line: &str) -> Option<Vec<Found<'_>>> {
    let mut rows = Vec::new();
    let mut stream = serde_json::Deserializer::from_str(line).into_iter::<serde_json::Value>();
    let mut start = 0usize;
    while let Some(item) = stream.next() {
        let value = item.ok()?;
        let end = stream.byte_offset();
        let text = line.get(start..end)?;
        rows.push(self_verified(text, &value)?);
        start = end;
    }
    if rows.is_empty() || start != line.len() {
        return None;
    }
    Some(rows)
}

/// The row in `text`, if its recorded hash covers its own `prev` and payload.
fn self_verified<'a>(text: &'a str, value: &serde_json::Value) -> Option<Found<'a>> {
    if text.len() <= PAYLOAD_OFFSET || !text.starts_with("{\"hash\":\"") {
        return None;
    }
    let hash = text.get(9..9 + 64)?;
    let payload = text.get(PAYLOAD_OFFSET..)?;
    let prev = value.get("prev")?.as_str()?.to_owned();
    (chain_hash(&prev, payload) == hash).then_some(Found {
        hash,
        prev,
        payload,
    })
}

/// Whether a row was written by the atomic appender, which never tears.
///
/// `Row` serialises `v` first, so the payload of every row from before schema
/// version 2 begins with exactly `"v":1,`.
pub(super) fn written_atomically(payload: &str) -> bool {
    !payload.starts_with("\"v\":1,")
}
