//! `Walk`: the statements of a text, each with the directories it may run in,
//! and the directories at any offset of it.

use super::{Dirs, walk};
use crate::hook::pyos::{Host, Raised};

/// `cwdwalk.Walk`: `spans` is `statement_spans(text)` and `cwds` is parallel to
/// it, so a caller that already walks statements zips the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    pub start: Dirs,
    pub spans: Vec<(usize, usize)>,
    pub cwds: Vec<Dirs>,
}

impl Walk {
    /// The walk of `text` from the directories `start`.
    ///
    /// # Errors
    ///
    /// Where resolving a path raises.
    pub fn new(text: &str, start: &[String], host: &Host) -> Result<Walk, Raised> {
        let (spans, cwds) = walk(text, start, host)?;
        Ok(Walk {
            start: start.to_vec(),
            spans,
            cwds,
        })
    }

    /// The directories at `offset`: those of the last statement starting at or
    /// before it, or the starting ones ahead of the first.
    #[must_use]
    pub fn at(&self, offset: usize) -> &Dirs {
        // `bisect_right(starts, offset) - 1`.
        let after = self.spans.partition_point(|&(a, _)| a <= offset);
        match after.checked_sub(1) {
            Some(index) => self.cwds.get(index).unwrap_or(&self.start),
            None => &self.start,
        }
    }
}
