//! The context stack the here-document lexer keeps: which quote or
//! substitution each offset of the command sits in.

/// One lexing context: a quote, or a context in which commands are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// `'…'`
    Single,
    /// `$'…'`, ANSI-C quoting, where a backslash escapes.
    AnsiC,
    /// `"…"`
    Double,
    /// `` `…` ``
    Backtick,
    /// `` \` `` inside backticks: a nested substitution's own.
    EscBacktick,
    /// `$( … )`
    Dollar,
    /// `( … )`
    Paren,
}

impl Kind {
    pub(super) fn is_quote(self) -> bool {
        matches!(self, Kind::Single | Kind::AnsiC | Kind::Double)
    }

    /// The character that closes this quote.
    pub(super) fn closer(self) -> char {
        if self == Kind::Double { '"' } else { '\'' }
    }
}

/// The context stack the opener walk needs: which quote or substitution each
/// offset sits in. Each frame has an id, so a context that closed and a new
/// one opened at the same depth are never mistaken for each other.
#[derive(Default)]
pub(super) struct Lexer {
    kinds: Vec<Kind>,
    ids: Vec<u64>,
    next_id: u64,
}

impl Lexer {
    /// True when `kind` is open anywhere on the stack.
    pub(super) fn has(&self, kind: Kind) -> bool {
        self.kinds.contains(&kind)
    }

    pub(super) fn top(&self) -> Option<Kind> {
        self.kinds.last().copied()
    }

    pub(super) fn push(&mut self, kind: Kind) {
        self.kinds.push(kind);
        self.next_id += 1;
        self.ids.push(self.next_id);
    }

    pub(super) fn pop(&mut self) {
        self.kinds.pop();
        self.ids.pop();
    }

    pub(super) fn frames(&self) -> Vec<u64> {
        self.ids.clone()
    }

    /// True when the stack is exactly `frames`: the same contexts, innermost
    /// included, and nothing opened since.
    pub(super) fn is(&self, frames: &[u64]) -> bool {
        self.ids == frames
    }

    /// True while every frame of `frames` is still open, in place.
    pub(super) fn holds(&self, frames: &[u64]) -> bool {
        self.ids.get(..frames.len()) == Some(frames)
    }
}
