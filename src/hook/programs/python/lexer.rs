//! CPython's tokenizer, for the tokens an AST is built from.
//!
//! The source is code points, as Python reads a `str`, with `\r\n` and `\r`
//! turned into `\n` first, as `compile()` does. Indentation follows
//! `Parser/tokenizer`: a tab moves to the next multiple of 8, a form feed resets
//! the column, every indent is checked again with a tab worth 1 column (the
//! `TabError` rule), at most 100 levels; brackets nest at most 200 deep. A line
//! holding only blanks or a comment emits nothing, and the last line gets its
//! NEWLINE even without a `\n`.
//!
//! A non-ASCII character outside a string or a comment is refused: Python
//! either rejects it or reads it as an identifier it NFKC-normalizes (`ｏｐｅｎ`
//! is `open`), and this port carries no Unicode tables, so it fails closed.

use super::token::{Bad, Tok};

/// The character `peek` answers past the end. The source never holds one:
/// `tokenize` refuses a NUL, as `ast.parse` does.
pub(super) const EOF: char = '\0';
const MAX_LEVEL: usize = 200;
const MAX_INDENT: usize = 100;
/// `MAXFSTRINGLEVEL`: f-strings nest at most this deep.
pub(super) const MAX_FSTRING: usize = 150;

pub(super) struct Lexer {
    src: Vec<char>,
    pub(super) pos: usize,
    /// How many f-strings the cursor is inside.
    pub(super) fdepth: usize,
    /// Open brackets, an f-string field's own `{` included: CPython counts
    /// them all against one limit.
    pub(super) level: usize,
}

/// The tokens of `text`, or `Bad` where CPython's tokenizer raises.
///
/// # Errors
///
/// `Bad` for any text CPython would not tokenize, and for the inputs this port
/// declines (see the module doc).
pub fn tokenize(text: &str) -> Result<Vec<Tok>, Bad> {
    if text.contains(EOF) {
        return Err(Bad);
    }
    let mut lx = Lexer {
        src: normalize(text),
        pos: 0,
        fdepth: 0,
        level: 0,
    };
    lx.module()
}

fn normalize(text: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

/// Every operator, longest first within each first character's candidates.
const OPERATORS: [&str; 47] = [
    "**=", "//=", ">>=", "<<=", "...", "!=", "%=", "&=", "**", "*=", "+=", "-=", "->", "//", "/=",
    ":=", "<<", "<=", "==", ">=", ">>", "@=", "^=", "|=", "%", "&", "(", ")", "*", "+", ",", "-",
    ".", "/", ":", ";", "<", "=", ">", "@", "[", "]", "^", "{", "|", "}", "~",
];

impl Lexer {
    pub(super) fn peek(&self) -> char {
        self.at(0)
    }

    pub(super) fn at(&self, k: usize) -> char {
        self.src.get(self.pos + k).copied().unwrap_or(EOF)
    }

    pub(super) fn text(&self, from: usize, to: usize) -> String {
        self.src
            .get(from..to)
            .map(|s| s.iter().collect())
            .unwrap_or_default()
    }

    fn module(&mut self) -> Result<Vec<Tok>, Bad> {
        let mut out = Vec::new();
        let mut indents: Vec<(usize, usize)> = vec![(0, 0)];
        let mut brackets: Vec<char> = Vec::new();
        let mut line_start = true;
        let mut line_tokens = false;
        loop {
            if line_start {
                line_start = false;
                let (col, alt) = self.indentation();
                if !matches!(self.peek(), '#' | '\n' | EOF) {
                    indent(&mut indents, col, alt, &mut out)?;
                }
            }
            self.skip_blanks();
            match self.peek() {
                EOF => {
                    if !brackets.is_empty() {
                        return Err(Bad);
                    }
                    if line_tokens {
                        out.push(Tok::Newline);
                    }
                    out.extend(indents.iter().skip(1).map(|_| Tok::Dedent));
                    out.push(Tok::End);
                    return Ok(out);
                }
                '#' => self.skip_comment(),
                '\n' => {
                    self.pos += 1;
                    if brackets.is_empty() {
                        if line_tokens {
                            out.push(Tok::Newline);
                            line_tokens = false;
                        }
                        line_start = true;
                    }
                }
                '\\' => self.continuation()?,
                _ => {
                    let tok = self.token(&mut brackets)?;
                    out.push(tok);
                    line_tokens = true;
                }
            }
        }
    }

    /// The column of the first non-blank character, with tabs worth 8 and
    /// with tabs worth 1.
    fn indentation(&mut self) -> (usize, usize) {
        let (mut col, mut alt) = (0, 0);
        loop {
            match self.peek() {
                ' ' => {
                    col += 1;
                    alt += 1;
                }
                '\t' => {
                    col = (col / 8 + 1) * 8;
                    alt += 1;
                }
                '\x0c' => {
                    col = 0;
                    alt = 0;
                }
                _ => return (col, alt),
            }
            self.pos += 1;
        }
    }

    pub(super) fn skip_blanks(&mut self) {
        while matches!(self.peek(), ' ' | '\t' | '\x0c') {
            self.pos += 1;
        }
    }

    pub(super) fn skip_comment(&mut self) {
        while !matches!(self.peek(), '\n' | EOF) {
            self.pos += 1;
        }
    }

    /// A backslash: only a line continuation, and never the last thing.
    pub(super) fn continuation(&mut self) -> Result<(), Bad> {
        if self.at(1) != '\n' {
            return Err(Bad);
        }
        self.pos += 2;
        if self.peek() == EOF {
            return Err(Bad);
        }
        Ok(())
    }

    /// One token starting at a non-blank character that is not a newline, a
    /// comment or a backslash.
    pub(super) fn token(&mut self, brackets: &mut Vec<char>) -> Result<Tok, Bad> {
        let c = self.peek();
        if c.is_ascii_alphabetic() || c == '_' {
            return self.word();
        }
        if c.is_ascii_digit() || (c == '.' && self.at(1).is_ascii_digit()) {
            return self.number();
        }
        if c == '"' || c == '\'' {
            return self.string(false, false, None);
        }
        let op = OPERATORS
            .iter()
            .find(|op| op.chars().enumerate().all(|(i, ch)| self.at(i) == ch))
            .ok_or(Bad)?;
        self.pos += op.len();
        match *op {
            "(" | "[" | "{" => {
                self.open_level()?;
                brackets.push(c);
            }
            ")" | "]" | "}" => {
                let open = brackets.pop().ok_or(Bad)?;
                if !matches!((open, c), ('(', ')') | ('[', ']') | ('{', '}')) {
                    return Err(Bad);
                }
                self.level -= 1;
            }
            _ => {}
        }
        Ok(Tok::Op(op))
    }

    /// One more open bracket, refused past [`MAX_LEVEL`].
    pub(super) fn open_level(&mut self) -> Result<(), Bad> {
        if self.level >= MAX_LEVEL {
            return Err(Bad);
        }
        self.level += 1;
        Ok(())
    }

    /// A name, or a string literal behind a prefix (`rb`, `f`, `T`, …), with
    /// the prefix combinations CPython accepts.
    fn word(&mut self) -> Result<Tok, Bad> {
        let (mut b, mut r, mut u, mut f, mut t) = (false, false, false, false, false);
        let mut i = 0;
        loop {
            match self.at(i).to_ascii_lowercase() {
                'b' if !b && !u && !f && !t => b = true,
                'u' if !b && !u && !r && !f && !t => u = true,
                'r' if !r && !u => r = true,
                'f' if !f && !b && !u && !t => f = true,
                't' if !t && !b && !u && !f => t = true,
                _ => break,
            }
            i += 1;
            if matches!(self.at(i), '"' | '\'') {
                self.pos += i;
                let fmt = (f || t).then_some(t);
                return self.string(r, b, fmt);
            }
        }
        let start = self.pos;
        while self.peek().is_ascii_alphanumeric() || self.peek() == '_' {
            self.pos += 1;
        }
        // A non-ASCII character straight after is refused as the next token.
        Ok(Tok::Name(self.text(start, self.pos)))
    }
}

fn indent(
    indents: &mut Vec<(usize, usize)>,
    col: usize,
    alt: usize,
    out: &mut Vec<Tok>,
) -> Result<(), Bad> {
    let &(top, top_alt) = indents.last().ok_or(Bad)?;
    if col == top {
        if alt != top_alt {
            return Err(Bad);
        }
    } else if col > top {
        if indents.len() >= MAX_INDENT || alt <= top_alt {
            return Err(Bad);
        }
        indents.push((col, alt));
        out.push(Tok::Indent);
    } else {
        while indents.len() > 1 && indents.last().is_some_and(|&(c, _)| col < c) {
            indents.pop();
            out.push(Tok::Dedent);
        }
        if indents.last() != Some(&(col, alt)) {
            return Err(Bad);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "lexer_tests.rs"]
mod tests;
