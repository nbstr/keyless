//! String literals: plain, bytes, f-strings and t-strings (PEP 701, 750).
//!
//! A plain literal's body is scanned with a backslash always taking the next
//! character along, so `'\''` and `r'\''` do not end early, then decoded by
//! [`super::escape`]. An f-string is cut into literal text and replacement
//! fields as CPython 3.14 cuts it: `{{` and `}}` are braces, a `\N{…}` escape is
//! not a field, a field's expression is tokenized like any code (any quote,
//! comments and newlines included) until a top-level `}`, `!`, `:` or lone `=`,
//! and a format spec is literal text in which every `{` opens a nested field.

use super::escape::decode;
use super::lexer::{EOF, Lexer, MAX_FSTRING};
use super::token::{Bad, FPart, Field, StrTok, Tok};

impl Lexer {
    /// The literal whose opening quote is at the cursor. `fmt` is `None` for a
    /// plain or bytes literal and `Some(template)` for an f- or t-string.
    pub(super) fn string(&mut self, raw: bool, bytes: bool, fmt: Option<bool>) -> Result<Tok, Bad> {
        let quote = self.peek();
        self.pos += 1;
        let triple = self.peek() == quote && self.at(1) == quote;
        if triple {
            self.pos += 2;
        }
        if let Some(template) = fmt {
            if self.fdepth + 1 >= MAX_FSTRING {
                return Err(Bad);
            }
            self.fdepth += 1;
            let parts = self.fparts(quote, triple, raw, None)?;
            self.fdepth -= 1;
            return Ok(Tok::Str(StrTok::Fmt { template, parts }));
        }
        let body = self.body(quote, triple)?;
        if bytes {
            if !body.is_ascii() {
                return Err(Bad);
            }
            if !raw {
                decode(&body, true)?;
            }
            return Ok(Tok::Str(StrTok::Bytes));
        }
        let value = if raw { body } else { decode(&body, false)? };
        Ok(Tok::Str(StrTok::Plain(value)))
    }

    fn closes(&self, quote: char, triple: bool) -> bool {
        self.peek() == quote && (!triple || (self.at(1) == quote && self.at(2) == quote))
    }

    /// The raw body of a plain literal, the closing quote consumed.
    fn body(&mut self, quote: char, triple: bool) -> Result<String, Bad> {
        let mut out = String::new();
        loop {
            let c = self.peek();
            if c == EOF || (c == '\n' && !triple) {
                return Err(Bad);
            }
            if self.closes(quote, triple) {
                self.pos += if triple { 3 } else { 1 };
                return Ok(out);
            }
            out.push(c);
            self.pos += 1;
            if c == '\\' {
                let next = self.peek();
                if next == EOF {
                    return Err(Bad);
                }
                out.push(next);
                self.pos += 1;
            }
        }
    }

    /// The pieces of an f-string up to its closing quote (consumed), or, when
    /// `spec` names the level of the field it belongs to, of that field's
    /// format spec up to its closing `}` (left for the field to consume).
    fn fparts(
        &mut self,
        quote: char,
        triple: bool,
        raw: bool,
        spec: Option<usize>,
    ) -> Result<Vec<FPart>, Bad> {
        let level = spec.map_or(0, |l| l + 1);
        let spec = spec.is_some();
        let mut parts = Vec::new();
        let mut lit = String::new();
        loop {
            let c = self.peek();
            if c == EOF || (c == '\n' && !triple) {
                return Err(Bad);
            }
            if self.closes(quote, triple) {
                if spec {
                    return Err(Bad);
                }
                self.pos += if triple { 3 } else { 1 };
                flush(&mut parts, &mut lit, raw)?;
                return Ok(parts);
            }
            match c {
                '\\' => self.fescape(&mut lit, raw)?,
                '{' if !spec && self.at(1) == '{' => {
                    lit.push('{');
                    self.pos += 2;
                }
                '{' => {
                    flush(&mut parts, &mut lit, raw)?;
                    self.pos += 1;
                    let field = self.field(quote, triple, raw, level)?;
                    parts.push(FPart::Field(field));
                }
                '}' if spec => {
                    flush(&mut parts, &mut lit, raw)?;
                    return Ok(parts);
                }
                '}' if self.at(1) == '}' => {
                    lit.push('}');
                    self.pos += 2;
                }
                '}' => return Err(Bad),
                _ => {
                    lit.push(c);
                    self.pos += 1;
                }
            }
        }
    }

    /// A backslash in f-string literal text. Before a brace it stands alone
    /// and the brace keeps its meaning; `\N{…}` is one escape in a non-raw
    /// string; otherwise it takes the next character along.
    fn fescape(&mut self, lit: &mut String, raw: bool) -> Result<(), Bad> {
        let next = self.at(1);
        if next == '{' || next == '}' {
            lit.push('\\');
            self.pos += 1;
            return Ok(());
        }
        if next == EOF {
            return Err(Bad);
        }
        if !raw && next == 'N' && self.at(2) == '{' {
            // Decoding refuses every `\N{…}` (no Unicode name table here), so
            // its text only has to be consumed.
            while !matches!(self.peek(), '}' | '\n' | EOF) {
                lit.push(self.peek());
                self.pos += 1;
            }
            if self.peek() != '}' {
                return Err(Bad);
            }
            lit.push('}');
            self.pos += 1;
            return Ok(());
        }
        lit.push('\\');
        lit.push(next);
        self.pos += 2;
        Ok(())
    }

    /// One replacement field, the cursor just past its `{`; consumes the `}`.
    /// `level` counts the format specs it sits in; CPython allows two.
    fn field(&mut self, quote: char, triple: bool, raw: bool, level: usize) -> Result<Field, Bad> {
        if level > 2 {
            return Err(Bad);
        }
        self.open_level()?;
        let start = self.pos;
        let (mut toks, mut term) = self.field_expr()?;
        if toks.is_empty() {
            return Err(Bad);
        }
        let mut debug = None;
        if term == '=' {
            self.pos += 1;
            self.skip_field_blanks();
            debug = Some(self.text(start, self.pos));
            term = self.peek();
            if !matches!(term, '!' | ':' | '}') {
                return Err(Bad);
            }
        }
        let mut conversion = -1;
        if term == '!' {
            self.pos += 1;
            conversion = match (self.peek(), self.at(1)) {
                ('s', c) if !is_word(c) => 115,
                ('r', c) if !is_word(c) => 114,
                ('a', c) if !is_word(c) => 97,
                _ => return Err(Bad),
            };
            self.pos += 1;
            self.skip_field_blanks();
            term = self.peek();
            if !matches!(term, ':' | '}') {
                return Err(Bad);
            }
        }
        let mut spec = None;
        if term == ':' {
            self.pos += 1;
            spec = Some(self.fparts(quote, triple, raw, Some(level))?);
        }
        if self.peek() != '}' {
            return Err(Bad);
        }
        self.pos += 1;
        self.level -= 1;
        if debug.is_some() && conversion == -1 && spec.is_none() {
            conversion = 114;
        }
        toks.push(Tok::End);
        Ok(Field {
            toks,
            debug,
            conversion,
            spec,
        })
    }

    /// The tokens of a field's expression, and the character that ends it:
    /// `}`, `!`, `:` or `=`, at bracket depth zero, left unconsumed.
    fn field_expr(&mut self) -> Result<(Vec<Tok>, char), Bad> {
        let mut toks = Vec::new();
        let mut brackets = Vec::new();
        loop {
            self.skip_field_blanks();
            let c = self.peek();
            match c {
                EOF => return Err(Bad),
                '#' => {
                    self.skip_comment();
                    continue;
                }
                '\\' => {
                    self.continuation()?;
                    continue;
                }
                '}' | ':' if brackets.is_empty() => return Ok((toks, c)),
                '!' if brackets.is_empty() && self.at(1) != '=' => return Ok((toks, c)),
                '=' if brackets.is_empty() && self.at(1) != '=' => return Ok((toks, c)),
                _ => {}
            }
            toks.push(self.token(&mut brackets)?);
        }
    }

    fn skip_field_blanks(&mut self) {
        while matches!(self.peek(), ' ' | '\t' | '\x0c' | '\n') {
            self.pos += 1;
        }
    }
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || !c.is_ascii()
}

fn flush(parts: &mut Vec<FPart>, lit: &mut String, raw: bool) -> Result<(), Bad> {
    if lit.is_empty() {
        return Ok(());
    }
    let text = std::mem::take(lit);
    let value = if raw { text } else { decode(&text, false)? };
    if !value.is_empty() {
        parts.push(FPart::Lit(value));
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
#[path = "strings_tests.rs"]
mod tests;
