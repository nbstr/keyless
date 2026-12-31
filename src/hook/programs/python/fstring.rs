//! Adjacent string literals, joined into one node as CPython joins them.
//!
//! Only `str` literals: a `Constant`. Only `bytes`: a `bytes` `Constant`. Any
//! f-string among `str` literals: one `JoinedStr`, adjacent literal text merged
//! into one `Constant` and empty text dropped, a debug field's `x=` text merged
//! in before its value. t-strings join only with t-strings. Mixing `bytes` with
//! anything else, or t-strings with anything else, does not parse.

use super::ast::{Const, E, Expr};
use super::parser::Parser;
use super::token::{Bad, FPart, Field, StrTok, Tok};

impl<'t> Parser<'t, '_> {
    /// The run of string tokens at the cursor, as one expression.
    pub(super) fn strings(&mut self) -> Result<E, Bad> {
        let mut lits: Vec<&'t StrTok> = Vec::new();
        while let Tok::Str(s) = self.peek() {
            lits.push(s);
            self.bump();
        }
        let bytes = lits.iter().filter(|s| matches!(s, StrTok::Bytes)).count();
        let templates = lits
            .iter()
            .filter(|s| matches!(s, StrTok::Fmt { template: true, .. }))
            .count();
        let fstrings = lits
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    StrTok::Fmt {
                        template: false,
                        ..
                    }
                )
            })
            .count();
        if (bytes > 0 && bytes < lits.len()) || (templates > 0 && templates < lits.len()) {
            return Err(Bad);
        }
        if bytes > 0 {
            return self.push(Expr::Constant(Const::Bytes));
        }
        if templates == 0 && fstrings == 0 {
            let mut value = String::new();
            for lit in &lits {
                if let StrTok::Plain(s) = lit {
                    value.push_str(s);
                }
            }
            return self.push(Expr::Constant(Const::Str(value)));
        }
        let template = templates > 0;
        let mut values = Vec::new();
        let mut text = String::new();
        for lit in lits {
            match lit {
                StrTok::Plain(s) => text.push_str(s),
                StrTok::Bytes => return Err(Bad),
                StrTok::Fmt { parts, .. } => {
                    self.fparts(parts, &mut values, &mut text, template)?
                }
            }
        }
        self.flush(&mut values, &mut text)?;
        if template {
            return self.push(Expr::Other(values));
        }
        self.push(Expr::JoinedStr(values))
    }

    fn fparts(
        &mut self,
        parts: &'t [FPart],
        values: &mut Vec<E>,
        text: &mut String,
        template: bool,
    ) -> Result<(), Bad> {
        for part in parts {
            match part {
                FPart::Lit(s) => text.push_str(s),
                FPart::Field(field) => {
                    if let Some(debug) = &field.debug {
                        text.push_str(debug);
                    }
                    self.flush(values, text)?;
                    values.push(self.field(field, template)?);
                }
            }
        }
        Ok(())
    }

    fn flush(&mut self, values: &mut Vec<E>, text: &mut String) -> Result<(), Bad> {
        if !text.is_empty() {
            let value = std::mem::take(text);
            values.push(self.push(Expr::Constant(Const::Str(value)))?);
        }
        Ok(())
    }

    /// A replacement field: its expression is `yield_expr | star_expressions`
    /// and nothing after it.
    fn field(&mut self, field: &'t Field, template: bool) -> Result<E, Bad> {
        let value = self.nested(|p| {
            let mut sub = Parser {
                toks: &field.toks,
                pos: 0,
                arena: &mut *p.arena,
                depth: p.depth,
            };
            let value = if sub.is_kw("yield") {
                sub.yield_expr()?
            } else {
                sub.star_expressions()?
            };
            if !matches!(sub.peek(), Tok::End) {
                return Err(Bad);
            }
            Ok(value)
        })?;
        let spec = match &field.spec {
            None => None,
            Some(parts) => {
                let mut values = Vec::new();
                let mut text = String::new();
                self.fparts(parts, &mut values, &mut text, template)?;
                self.flush(&mut values, &mut text)?;
                Some(self.push(Expr::JoinedStr(values))?)
            }
        };
        if template {
            let mut children = vec![value];
            children.extend(spec);
            return self.push(Expr::Other(children));
        }
        self.push(Expr::FormattedValue {
            value,
            conversion: field.conversion,
            spec,
        })
    }
}
