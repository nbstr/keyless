//! Assignment and deletion targets.
//!
//! An assignment's targets are parsed as expressions and then checked, as the
//! PEG grammar's `star_targets` would have accepted them: a name, an attribute,
//! a subscript, a starred target, or a tuple or list of targets, parenthesized
//! or not. Each name in one becomes `Store` (or `Del`). Where the grammar reads
//! a target before an `in` (`for`, comprehensions), it is parsed as a primary,
//! so `in` is never taken for the comparison operator.

use super::ast::{Ctx, E, Expr};
use super::parser::Parser;
use super::token::Bad;

impl Parser<'_, '_> {
    /// Make `e` an assignment target, or refuse it.
    pub(super) fn store(&mut self, e: E) -> Result<(), Bad> {
        self.set_ctx(e, Ctx::Store)
    }

    fn set_ctx(&mut self, e: E, ctx: Ctx) -> Result<(), Bad> {
        match self.get(e) {
            Expr::Name { .. } => {
                if let Some(Expr::Name { ctx: c, .. }) = self.get_mut(e) {
                    *c = ctx;
                }
                Ok(())
            }
            Expr::Attribute { .. } | Expr::Subscript { .. } => Ok(()),
            Expr::Tuple(elts) | Expr::List(elts) => {
                let elts = elts.clone();
                elts.into_iter()
                    .try_for_each(|x| self.nested(|p| p.set_ctx(x, ctx)))
            }
            Expr::Starred(value) if ctx == Ctx::Store => {
                let value = *value;
                self.nested(|p| p.set_ctx(value, ctx))
            }
            _ => Err(Bad),
        }
    }

    /// The target of an augmented or annotated assignment: a name, an
    /// attribute or a subscript.
    pub(super) fn single_target(&mut self, e: E) -> Result<(), Bad> {
        match self.get(e) {
            Expr::Name { .. } | Expr::Attribute { .. } | Expr::Subscript { .. } => self.store(e),
            _ => Err(Bad),
        }
    }

    /// `star_targets`, as `for` and comprehensions read them.
    pub(super) fn star_targets(&mut self) -> Result<E, Bad> {
        let first = self.star_target()?;
        if !self.is_op(",") {
            return Ok(first);
        }
        let mut elts = vec![first];
        while self.eat_op(",") {
            if !self.starts_expression(true) {
                break;
            }
            elts.push(self.star_target()?);
        }
        self.push(Expr::Tuple(elts))
    }

    /// `star_target`: `*target`, or a primary that is a valid target.
    pub(super) fn star_target(&mut self) -> Result<E, Bad> {
        if self.eat_op("*") {
            if self.is_op("*") {
                return Err(Bad);
            }
            let value = self.nested(Self::star_target)?;
            return self.push(Expr::Starred(value));
        }
        let e = self.primary()?;
        self.store(e)?;
        Ok(e)
    }

    /// `del_targets`: primaries that are names, attributes, subscripts, or
    /// tuples and lists of them — never starred.
    pub(super) fn del_targets(&mut self) -> Result<Vec<E>, Bad> {
        let mut out = Vec::new();
        loop {
            let e = self.primary()?;
            self.set_ctx(e, Ctx::Del)?;
            out.push(e);
            if !self.eat_op(",") || !self.starts_expression(false) {
                return Ok(out);
            }
        }
    }
}
