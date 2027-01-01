//! Parameter lists (`def` and `lambda`) and PEP 695 type parameters.
//!
//! The rules `ast.parse` enforces: `/` after at least one parameter and before
//! any `*`; one `*`, and a bare `*` must be followed by a keyword-only
//! parameter; `**kwargs` last; no parameter without a default after one with a
//! default, across `/`; no default on `*args` or `**kwargs`. Duplicate names are
//! the compiler's error, not the parser's.

use super::ast::{Arg, Arguments, E, Expr, TypeParam};
use super::parser::Parser;
use super::token::Bad;

impl Parser<'_, '_> {
    /// `lambda [params]: expression`.
    pub(super) fn lambda(&mut self) -> Result<E, Bad> {
        self.expect_kw("lambda")?;
        let args = self.params(true)?;
        self.expect_op(":")?;
        let body = self.expression()?;
        self.push(Expr::Lambda {
            args: Box::new(args),
            body,
        })
    }

    /// A parameter list up to (not including) `)`, or `:` for a lambda, whose
    /// parameters take no annotation.
    pub(super) fn params(&mut self, lambda: bool) -> Result<Arguments, Bad> {
        let end = if lambda { ":" } else { ")" };
        let mut a = Arguments::default();
        if self.is_op(end) {
            return Ok(a);
        }
        let (mut slash, mut star, mut bare, mut kwarg, mut defaulted) =
            (false, false, false, false, false);
        loop {
            if kwarg {
                return Err(Bad);
            }
            if self.eat_op("/") {
                if slash || star || a.args.is_empty() {
                    return Err(Bad);
                }
                slash = true;
                a.posonly = std::mem::take(&mut a.args);
            } else if self.eat_op("*") {
                if star {
                    return Err(Bad);
                }
                star = true;
                if self.is_op(",") || self.is_op(end) {
                    bare = true;
                } else {
                    a.vararg = Some(self.param(lambda, true)?);
                }
            } else if self.eat_op("**") {
                a.kwarg = Some(self.param(lambda, false)?);
                kwarg = true;
            } else {
                let arg = self.param(lambda, false)?;
                let default = if self.eat_op("=") {
                    Some(self.expression()?)
                } else {
                    None
                };
                if star {
                    a.kwonly.push(arg);
                    a.kw_defaults.push(default);
                } else {
                    match default {
                        Some(d) => {
                            defaulted = true;
                            a.defaults.push(d);
                        }
                        None if defaulted => return Err(Bad),
                        None => {}
                    }
                    a.args.push(arg);
                }
            }
            if !self.eat_op(",") || self.is_op(end) {
                break;
            }
        }
        if bare && a.kwonly.is_empty() {
            return Err(Bad);
        }
        Ok(a)
    }

    /// `NAME [: annotation]`; `*args` alone may annotate with a starred
    /// expression (`*args: *Ts`).
    fn param(&mut self, lambda: bool, starred: bool) -> Result<Arg, Bad> {
        let name = self.name()?;
        let annotation = if !lambda && self.eat_op(":") {
            Some(if starred {
                self.star_expression()?
            } else {
                self.expression()?
            })
        } else {
            None
        };
        Ok(Arg { name, annotation })
    }

    /// `[T: bound = default, *Ts = default, **P = default]`, or nothing.
    pub(super) fn type_params(&mut self) -> Result<Vec<TypeParam>, Bad> {
        let mut out = Vec::new();
        if !self.eat_op("[") {
            return Ok(out);
        }
        loop {
            let mut exprs = Vec::new();
            if self.eat_op("*") {
                self.name()?;
                if self.eat_op("=") {
                    exprs.push(self.star_expression()?);
                }
            } else if self.eat_op("**") {
                self.name()?;
                if self.eat_op("=") {
                    exprs.push(self.expression()?);
                }
            } else {
                self.name()?;
                if self.eat_op(":") {
                    exprs.push(self.expression()?);
                }
                if self.eat_op("=") {
                    exprs.push(self.expression()?);
                }
            }
            out.push(TypeParam { exprs });
            if !self.eat_op(",") || self.is_op("]") {
                break;
            }
        }
        self.expect_op("]")?;
        Ok(out)
    }
}
