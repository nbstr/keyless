//! Primaries and atoms: names, literals, attribute access, calls, subscripts,
//! and the bracketed displays — tuples, groups, lists, dicts, sets and every
//! comprehension and generator expression.

use super::ast::{Comprehension, Const, Ctx, E, Expr, Keyword};
use super::parser::Parser;
use super::token::{Bad, Tok, is_keyword};

impl Parser<'_, '_> {
    /// `primary`: an atom followed by `.NAME`, `(…)` and `[…]` trailers.
    pub(super) fn primary(&mut self) -> Result<E, Bad> {
        let mut e = self.atom()?;
        loop {
            if self.eat_op(".") {
                let attr = self.name()?;
                e = self.push(Expr::Attribute { value: e, attr })?;
            } else if self.eat_op("(") {
                let (args, keywords) = self.call_args(true)?;
                e = self.push(Expr::Call {
                    func: e,
                    args,
                    keywords,
                })?;
            } else if self.eat_op("[") {
                let slice = self.slices()?;
                self.expect_op("]")?;
                e = self.push(Expr::Subscript { value: e, slice })?;
            } else {
                return Ok(e);
            }
        }
    }

    fn atom(&mut self) -> Result<E, Bad> {
        let constant = match self.peek() {
            Tok::Name(n) => match n.as_str() {
                "True" => Const::True,
                "False" => Const::False,
                "None" => Const::None,
                _ if is_keyword(n) => return Err(Bad),
                _ => {
                    let id = n.clone();
                    self.bump();
                    return self.push(Expr::Name { id, ctx: Ctx::Load });
                }
            },
            Tok::Num { zero, .. } => Const::Num { zero: *zero },
            Tok::Str(_) => return self.strings(),
            Tok::Op("...") => Const::Ellipsis,
            Tok::Op("(") => return self.paren(),
            Tok::Op("[") => return self.list(),
            Tok::Op("{") => return self.brace(),
            _ => return Err(Bad),
        };
        self.bump();
        self.push(Expr::Constant(constant))
    }

    fn at_for(&self) -> bool {
        self.is_kw("for")
            || (self.is_kw("async") && matches!(self.peek_at(1), Tok::Name(n) if n == "for"))
    }

    /// `(…)`: an empty tuple, a group, a tuple, or a generator expression.
    fn paren(&mut self) -> Result<E, Bad> {
        self.expect_op("(")?;
        if self.eat_op(")") {
            return self.push(Expr::Tuple(Vec::new()));
        }
        if self.is_kw("yield") {
            let e = self.yield_expr()?;
            self.expect_op(")")?;
            return Ok(e);
        }
        let star = self.is_op("*");
        let first = self.star_named_expression()?;
        if !star && self.at_for() {
            let generators = self.for_if_clauses()?;
            self.expect_op(")")?;
            return self.push(Expr::Comp {
                elts: vec![first],
                generators,
            });
        }
        if self.is_op(",") {
            let elts = self.rest_of_sequence(first, ")")?;
            self.expect_op(")")?;
            return self.push(Expr::Tuple(elts));
        }
        self.expect_op(")")?;
        if star {
            return Err(Bad);
        }
        Ok(first)
    }

    /// The items after `first` in a display, from the comma that follows it to
    /// just before `close`.
    fn rest_of_sequence(&mut self, first: E, close: &str) -> Result<Vec<E>, Bad> {
        let mut elts = vec![first];
        while self.eat_op(",") {
            if self.is_op(close) {
                break;
            }
            elts.push(self.star_named_expression()?);
        }
        Ok(elts)
    }

    fn list(&mut self) -> Result<E, Bad> {
        self.expect_op("[")?;
        if self.eat_op("]") {
            return self.push(Expr::List(Vec::new()));
        }
        let star = self.is_op("*");
        let first = self.star_named_expression()?;
        if !star && self.at_for() {
            let generators = self.for_if_clauses()?;
            self.expect_op("]")?;
            return self.push(Expr::Comp {
                elts: vec![first],
                generators,
            });
        }
        let elts = self.rest_of_sequence(first, "]")?;
        self.expect_op("]")?;
        self.push(Expr::List(elts))
    }

    /// `{…}`: a dict, a set, or either comprehension.
    fn brace(&mut self) -> Result<E, Bad> {
        self.expect_op("{")?;
        if self.eat_op("}") {
            return self.push(Expr::Other(Vec::new()));
        }
        if self.eat_op("**") {
            let value = self.bitwise_or()?;
            return self.dict(Vec::new(), vec![value]);
        }
        let star = self.is_op("*");
        let first = if star || self.walrus_ahead() {
            self.star_named_expression()?
        } else {
            let key = self.expression()?;
            if self.eat_op(":") {
                let value = self.expression()?;
                if self.at_for() {
                    let generators = self.for_if_clauses()?;
                    self.expect_op("}")?;
                    return self.push(Expr::Comp {
                        elts: vec![key, value],
                        generators,
                    });
                }
                return self.dict(vec![key], vec![value]);
            }
            key
        };
        if !star && self.at_for() {
            let generators = self.for_if_clauses()?;
            self.expect_op("}")?;
            return self.push(Expr::Comp {
                elts: vec![first],
                generators,
            });
        }
        let elts = self.rest_of_sequence(first, "}")?;
        self.expect_op("}")?;
        self.push(Expr::Set(elts))
    }

    /// The rest of a dict display after its first item; keys and values are
    /// kept apart, as `ast.iter_child_nodes` yields them.
    fn dict(&mut self, mut keys: Vec<E>, mut values: Vec<E>) -> Result<E, Bad> {
        while self.eat_op(",") {
            if self.is_op("}") {
                break;
            }
            if self.eat_op("**") {
                values.push(self.bitwise_or()?);
            } else {
                keys.push(self.expression()?);
                self.expect_op(":")?;
                values.push(self.expression()?);
            }
        }
        self.expect_op("}")?;
        keys.extend(values);
        self.push(Expr::Other(keys))
    }

    /// `for_if_clauses`: one or more `[async] for targets in disjunction [if …]`.
    pub(super) fn for_if_clauses(&mut self) -> Result<Vec<Comprehension>, Bad> {
        let mut out = Vec::new();
        while self.at_for() {
            self.eat_kw("async");
            self.expect_kw("for")?;
            let target = self.star_targets()?;
            self.expect_kw("in")?;
            let iter = self.disjunction()?;
            let mut ifs = Vec::new();
            while self.eat_kw("if") {
                ifs.push(self.disjunction()?);
            }
            out.push(Comprehension { target, iter, ifs });
        }
        Ok(out)
    }

    /// A call's arguments, the `(` already consumed; consumes the `)`. A lone
    /// generator expression is one argument where `genexp` allows it.
    pub(super) fn call_args(&mut self, genexp: bool) -> Result<(Vec<E>, Vec<Keyword>), Bad> {
        let mut args = Vec::new();
        let mut keywords = Vec::new();
        let (mut keyword, mut unpacked) = (false, false);
        while !self.is_op(")") {
            if self.eat_op("*") {
                if unpacked {
                    return Err(Bad);
                }
                let value = self.expression()?;
                args.push(self.push(Expr::Starred(value))?);
            } else if self.eat_op("**") {
                unpacked = true;
                let value = self.expression()?;
                keywords.push(Keyword { arg: None, value });
            } else if self.at_name() && matches!(self.peek_at(1), Tok::Op("=")) {
                let arg = self.name()?;
                self.bump();
                keyword = true;
                let value = self.expression()?;
                keywords.push(Keyword {
                    arg: Some(arg),
                    value,
                });
            } else {
                let value = self.named_expression()?;
                if self.at_for() {
                    if !genexp || !args.is_empty() || !keywords.is_empty() {
                        return Err(Bad);
                    }
                    let generators = self.for_if_clauses()?;
                    self.expect_op(")")?;
                    let g = self.push(Expr::Comp {
                        elts: vec![value],
                        generators,
                    })?;
                    return Ok((vec![g], keywords));
                }
                if keyword || unpacked {
                    return Err(Bad);
                }
                args.push(value);
            }
            if !self.eat_op(",") {
                break;
            }
        }
        self.expect_op(")")?;
        Ok((args, keywords))
    }

    /// `slices`, the `[` consumed: one slice or item, or a tuple of them.
    fn slices(&mut self) -> Result<E, Bad> {
        let first = self.slice()?;
        if !self.is_op(",") {
            if matches!(self.get(first), Expr::Starred(_)) {
                return self.push(Expr::Tuple(vec![first]));
            }
            return Ok(first);
        }
        let mut elts = vec![first];
        while self.eat_op(",") {
            if self.is_op("]") {
                break;
            }
            elts.push(self.slice()?);
        }
        self.push(Expr::Tuple(elts))
    }

    fn slice(&mut self) -> Result<E, Bad> {
        if self.eat_op("*") {
            let value = self.expression()?;
            return self.push(Expr::Starred(value));
        }
        let mut parts = Vec::new();
        if !self.is_op(":") {
            // A bare walrus is an item, never a slice's lower bound.
            let walrus = self.walrus_ahead();
            let lower = self.named_expression()?;
            if !self.is_op(":") {
                return Ok(lower);
            }
            if walrus {
                return Err(Bad);
            }
            parts.push(lower);
        }
        self.expect_op(":")?;
        if !matches!(self.peek(), Tok::Op(":" | "," | "]")) {
            parts.push(self.expression()?);
        }
        if self.eat_op(":") && !matches!(self.peek(), Tok::Op("," | "]")) {
            parts.push(self.expression()?);
        }
        self.push(Expr::Other(parts))
    }
}
