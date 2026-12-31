//! `case` patterns (PEP 634), parsed for acceptance and for the expressions
//! they hold.
//!
//! A pattern binds names, but as strings in `MatchAs`/`MatchStar`, never as
//! `Name` nodes, so the analysis sees only the expressions inside it: value
//! patterns (`a.b.c`), literals, class names (`Path(...)`) and mapping keys.
//! Those are built into the arena; `None`/`True`/`False` patterns are
//! `MatchSingleton`, which holds no node.

use super::ast::{Const, Ctx, E, Expr, Op};
use super::parser::Parser;
use super::token::{Bad, Tok};

impl Parser<'_, '_> {
    /// `patterns`: an open sequence (`a, *b`) or one pattern.
    pub(super) fn case_patterns(&mut self) -> Result<Vec<E>, Bad> {
        let mut out = Vec::new();
        let star = self.maybe_star_pattern(&mut out)?;
        if self.eat_op(",") {
            while !self.is_op(":") && !self.is_kw("if") {
                self.maybe_star_pattern(&mut out)?;
                if !self.eat_op(",") {
                    break;
                }
            }
        } else if star {
            return Err(Bad);
        }
        Ok(out)
    }

    /// A pattern, or `*name` / `*_`; true for the star.
    fn maybe_star_pattern(&mut self, out: &mut Vec<E>) -> Result<bool, Bad> {
        if self.eat_op("*") {
            self.name()?;
            return Ok(true);
        }
        self.pattern(out)?;
        Ok(false)
    }

    /// `or_pattern ['as' NAME]`, the name not `_`.
    fn pattern(&mut self, out: &mut Vec<E>) -> Result<(), Bad> {
        self.nested(|p| {
            p.closed_pattern(out)?;
            while p.eat_op("|") {
                p.closed_pattern(out)?;
            }
            if p.eat_kw("as") {
                let name = p.name()?;
                if name == "_" || matches!(p.peek(), Tok::Op("." | "(" | "=")) {
                    return Err(Bad);
                }
            }
            Ok(())
        })
    }

    fn closed_pattern(&mut self, out: &mut Vec<E>) -> Result<(), Bad> {
        match self.peek() {
            Tok::Num { .. } | Tok::Op("-") => {
                let e = self.number_pattern()?;
                out.push(e);
                Ok(())
            }
            Tok::Str(_) => {
                let e = self.strings()?;
                out.push(e);
                Ok(())
            }
            Tok::Name(n) if matches!(n.as_str(), "None" | "True" | "False") => {
                self.bump();
                Ok(())
            }
            Tok::Name(n) if n == "_" => {
                self.bump();
                Ok(())
            }
            Tok::Name(_) if !matches!(self.peek_at(1), Tok::Op("." | "(")) => {
                self.name()?;
                if self.is_op("=") {
                    return Err(Bad);
                }
                Ok(())
            }
            Tok::Name(_) => {
                let (e, dotted) = self.name_or_attr()?;
                out.push(e);
                if self.eat_op("(") {
                    return self.class_arguments(out);
                }
                if !dotted || matches!(self.peek(), Tok::Op("." | "(" | "=")) {
                    return Err(Bad);
                }
                Ok(())
            }
            Tok::Op("(") => self.group_or_sequence(out),
            Tok::Op("[") => {
                self.bump();
                while !self.is_op("]") {
                    self.maybe_star_pattern(out)?;
                    if !self.eat_op(",") {
                        break;
                    }
                }
                self.expect_op("]")
            }
            Tok::Op("{") => self.mapping_pattern(out),
            _ => Err(Bad),
        }
    }

    /// `NAME ('.' NAME)*` as an expression, and whether it had a dot.
    fn name_or_attr(&mut self) -> Result<(E, bool), Bad> {
        let id = self.name()?;
        let mut e = self.push(Expr::Name { id, ctx: Ctx::Load })?;
        let mut dotted = false;
        while self.eat_op(".") {
            let attr = self.name()?;
            e = self.push(Expr::Attribute { value: e, attr })?;
            dotted = true;
        }
        Ok((e, dotted))
    }

    /// `-1`, `1.5`, `1 + 2j`, `-1 - 2j`: a complex literal's real part must be
    /// real and its imaginary part imaginary, or it does not parse.
    fn number_pattern(&mut self) -> Result<E, Bad> {
        let negative = self.eat_op("-");
        let Tok::Num { zero, imag } = *self.peek() else {
            return Err(Bad);
        };
        self.bump();
        let mut e = self.push(Expr::Constant(Const::Num { zero }))?;
        if negative {
            e = self.push(Expr::Other(vec![e]))?;
        }
        let op = match self.peek() {
            Tok::Op("+") => Op::Add,
            Tok::Op("-") => Op::Other,
            _ => return Ok(e),
        };
        self.bump();
        let Tok::Num { zero, imag: true } = *self.peek() else {
            return Err(Bad);
        };
        if imag {
            return Err(Bad);
        }
        self.bump();
        let right = self.push(Expr::Constant(Const::Num { zero }))?;
        self.push(Expr::BinOp { left: e, op, right })
    }

    fn group_or_sequence(&mut self, out: &mut Vec<E>) -> Result<(), Bad> {
        self.expect_op("(")?;
        if self.eat_op(")") {
            return Ok(());
        }
        let star = self.maybe_star_pattern(out)?;
        if self.eat_op(",") {
            while !self.is_op(")") {
                self.maybe_star_pattern(out)?;
                if !self.eat_op(",") {
                    break;
                }
            }
        } else if star {
            return Err(Bad);
        }
        self.expect_op(")")
    }

    fn mapping_pattern(&mut self, out: &mut Vec<E>) -> Result<(), Bad> {
        self.expect_op("{")?;
        while !self.is_op("}") {
            if self.eat_op("**") {
                if self.name()? == "_" {
                    return Err(Bad);
                }
                self.eat_op(",");
                break;
            }
            let key = match self.peek() {
                Tok::Num { .. } | Tok::Op("-") => self.number_pattern()?,
                Tok::Str(_) => self.strings()?,
                Tok::Name(n) if matches!(n.as_str(), "None" | "True" | "False") => {
                    let c = match n.as_str() {
                        "None" => Const::None,
                        "True" => Const::True,
                        _ => Const::False,
                    };
                    self.bump();
                    self.push(Expr::Constant(c))?
                }
                Tok::Name(_) => match self.name_or_attr()? {
                    (e, true) => e,
                    (_, false) => return Err(Bad),
                },
                _ => return Err(Bad),
            };
            out.push(key);
            self.expect_op(":")?;
            self.pattern(out)?;
            if !self.eat_op(",") {
                break;
            }
        }
        self.expect_op("}")
    }

    /// A class pattern's arguments, the `(` consumed: positional patterns, then
    /// `name=pattern` ones.
    fn class_arguments(&mut self, out: &mut Vec<E>) -> Result<(), Bad> {
        let mut keyword = false;
        while !self.is_op(")") {
            if self.at_name() && matches!(self.peek_at(1), Tok::Op("=")) {
                self.name()?;
                self.bump();
                keyword = true;
            } else if keyword {
                return Err(Bad);
            }
            self.pattern(out)?;
            if !self.eat_op(",") {
                break;
            }
        }
        self.expect_op(")")
    }
}
