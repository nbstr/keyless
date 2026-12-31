//! Expressions from `star_expressions` down to `power`: tuples, starred items,
//! the walrus, `lambda`, conditionals, `or`/`and`/`not`, comparisons, the
//! binary operators, unary operators, `**`, `await` and `yield`.

use super::ast::{Ctx, E, Expr, Op};
use super::parser::Parser;
use super::token::{Bad, Tok};

/// A binary operator's precedence (higher binds tighter) and its node.
fn binary_op(tok: &Tok) -> Option<(u8, Op)> {
    let Tok::Op(op) = tok else {
        return None;
    };
    Some(match *op {
        "|" => (1, Op::Other),
        "^" => (2, Op::Other),
        "&" => (3, Op::Other),
        "<<" | ">>" => (4, Op::Other),
        "+" => (5, Op::Add),
        "-" => (5, Op::Other),
        "/" => (6, Op::Div),
        "*" | "//" | "%" | "@" => (6, Op::Other),
        _ => return None,
    })
}

impl Parser<'_, '_> {
    /// `star_expressions`: one item, or a tuple of them.
    pub(super) fn star_expressions(&mut self) -> Result<E, Bad> {
        let first = self.star_expression()?;
        if !self.is_op(",") {
            return Ok(first);
        }
        let mut elts = vec![first];
        while self.eat_op(",") {
            if !self.starts_expression(true) {
                break;
            }
            elts.push(self.star_expression()?);
        }
        self.push(Expr::Tuple(elts))
    }

    /// `star_expression`: `*bitwise_or` or an expression.
    pub(super) fn star_expression(&mut self) -> Result<E, Bad> {
        if self.eat_op("*") {
            let value = self.bitwise_or()?;
            return self.push(Expr::Starred(value));
        }
        self.expression()
    }

    /// `star_named_expression`: `*bitwise_or` or a named expression.
    pub(super) fn star_named_expression(&mut self) -> Result<E, Bad> {
        if self.eat_op("*") {
            let value = self.bitwise_or()?;
            return self.push(Expr::Starred(value));
        }
        self.named_expression()
    }

    /// Is the cursor on `NAME :=`?
    pub(super) fn walrus_ahead(&self) -> bool {
        self.at_name() && matches!(self.peek_at(1), Tok::Op(":="))
    }

    /// `named_expression`: `NAME := expression`, or an expression.
    pub(super) fn named_expression(&mut self) -> Result<E, Bad> {
        if self.walrus_ahead() {
            let id = self.name()?;
            self.bump();
            let target = self.push(Expr::Name {
                id,
                ctx: Ctx::Store,
            })?;
            let value = self.expression()?;
            return self.push(Expr::NamedExpr { target, value });
        }
        // A `:=` after anything but a NAME is left unconsumed, and no caller
        // accepts it next, so `a.b := 1` fails wherever it stands.
        self.expression()
    }

    /// `expression`: a conditional, a disjunction, or a lambda.
    pub(super) fn expression(&mut self) -> Result<E, Bad> {
        self.nested(|p| {
            if p.is_kw("lambda") {
                return p.lambda();
            }
            let body = p.disjunction()?;
            if !p.eat_kw("if") {
                return Ok(body);
            }
            let test = p.disjunction()?;
            p.expect_kw("else")?;
            let orelse = p.expression()?;
            p.push(Expr::IfExp { test, body, orelse })
        })
    }

    pub(super) fn disjunction(&mut self) -> Result<E, Bad> {
        let first = self.conjunction()?;
        if !self.is_kw("or") {
            return Ok(first);
        }
        let mut values = vec![first];
        while self.eat_kw("or") {
            values.push(self.conjunction()?);
        }
        self.push(Expr::BoolOp(values))
    }

    fn conjunction(&mut self) -> Result<E, Bad> {
        let first = self.inversion()?;
        if !self.is_kw("and") {
            return Ok(first);
        }
        let mut values = vec![first];
        while self.eat_kw("and") {
            values.push(self.inversion()?);
        }
        self.push(Expr::BoolOp(values))
    }

    fn inversion(&mut self) -> Result<E, Bad> {
        if self.eat_kw("not") {
            let operand = self.nested(Self::inversion)?;
            return self.push(Expr::Other(vec![operand]));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Result<E, Bad> {
        let left = self.bitwise_or()?;
        let mut children = vec![left];
        while self.comparison_operator() {
            children.push(self.bitwise_or()?);
        }
        if children.len() == 1 {
            return Ok(left);
        }
        self.push(Expr::Other(children))
    }

    /// Consume one comparison operator, `not in` and `is not` included.
    fn comparison_operator(&mut self) -> bool {
        match self.peek() {
            Tok::Op("==" | "!=" | "<" | "<=" | ">" | ">=") => self.bump(),
            Tok::Name(n) if n == "in" => self.bump(),
            Tok::Name(n) if n == "not" && matches!(self.peek_at(1), Tok::Name(m) if m == "in") => {
                self.bump();
                self.bump();
            }
            Tok::Name(n) if n == "is" => {
                self.bump();
                self.eat_kw("not");
            }
            _ => return false,
        }
        true
    }

    /// `bitwise_or` and every binary level under it, by precedence climbing.
    pub(super) fn bitwise_or(&mut self) -> Result<E, Bad> {
        self.binary(1)
    }

    fn binary(&mut self, min: u8) -> Result<E, Bad> {
        let mut left = self.factor()?;
        while let Some((prec, op)) = binary_op(self.peek()) {
            if prec < min {
                break;
            }
            self.bump();
            let right = self.binary(prec + 1)?;
            left = self.push(Expr::BinOp { left, op, right })?;
        }
        Ok(left)
    }

    fn factor(&mut self) -> Result<E, Bad> {
        if matches!(self.peek(), Tok::Op("+" | "-" | "~")) {
            self.bump();
            let operand = self.nested(Self::factor)?;
            return self.push(Expr::Other(vec![operand]));
        }
        let base = self.await_primary()?;
        if !self.eat_op("**") {
            return Ok(base);
        }
        let right = self.nested(Self::factor)?;
        self.push(Expr::BinOp {
            left: base,
            op: Op::Other,
            right,
        })
    }

    fn await_primary(&mut self) -> Result<E, Bad> {
        if self.eat_kw("await") {
            let value = self.primary()?;
            return self.push(Expr::Other(vec![value]));
        }
        self.primary()
    }

    /// `yield_expr`: `yield from expression`, or `yield [star_expressions]`.
    pub(super) fn yield_expr(&mut self) -> Result<E, Bad> {
        self.expect_kw("yield")?;
        let value = if self.eat_kw("from") {
            vec![self.expression()?]
        } else if self.starts_expression(true) {
            vec![self.star_expressions()?]
        } else {
            Vec::new()
        };
        self.push(Expr::Other(value))
    }
}
