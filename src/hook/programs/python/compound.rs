//! Compound statements and blocks: `if`, `while`, `for`, `with`, `try`, `def`,
//! `class`, decorators, `async`, and `match` (its patterns are in
//! [`super::pattern`]).

use super::ast::{Case, Expr, Handler, Stmt, WithItem};
use super::parser::Parser;
use super::token::{Bad, Tok};

impl Parser<'_, '_> {
    /// The compound statement at the cursor, or `None` when the line is
    /// simple statements.
    pub(super) fn compound(&mut self) -> Result<Option<Stmt>, Bad> {
        let stmt = match self.word() {
            "if" => self.if_stmt()?,
            "while" => self.while_stmt()?,
            "for" => self.for_stmt()?,
            "with" => self.with_stmt()?,
            "try" => self.try_stmt()?,
            "def" => self.def(Vec::new())?,
            "class" => self.class(Vec::new())?,
            "async" => {
                self.bump();
                match self.word() {
                    "def" => self.def(Vec::new())?,
                    "for" => self.for_stmt()?,
                    "with" => self.with_stmt()?,
                    _ => return Err(Bad),
                }
            }
            "match" => return self.match_stmt(),
            _ if self.is_op("@") => self.decorated()?,
            _ => return Ok(None),
        };
        Ok(Some(stmt))
    }

    /// `NEWLINE INDENT statement+ DEDENT`, or simple statements on the line.
    pub(super) fn block(&mut self) -> Result<Vec<Stmt>, Bad> {
        let mut out = Vec::new();
        if !matches!(self.peek(), Tok::Newline) {
            self.simple_stmts(&mut out)?;
            return Ok(out);
        }
        self.bump();
        if !matches!(self.peek(), Tok::Indent) {
            return Err(Bad);
        }
        self.bump();
        loop {
            self.statement(&mut out)?;
            if matches!(self.peek(), Tok::Dedent) {
                self.bump();
                return Ok(out);
            }
        }
    }

    /// `: block`.
    fn suite(&mut self) -> Result<Vec<Stmt>, Bad> {
        self.expect_op(":")?;
        self.block()
    }

    fn else_block(&mut self) -> Result<Vec<Stmt>, Bad> {
        if self.eat_kw("else") {
            self.suite()
        } else {
            Ok(Vec::new())
        }
    }

    /// `if` or `elif`: each `elif` is the `if` in its predecessor's `else`.
    fn if_stmt(&mut self) -> Result<Stmt, Bad> {
        self.nested(|p| {
            p.bump();
            let test = p.named_expression()?;
            let body = p.suite()?;
            let orelse = if p.is_kw("elif") {
                vec![p.if_stmt()?]
            } else {
                p.else_block()?
            };
            Ok(Stmt::Cond { test, body, orelse })
        })
    }

    fn while_stmt(&mut self) -> Result<Stmt, Bad> {
        self.expect_kw("while")?;
        let test = self.named_expression()?;
        let body = self.suite()?;
        let orelse = self.else_block()?;
        Ok(Stmt::Cond { test, body, orelse })
    }

    fn for_stmt(&mut self) -> Result<Stmt, Bad> {
        self.expect_kw("for")?;
        let target = self.star_targets()?;
        self.expect_kw("in")?;
        let iter = self.star_expressions()?;
        let body = self.suite()?;
        let orelse = self.else_block()?;
        Ok(Stmt::For {
            target,
            iter,
            body,
            orelse,
        })
    }

    /// `with`: the parenthesized item list is tried first, as the PEG grammar
    /// orders it, so `with (a, b):` is two items and `with (a, b) as c:` one.
    fn with_stmt(&mut self) -> Result<Stmt, Bad> {
        self.expect_kw("with")?;
        let m = self.mark();
        let items = match self.parenthesized_items() {
            Ok(items) => items,
            Err(Bad) => {
                self.reset(m);
                let mut items = vec![self.with_item()?];
                while self.eat_op(",") {
                    items.push(self.with_item()?);
                }
                items
            }
        };
        let body = self.suite()?;
        Ok(Stmt::With { items, body })
    }

    fn parenthesized_items(&mut self) -> Result<Vec<WithItem>, Bad> {
        self.expect_op("(")?;
        let mut items = Vec::new();
        loop {
            items.push(self.with_item()?);
            if !self.eat_op(",") || self.is_op(")") {
                break;
            }
        }
        self.expect_op(")")?;
        if !self.is_op(":") {
            return Err(Bad);
        }
        Ok(items)
    }

    fn with_item(&mut self) -> Result<WithItem, Bad> {
        let expr = self.expression()?;
        if !self.eat_kw("as") {
            return Ok(WithItem { expr, vars: None });
        }
        let vars = self.star_target()?;
        if !matches!(self.peek(), Tok::Op("," | ")" | ":")) {
            return Err(Bad);
        }
        Ok(WithItem {
            expr,
            vars: Some(vars),
        })
    }

    fn try_stmt(&mut self) -> Result<Stmt, Bad> {
        self.expect_kw("try")?;
        let body = self.suite()?;
        let mut handlers = Vec::new();
        let mut starred = None;
        while self.eat_kw("except") {
            let star = self.eat_op("*");
            if starred.is_some_and(|s| s != star) {
                return Err(Bad);
            }
            starred = Some(star);
            let typ = if !star && self.is_op(":") {
                None
            } else {
                Some(self.exception_types()?)
            };
            handlers.push(Handler {
                typ,
                body: self.suite()?,
            });
        }
        let orelse = if handlers.is_empty() {
            Vec::new()
        } else {
            self.else_block()?
        };
        let finally = self.eat_kw("finally");
        let finalbody = if finally { self.suite()? } else { Vec::new() };
        if handlers.is_empty() && !finally {
            return Err(Bad);
        }
        Ok(Stmt::Try {
            body,
            handlers,
            orelse,
            finalbody,
        })
    }

    /// `E [as name]`, or PEP 758's unparenthesized `A, B` (no `as` then).
    fn exception_types(&mut self) -> Result<super::ast::E, Bad> {
        let first = self.expression()?;
        if !self.is_op(",") {
            if self.eat_kw("as") {
                self.name()?;
            }
            return Ok(first);
        }
        let mut elts = vec![first];
        while self.eat_op(",") {
            if self.is_op(":") {
                break;
            }
            elts.push(self.expression()?);
        }
        if self.is_kw("as") {
            return Err(Bad);
        }
        self.push(Expr::Tuple(elts))
    }

    fn decorated(&mut self) -> Result<Stmt, Bad> {
        let mut decorators = Vec::new();
        while self.eat_op("@") {
            decorators.push(self.named_expression()?);
            self.expect_newline()?;
        }
        match self.word() {
            "def" => self.def(decorators),
            "class" => self.class(decorators),
            "async" => {
                self.bump();
                if !self.is_kw("def") {
                    return Err(Bad);
                }
                self.def(decorators)
            }
            _ => Err(Bad),
        }
    }

    fn def(&mut self, decorators: Vec<super::ast::E>) -> Result<Stmt, Bad> {
        self.expect_kw("def")?;
        let name = self.name()?;
        let type_params = self.type_params()?;
        self.expect_op("(")?;
        let args = self.params(false)?;
        self.expect_op(")")?;
        let returns = if self.eat_op("->") {
            Some(self.expression()?)
        } else {
            None
        };
        let body = self.suite()?;
        Ok(Stmt::Def {
            name,
            args,
            body,
            decorators,
            returns,
            type_params,
        })
    }

    fn class(&mut self, decorators: Vec<super::ast::E>) -> Result<Stmt, Bad> {
        self.expect_kw("class")?;
        let name = self.name()?;
        let type_params = self.type_params()?;
        let (bases, keywords) = if self.eat_op("(") {
            self.call_args(false)?
        } else {
            Default::default()
        };
        let body = self.suite()?;
        Ok(Stmt::Class {
            name,
            bases,
            keywords,
            body,
            decorators,
            type_params,
        })
    }

    /// `match subject: NEWLINE INDENT case+ DEDENT`, where `match` is the soft
    /// keyword. `None`, the cursor untouched, unless the whole header parses;
    /// past it nothing else could start the line, so a later error is final.
    fn match_stmt(&mut self) -> Result<Option<Stmt>, Bad> {
        let m = self.mark();
        self.bump();
        let subject = match self.subject() {
            Ok(s) if self.is_op(":") && matches!(self.peek_at(1), Tok::Newline) => s,
            _ => {
                self.reset(m);
                return Ok(None);
            }
        };
        self.bump();
        self.bump();
        if !matches!(self.peek(), Tok::Indent) {
            return Err(Bad);
        }
        self.bump();
        let mut cases = Vec::new();
        while self.eat_kw("case") {
            let pattern = self.case_patterns()?;
            let guard = if self.eat_kw("if") {
                Some(self.named_expression()?)
            } else {
                None
            };
            cases.push(Case {
                pattern,
                guard,
                body: self.suite()?,
            });
        }
        if cases.is_empty() || !matches!(self.peek(), Tok::Dedent) {
            return Err(Bad);
        }
        self.bump();
        Ok(Some(Stmt::Match { subject, cases }))
    }

    fn subject(&mut self) -> Result<super::ast::E, Bad> {
        let star = self.is_op("*");
        let first = self.star_named_expression()?;
        if !self.is_op(",") {
            return if star { Err(Bad) } else { Ok(first) };
        }
        let mut elts = vec![first];
        while self.eat_op(",") {
            if self.is_op(":") {
                break;
            }
            elts.push(self.star_named_expression()?);
        }
        self.push(Expr::Tuple(elts))
    }
}
