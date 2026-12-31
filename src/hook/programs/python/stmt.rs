//! Simple statements: expression statements and every assignment form,
//! `return`, `raise`, `del`, `assert`, `global`/`nonlocal`, `pass`, `break`,
//! `continue`, both import forms and `type X = …`, joined by `;` into a line.

/// `from m import *`: every public name of the module.
const STAR: &str = "*";

use super::ast::{Alias, Ctx, Expr, Stmt};
use super::parser::Parser;
use super::token::{Bad, Tok};

const AUGMENTED: [&str; 13] = [
    "+=", "-=", "*=", "/=", "//=", "%=", "@=", "&=", "|=", "^=", ">>=", "<<=", "**=",
];

impl Parser<'_, '_> {
    /// One statement, compound or a line of simple ones, appended to `out`.
    pub(super) fn statement(&mut self, out: &mut Vec<Stmt>) -> Result<(), Bad> {
        if let Some(stmt) = self.compound()? {
            out.push(stmt);
            return Ok(());
        }
        self.simple_stmts(out)
    }

    /// `simple_stmt (';' simple_stmt)* [';'] NEWLINE`.
    pub(super) fn simple_stmts(&mut self, out: &mut Vec<Stmt>) -> Result<(), Bad> {
        loop {
            out.push(self.simple_stmt()?);
            if !self.eat_op(";") || matches!(self.peek(), Tok::Newline) {
                break;
            }
        }
        self.expect_newline()
    }

    fn simple_stmt(&mut self) -> Result<Stmt, Bad> {
        match self.word() {
            "pass" | "break" | "continue" => {
                self.bump();
                Ok(Stmt::Simple(Vec::new()))
            }
            "return" => {
                self.bump();
                let value = if self.starts_expression(true) {
                    vec![self.star_expressions()?]
                } else {
                    Vec::new()
                };
                Ok(Stmt::Simple(value))
            }
            "raise" => {
                self.bump();
                let mut exprs = Vec::new();
                if self.starts_expression(false) {
                    exprs.push(self.expression()?);
                    if self.eat_kw("from") {
                        exprs.push(self.expression()?);
                    }
                }
                Ok(Stmt::Simple(exprs))
            }
            "global" | "nonlocal" => {
                self.bump();
                loop {
                    self.name()?;
                    if !self.eat_op(",") {
                        return Ok(Stmt::Simple(Vec::new()));
                    }
                }
            }
            "del" => {
                self.bump();
                let targets = self.del_targets()?;
                if !self.is_op(";") && !matches!(self.peek(), Tok::Newline) {
                    return Err(Bad);
                }
                Ok(Stmt::Simple(targets))
            }
            "assert" => {
                self.bump();
                let mut exprs = vec![self.expression()?];
                if self.eat_op(",") {
                    exprs.push(self.expression()?);
                }
                Ok(Stmt::Simple(exprs))
            }
            "import" => self.import_name(),
            "from" => self.import_from(),
            "type" => match self.type_alias() {
                Some(stmt) => Ok(stmt),
                None => self.expression_statement(),
            },
            _ => self.expression_statement(),
        }
    }

    /// The right-hand side of any assignment: `yield_expr | star_expressions`.
    fn rhs(&mut self) -> Result<super::ast::E, Bad> {
        if self.is_kw("yield") {
            self.yield_expr()
        } else {
            self.star_expressions()
        }
    }

    /// An expression statement, or the assignment it turns out to start.
    fn expression_statement(&mut self) -> Result<Stmt, Bad> {
        let first = self.rhs()?;
        if self.eat_op(":") {
            self.single_target(first)?;
            let annotation = self.expression()?;
            let value = if self.eat_op("=") {
                Some(self.rhs()?)
            } else {
                None
            };
            return Ok(Stmt::AnnAssign {
                target: first,
                annotation,
                value,
            });
        }
        if let Tok::Op(op) = self.peek()
            && AUGMENTED.contains(op)
        {
            self.bump();
            self.single_target(first)?;
            let value = self.rhs()?;
            return Ok(Stmt::AugAssign {
                target: first,
                value,
            });
        }
        if !self.is_op("=") {
            return Ok(Stmt::Simple(vec![first]));
        }
        let mut targets = vec![first];
        let value = loop {
            self.bump();
            let e = self.rhs()?;
            if !self.is_op("=") {
                break e;
            }
            targets.push(e);
        };
        for &t in &targets {
            self.store(t)?;
        }
        Ok(Stmt::Assign { targets, value })
    }

    fn dotted_name(&mut self) -> Result<String, Bad> {
        let mut name = self.name()?;
        while self.eat_op(".") {
            name.push('.');
            name.push_str(&self.name()?);
        }
        Ok(name)
    }

    fn alias(&mut self, dotted: bool) -> Result<Alias, Bad> {
        let name = if dotted {
            self.dotted_name()?
        } else {
            self.name()?
        };
        let asname = if self.eat_kw("as") {
            Some(self.name()?)
        } else {
            None
        };
        Ok(Alias { name, asname })
    }

    fn import_name(&mut self) -> Result<Stmt, Bad> {
        self.expect_kw("import")?;
        let mut names = vec![self.alias(true)?];
        while self.eat_op(",") {
            names.push(self.alias(true)?);
        }
        Ok(Stmt::Import(names))
    }

    /// `from [.…]module import names`. `from __future__ import barry_as_FLUFL`
    /// swaps `!=` for `<>` in everything after it, a grammar this port does
    /// not carry, so the program reads as not parsing.
    fn import_from(&mut self) -> Result<Stmt, Bad> {
        self.expect_kw("from")?;
        let mut level = 0;
        loop {
            if self.eat_op(".") {
                level += 1;
            } else if self.eat_op("...") {
                level += 3;
            } else {
                break;
            }
        }
        let module = if self.is_kw("import") {
            None
        } else {
            Some(self.dotted_name()?)
        };
        if level == 0 && module.is_none() {
            return Err(Bad);
        }
        self.expect_kw("import")?;
        let mut names = Vec::new();
        if self.eat_op("*") {
            names.push(Alias {
                asname: None,
                name: String::from(STAR),
            });
        } else if self.eat_op("(") {
            loop {
                names.push(self.alias(false)?);
                if !self.eat_op(",") || self.is_op(")") {
                    break;
                }
            }
            self.expect_op(")")?;
        } else {
            names.push(self.alias(false)?);
            while self.eat_op(",") {
                names.push(self.alias(false)?);
            }
        }
        if level == 0
            && module.as_deref() == Some("__future__")
            && names.iter().any(|a| a.name == "barry_as_FLUFL")
        {
            return Err(Bad);
        }
        Ok(Stmt::ImportFrom {
            module,
            names,
            level,
        })
    }

    /// `type NAME [type_params] = expression`, where `type` is the soft
    /// keyword; `None`, the cursor untouched, where it is a name.
    fn type_alias(&mut self) -> Option<Stmt> {
        if !matches!(self.peek_at(1), Tok::Name(_))
            || !matches!(self.peek_at(2), Tok::Op("=" | "["))
        {
            return None;
        }
        let m = self.mark();
        let parsed = (|| {
            self.bump();
            let id = self.name()?;
            let name = self.push(Expr::Name {
                id,
                ctx: Ctx::Store,
            })?;
            let type_params = self.type_params()?;
            self.expect_op("=")?;
            let value = self.expression()?;
            Ok::<_, Bad>(Stmt::TypeAlias {
                name,
                type_params,
                value,
            })
        })();
        if parsed.is_err() {
            self.reset(m);
        }
        parsed.ok()
    }
}
