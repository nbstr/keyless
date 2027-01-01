//! A recursive-descent parser for CPython 3.14's grammar (`Grammar/python.gram`).
//!
//! It accepts what `ast.parse` accepts and rejects what it rejects, for the
//! programs this module reads; anything it cannot read is [`Bad`], which
//! `writes` answers True. Errors `ast.parse` leaves to the compiler — `return`
//! outside a function, `nonlocal` at module level, `*a = 1`, a duplicate
//! parameter, `await` outside `async` — are accepted here too. The checks
//! `ast.parse` does run after parsing (the leading `from __future__` imports)
//! are in [`parse`].
//!
//! The grammar is split by what it builds: statements ([`super::stmt`],
//! [`super::compound`]), expressions ([`super::expr`], [`super::atom`],
//! [`super::fstring`]), parameters ([`super::params`]), targets
//! ([`super::targets`]) and `case` patterns ([`super::pattern`]). This file holds
//! the cursor they share.
//!
//! Recursion is bounded: every rule that can nest without a bracket (`not`,
//! unary minus, `**`, `lambda`, a conditional's `else`, `elif`, a pattern)
//! counts against [`MAX_DEPTH`], and nesting past it is `Bad`. CPython's own
//! bound on those is its parser stack, several thousand deep; past this one a
//! program reads as not parsing, which is the side `writes` fails to.

use super::ast::{Ast, E, Expr, Stmt};
use super::lexer::tokenize;
use super::token::{Bad, Tok, is_keyword};

pub(super) const MAX_DEPTH: usize = 300;

static END: Tok = Tok::End;

/// The module `text` parses to.
///
/// # Errors
///
/// `Bad` when `ast.parse(text)` raises, or when this port declines the text.
pub fn parse(text: &str) -> Result<Ast, Bad> {
    let toks = tokenize(text)?;
    let mut exprs = Vec::new();
    let mut body = Vec::new();
    {
        let mut p = Parser {
            toks: &toks,
            pos: 0,
            arena: &mut exprs,
            depth: 0,
        };
        while !matches!(p.peek(), Tok::End) {
            p.statement(&mut body)?;
        }
    }
    let ast = Ast { exprs, body };
    leading_futures(&ast)?;
    Ok(ast)
}

/// `future_parse`: the `from __future__` imports at the head of the module,
/// after an optional docstring, each name a feature Python knows.
fn leading_futures(ast: &Ast) -> Result<(), Bad> {
    const FEATURES: [&str; 10] = [
        "nested_scopes",
        "generators",
        "division",
        "absolute_import",
        "with_statement",
        "print_function",
        "unicode_literals",
        "barry_as_FLUFL",
        "generator_stop",
        "annotations",
    ];
    let docstring = match ast.body.first() {
        Some(Stmt::Simple(v)) => {
            v.len() == 1
                && v.first().is_some_and(|&e| {
                    matches!(ast.expr(e), Expr::Constant(super::ast::Const::Str(_)))
                })
        }
        _ => false,
    };
    for stmt in ast.body.iter().skip(usize::from(docstring)) {
        let Stmt::ImportFrom {
            module: Some(module),
            names,
            level: 0,
        } = stmt
        else {
            return Ok(());
        };
        if module != "__future__" {
            return Ok(());
        }
        if names.iter().any(|a| !FEATURES.contains(&a.name.as_str())) {
            return Err(Bad);
        }
    }
    Ok(())
}

pub(super) struct Parser<'t, 'a> {
    pub(super) toks: &'t [Tok],
    pub(super) pos: usize,
    pub(super) arena: &'a mut Vec<Expr>,
    pub(super) depth: usize,
}

/// Where a backtracking rule restarts from.
#[derive(Clone, Copy)]
pub(super) struct Mark {
    pos: usize,
    arena: usize,
    depth: usize,
}

impl<'t> Parser<'t, '_> {
    pub(super) fn peek(&self) -> &'t Tok {
        self.peek_at(0)
    }

    pub(super) fn peek_at(&self, k: usize) -> &'t Tok {
        let toks: &'t [Tok] = self.toks;
        toks.get(self.pos + k).unwrap_or(&END)
    }

    pub(super) fn bump(&mut self) {
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
    }

    /// The name at the cursor, keyword or not, or `""`.
    pub(super) fn word(&self) -> &'t str {
        match self.peek() {
            Tok::Name(n) => n.as_str(),
            _ => "",
        }
    }

    pub(super) fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    pub(super) fn eat_op(&mut self, op: &str) -> bool {
        let hit = self.is_op(op);
        if hit {
            self.bump();
        }
        hit
    }

    pub(super) fn expect_op(&mut self, op: &str) -> Result<(), Bad> {
        if self.eat_op(op) { Ok(()) } else { Err(Bad) }
    }

    /// A keyword, or a soft keyword where the grammar asks for one.
    pub(super) fn is_kw(&self, kw: &str) -> bool {
        self.word() == kw
    }

    pub(super) fn eat_kw(&mut self, kw: &str) -> bool {
        let hit = self.is_kw(kw);
        if hit {
            self.bump();
        }
        hit
    }

    pub(super) fn expect_kw(&mut self, kw: &str) -> Result<(), Bad> {
        if self.eat_kw(kw) { Ok(()) } else { Err(Bad) }
    }

    pub(super) fn expect_newline(&mut self) -> Result<(), Bad> {
        if !matches!(self.peek(), Tok::Newline) {
            return Err(Bad);
        }
        self.bump();
        Ok(())
    }

    /// A NAME: an identifier that is not a hard keyword.
    pub(super) fn name(&mut self) -> Result<String, Bad> {
        match self.peek() {
            Tok::Name(n) if !is_keyword(n) => {
                self.bump();
                Ok(n.clone())
            }
            _ => Err(Bad),
        }
    }

    pub(super) fn at_name(&self) -> bool {
        matches!(self.peek(), Tok::Name(n) if !is_keyword(n))
    }

    pub(super) fn push(&mut self, expr: Expr) -> Result<E, Bad> {
        let id = E::try_from(self.arena.len()).map_err(|_| Bad)?;
        self.arena.push(expr);
        Ok(id)
    }

    pub(super) fn get(&self, e: E) -> &Expr {
        static MISSING: Expr = Expr::Other(Vec::new());
        usize::try_from(e)
            .ok()
            .and_then(|i| self.arena.get(i))
            .unwrap_or(&MISSING)
    }

    pub(super) fn get_mut(&mut self, e: E) -> Option<&mut Expr> {
        usize::try_from(e).ok().and_then(|i| self.arena.get_mut(i))
    }

    pub(super) fn mark(&self) -> Mark {
        Mark {
            pos: self.pos,
            arena: self.arena.len(),
            depth: self.depth,
        }
    }

    /// Back to `m`, dropping every node built since, so no orphan reaches the
    /// walk.
    pub(super) fn reset(&mut self, m: Mark) {
        self.pos = m.pos;
        self.arena.truncate(m.arena);
        self.depth = m.depth;
    }

    /// Run `rule` one level deeper, refusing past [`MAX_DEPTH`].
    pub(super) fn nested<T>(
        &mut self,
        rule: impl FnOnce(&mut Self) -> Result<T, Bad>,
    ) -> Result<T, Bad> {
        if self.depth >= MAX_DEPTH {
            return Err(Bad);
        }
        self.depth += 1;
        let out = rule(self);
        self.depth -= 1;
        out
    }

    /// Could the token at the cursor begin an expression (a starred one, when
    /// `star`)?
    pub(super) fn starts_expression(&self, star: bool) -> bool {
        match self.peek() {
            Tok::Name(n) => {
                !is_keyword(n)
                    || matches!(
                        n.as_str(),
                        "True" | "False" | "None" | "lambda" | "not" | "await"
                    )
            }
            Tok::Num { .. } | Tok::Str(_) => true,
            Tok::Op(o) => {
                matches!(*o, "(" | "[" | "{" | "-" | "+" | "~" | "...") || (star && *o == "*")
            }
            _ => false,
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "parser_tests.rs"]
mod tests;
