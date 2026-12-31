//! `ast.walk`: every node, breadth first, children in `_fields` order.
//!
//! The order matters to `_collect`, whose `aliases` keep the last import of a
//! name and whose `bindings` dict keeps first-seen order, which `_taint`'s
//! eight bounded rounds then follow. Breadth-first order depends on each node's
//! depth, so every intermediate node Python has (`arguments`, `arg`, `keyword`,
//! `comprehension`, `withitem`, `excepthandler`, `match_case`, type params) is a
//! [`Node`] here too. Leaves that bind and contain nothing (`alias`, `ctx`,
//! operators, pattern nodes) are left out: a leaf changes no other node's place.

use std::collections::VecDeque;
use std::ops::ControlFlow;

use super::ast::{
    Arg, Arguments, Ast, Case, Comprehension, E, Expr, Handler, Keyword, Stmt, TypeParam, WithItem,
};

#[derive(Clone, Copy)]
pub enum Node<'a> {
    Stmt(&'a Stmt),
    Expr(E),
    Comp(&'a Comprehension),
    With(&'a WithItem),
    Keyword(&'a Keyword),
    Args(&'a Arguments),
    Arg(&'a Arg),
    Handler(&'a Handler),
    Case(&'a Case),
    TypeParam(&'a TypeParam),
}

/// Visit every node under `roots`, breadth first, until `visit` breaks.
pub fn walk<'a, B>(
    ast: &'a Ast,
    roots: impl IntoIterator<Item = Node<'a>>,
    mut visit: impl FnMut(Node<'a>) -> ControlFlow<B>,
) -> ControlFlow<B> {
    let mut queue: VecDeque<Node<'a>> = roots.into_iter().collect();
    while let Some(node) = queue.pop_front() {
        children(ast, node, &mut queue);
        visit(node)?;
    }
    ControlFlow::Continue(())
}

/// The module's own nodes: its statements are the roots.
pub fn module(ast: &Ast) -> impl Iterator<Item = Node<'_>> {
    ast.body.iter().map(Node::Stmt)
}

fn exprs<'a>(out: &mut VecDeque<Node<'a>>, es: impl IntoIterator<Item = &'a E>) {
    out.extend(es.into_iter().map(|&e| Node::Expr(e)));
}

fn stmts<'a>(out: &mut VecDeque<Node<'a>>, body: &'a [Stmt]) {
    out.extend(body.iter().map(Node::Stmt));
}

fn children<'a>(ast: &'a Ast, node: Node<'a>, out: &mut VecDeque<Node<'a>>) {
    match node {
        Node::Stmt(stmt) => stmt_children(stmt, out),
        Node::Expr(e) => expr_children(ast.expr(e), out),
        Node::Comp(c) => {
            exprs(out, [&c.target, &c.iter]);
            exprs(out, &c.ifs);
        }
        Node::With(w) => exprs(out, std::iter::once(&w.expr).chain(&w.vars)),
        Node::Keyword(k) => exprs(out, [&k.value]),
        Node::Args(a) => {
            out.extend(
                a.posonly
                    .iter()
                    .chain(&a.args)
                    .chain(&a.vararg)
                    .chain(&a.kwonly)
                    .map(Node::Arg),
            );
            exprs(out, a.kw_defaults.iter().flatten());
            out.extend(a.kwarg.iter().map(Node::Arg));
            exprs(out, &a.defaults);
        }
        Node::Arg(a) => exprs(out, &a.annotation),
        Node::Handler(h) => {
            exprs(out, &h.typ);
            stmts(out, &h.body);
        }
        Node::Case(c) => {
            exprs(out, c.pattern.iter().chain(&c.guard));
            stmts(out, &c.body);
        }
        Node::TypeParam(t) => exprs(out, &t.exprs),
    }
}

fn stmt_children<'a>(stmt: &'a Stmt, out: &mut VecDeque<Node<'a>>) {
    match stmt {
        Stmt::Def {
            args,
            body,
            decorators,
            returns,
            type_params,
            ..
        } => {
            out.push_back(Node::Args(args));
            stmts(out, body);
            exprs(out, decorators.iter().chain(returns));
            out.extend(type_params.iter().map(Node::TypeParam));
        }
        Stmt::Class {
            bases,
            keywords,
            body,
            decorators,
            type_params,
            ..
        } => {
            exprs(out, bases);
            out.extend(keywords.iter().map(Node::Keyword));
            stmts(out, body);
            exprs(out, decorators);
            out.extend(type_params.iter().map(Node::TypeParam));
        }
        Stmt::Assign { targets, value } => exprs(out, targets.iter().chain([value])),
        Stmt::AugAssign { target, value } => exprs(out, [target, value]),
        Stmt::AnnAssign {
            target,
            annotation,
            value,
        } => exprs(out, [target, annotation].into_iter().chain(value)),
        Stmt::For {
            target,
            iter,
            body,
            orelse,
        } => {
            exprs(out, [target, iter]);
            stmts(out, body);
            stmts(out, orelse);
        }
        Stmt::Cond { test, body, orelse } => {
            exprs(out, [test]);
            stmts(out, body);
            stmts(out, orelse);
        }
        Stmt::With { items, body } => {
            out.extend(items.iter().map(Node::With));
            stmts(out, body);
        }
        Stmt::Match { subject, cases } => {
            exprs(out, [subject]);
            out.extend(cases.iter().map(Node::Case));
        }
        Stmt::Try {
            body,
            handlers,
            orelse,
            finalbody,
        } => {
            stmts(out, body);
            out.extend(handlers.iter().map(Node::Handler));
            stmts(out, orelse);
            stmts(out, finalbody);
        }
        Stmt::Import(_) | Stmt::ImportFrom { .. } => {}
        Stmt::TypeAlias {
            name,
            type_params,
            value,
        } => {
            exprs(out, [name]);
            out.extend(type_params.iter().map(Node::TypeParam));
            exprs(out, [value]);
        }
        Stmt::Simple(es) => exprs(out, es),
    }
}

fn expr_children<'a>(expr: &'a Expr, out: &mut VecDeque<Node<'a>>) {
    match expr {
        Expr::BoolOp(es)
        | Expr::List(es)
        | Expr::Tuple(es)
        | Expr::Set(es)
        | Expr::JoinedStr(es)
        | Expr::Other(es) => {
            exprs(out, es);
        }
        Expr::NamedExpr { target, value } => exprs(out, [target, value]),
        Expr::BinOp { left, right, .. } => exprs(out, [left, right]),
        Expr::Lambda { args, body } => {
            out.push_back(Node::Args(args));
            exprs(out, [body]);
        }
        Expr::IfExp { test, body, orelse } => exprs(out, [test, body, orelse]),
        Expr::Comp { elts, generators } => {
            exprs(out, elts);
            out.extend(generators.iter().map(Node::Comp));
        }
        Expr::Call {
            func,
            args,
            keywords,
        } => {
            exprs(out, std::iter::once(func).chain(args));
            out.extend(keywords.iter().map(Node::Keyword));
        }
        Expr::FormattedValue { value, spec, .. } => exprs(out, std::iter::once(value).chain(spec)),
        Expr::Attribute { value, .. } | Expr::Starred(value) => exprs(out, [value]),
        Expr::Subscript { value, slice } => exprs(out, [value, slice]),
        Expr::Constant(_) | Expr::Name { .. } => {}
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "walk_tests.rs"]
mod tests;
