//! `_Program`: what the program binds, then the walk that judges every call.
//!
//! `_collect` reads imports, local definitions, parameters and every simple
//! binding in one `ast.walk`; `_taint` spreads "may be the path" through
//! bindings for eight rounds; `writes` walks again and stops at the first hit.
//! What an expression evaluates to is [`super::value`], how a call is judged is
//! [`super::check`].

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use super::ast::{Arguments, Ast, E, Expr, Stmt};
use super::tables::AMBIGUOUS_MODULES;
use super::walk::{Node, module, walk};

/// `_Ambiguous`: the program decides at run time what it writes.
pub struct Ambiguous;

pub struct Program<'a> {
    pub ast: &'a Ast,
    pub names: &'a dyn Fn(&str) -> bool,
    /// Local name to the dotted name it stands for.
    pub aliases: HashMap<&'a str, String>,
    pub local_functions: HashSet<&'a str>,
    /// Each bound name's value expressions, names in first-bound order.
    pub bindings: Vec<(&'a str, Vec<E>)>,
    binding_index: HashMap<&'a str, usize>,
    pub tainted: HashSet<&'a str>,
    /// `id(node.value)` of every `Attribute`, and `id(node.func)` of every
    /// `Call`, as flags over the arena.
    pub chained: Vec<bool>,
    pub called: Vec<bool>,
    pub write_calls: usize,
    pub moved: bool,
    pub hit: bool,
    pub names_types: bool,
    /// Local names an ambiguous module is bound to, and every name the program
    /// reads or binds: the module counts once the program touches it.
    held: HashSet<&'a str>,
    used: HashSet<&'a str>,
}

impl<'a> Program<'a> {
    #[must_use]
    pub fn new(ast: &'a Ast, names: &'a dyn Fn(&str) -> bool) -> Self {
        let n = ast.exprs.len();
        Program {
            ast,
            names,
            aliases: HashMap::new(),
            local_functions: HashSet::new(),
            bindings: Vec::new(),
            binding_index: HashMap::new(),
            tainted: HashSet::new(),
            chained: vec![false; n],
            called: vec![false; n],
            write_calls: 0,
            moved: false,
            hit: false,
            names_types: false,
            held: HashSet::new(),
            used: HashSet::new(),
        }
    }

    /// `_Program.writes`.
    ///
    /// # Errors
    ///
    /// [`Ambiguous`] where Python raises `_Ambiguous`.
    pub fn writes(&mut self) -> Result<bool, Ambiguous> {
        self.collect()?;
        self.taint();
        let ast = self.ast;
        let flow = walk(ast, module(ast), |node| {
            if let Node::Expr(e) = node {
                if let Err(a) = self.check_node(e) {
                    return ControlFlow::Break(Err(a));
                }
                if self.hit {
                    return ControlFlow::Break(Ok(()));
                }
            }
            ControlFlow::Continue(())
        });
        match flow {
            ControlFlow::Break(Err(a)) => Err(a),
            ControlFlow::Break(Ok(())) => Ok(true),
            ControlFlow::Continue(()) => Ok(self.moved && self.write_calls > 0),
        }
    }

    pub fn binding(&self, name: &str) -> Option<&[E]> {
        self.binding_index
            .get(name)
            .and_then(|&i| self.bindings.get(i))
            .map(|(_, v)| v.as_slice())
    }

    fn bind(&mut self, name: &'a str, value: E) {
        if let Some(values) = self
            .binding_index
            .get(name)
            .and_then(|&i| self.bindings.get_mut(i))
        {
            values.1.push(value);
            return;
        }
        self.binding_index.insert(name, self.bindings.len());
        self.bindings.push((name, vec![value]));
    }

    fn mark(flags: &mut [bool], e: E) {
        if let Some(flag) = usize::try_from(e).ok().and_then(|i| flags.get_mut(i)) {
            *flag = true;
        }
    }

    pub(super) fn collect(&mut self) -> Result<(), Ambiguous> {
        let ast = self.ast;
        let flow = walk(ast, module(ast), |node| match self.collect_node(node) {
            Ok(()) => ControlFlow::Continue(()),
            Err(a) => ControlFlow::Break(a),
        });
        match flow {
            ControlFlow::Break(a) => Err(a),
            ControlFlow::Continue(()) if self.held.iter().any(|n| self.used.contains(n)) => {
                Err(Ambiguous)
            }
            ControlFlow::Continue(()) => Ok(()),
        }
    }

    fn collect_node(&mut self, node: Node<'a>) -> Result<(), Ambiguous> {
        let ast = self.ast;
        match node {
            Node::Stmt(Stmt::Import(names)) => {
                for alias in names {
                    let first = alias.name.split('.').next().unwrap_or_default();
                    let local = alias.asname.as_deref().unwrap_or(first);
                    if ambiguous_module(&alias.name) {
                        self.held.insert(local);
                    }
                    let full = if alias.asname.is_some() {
                        alias.name.clone()
                    } else {
                        local.to_owned()
                    };
                    self.aliases.insert(local, full);
                }
            }
            Node::Stmt(Stmt::ImportFrom { module, names, .. }) => {
                let module = module.as_deref().unwrap_or_default();
                for alias in names {
                    if alias.name == "*" {
                        return Err(Ambiguous);
                    }
                    let full = format!("{module}.{}", alias.name);
                    let local = alias.asname.as_deref().unwrap_or(&alias.name);
                    if ambiguous_module(module) || ambiguous_module(&full) {
                        self.held.insert(local);
                    }
                    self.aliases.insert(local, full);
                }
            }
            Node::Stmt(Stmt::Def { name, args, .. }) => {
                self.local_functions.insert(name.as_str());
                self.taint_parameters(args);
            }
            Node::Stmt(Stmt::Class { name, .. }) => {
                self.local_functions.insert(name.as_str());
            }
            Node::Expr(e) => match ast.expr(e) {
                Expr::Attribute { value, .. } => Self::mark(&mut self.chained, *value),
                Expr::Call { func, .. } => Self::mark(&mut self.called, *func),
                Expr::Name { id, .. } => {
                    self.used.insert(id.as_str());
                    if id == "type" {
                        self.names_types = true;
                    }
                }
                Expr::Lambda { args, .. } => self.taint_parameters(args),
                _ => {}
            },
            _ => {}
        }
        for (target, value) in bindings_of(ast, node) {
            self.bind(target, value);
        }
        Ok(())
    }

    /// A parameter may be handed the path by any caller.
    fn taint_parameters(&mut self, args: &'a Arguments) {
        let all = args
            .posonly
            .iter()
            .chain(&args.args)
            .chain(&args.kwonly)
            .chain(&args.vararg)
            .chain(&args.kwarg);
        self.tainted.extend(all.map(|a| a.name.as_str()));
    }

    pub(super) fn taint(&mut self) {
        for _round in 0..8 {
            let mut changed = false;
            for i in 0..self.bindings.len() {
                let Some((target, values)) = self.bindings.get(i) else {
                    continue;
                };
                let target = *target;
                if !self.tainted.contains(target) && values.iter().any(|&v| self.naming(Some(v), 0))
                {
                    self.tainted.insert(target);
                    changed = true;
                }
            }
            if !changed {
                return;
            }
        }
    }
}

/// `_ambiguous_module`.
#[must_use]
pub fn ambiguous_module(name: &str) -> bool {
    AMBIGUOUS_MODULES.iter().any(|m| {
        name.strip_prefix(m)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

/// `_bindings_of`: (name, value expression) for each simple binding a node
/// makes.
fn bindings_of<'a>(ast: &'a Ast, node: Node<'a>) -> Vec<(&'a str, E)> {
    let mut out = Vec::new();
    let mut add = |target: E, value: E| {
        let mut names = Vec::new();
        target_names(ast, target, &mut names);
        out.extend(names.into_iter().map(|n| (n, value)));
    };
    match node {
        Node::Stmt(Stmt::Assign { targets, value }) => targets.iter().for_each(|&t| add(t, *value)),
        Node::Stmt(
            Stmt::AnnAssign {
                target,
                value: Some(value),
                ..
            }
            | Stmt::AugAssign { target, value },
        ) => {
            add(*target, *value);
        }
        Node::Stmt(Stmt::For { target, iter, .. }) => add(*target, *iter),
        Node::Comp(c) => add(c.target, c.iter),
        Node::With(w) => {
            if let Some(vars) = w.vars {
                add(vars, w.expr);
            }
        }
        Node::Expr(e) => {
            if let Expr::NamedExpr { target, value } = ast.expr(e) {
                add(*target, *value);
            }
        }
        _ => {}
    }
    out
}

/// `_target_names`.
fn target_names<'a>(ast: &'a Ast, target: E, out: &mut Vec<&'a str>) {
    match ast.expr(target) {
        Expr::Name { id, .. } => out.push(id),
        Expr::Tuple(elts) | Expr::List(elts) => {
            elts.iter().for_each(|&e| target_names(ast, e, out))
        }
        Expr::Starred(value) => target_names(ast, *value, out),
        _ => {}
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "program_tests.rs"]
mod tests;
