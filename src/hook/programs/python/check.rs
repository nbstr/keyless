//! The walk's judgement of one node: `_check_node`, `_bare_reference`,
//! `_check_call`, `_check_function`, `_check_method`, `_check_open`,
//! `_check_os_open`, `_write` and `_arg`.

use std::collections::HashSet;
use std::ops::ControlFlow;

use super::ast::{Const, Ctx, E, Expr};
use super::program::{Ambiguous, Program};
use super::tables::{
    AMBIGUOUS_CALLS, AMBIGUOUS_PREFIXES, BOTH_TARGETS, CHDIR, DUNDERS_ALLOWED, JUDGED_MODULES,
    ONE_TARGET, OPENERS, OS_READ_FLAGS, OS_VALUES, PATH_TYPES, RECEIVER_WRITES, SAFE_CALLS,
    SAFE_METHODS, SAFE_PREFIXES, SECOND_TARGET, has, starts,
};
use super::value::call_args;
use super::walk::{Node, walk};

/// What `_arg` hands back: an argument, `_UNKNOWN` (one is there behind a `*`
/// or `**`, value unknown), or `None`.
#[derive(Clone, Copy)]
pub enum Arg {
    Expr(E),
    Unknown,
    Missing,
}

/// `_arg(node, index, keyword)`.
#[must_use]
pub fn arg(expr: &Expr, starred: impl Fn(E) -> bool, index: usize, keyword: &str) -> Arg {
    let Expr::Call { args, keywords, .. } = expr else {
        return Arg::Missing;
    };
    if let Some(kw) = keywords
        .iter()
        .find(|kw| kw.arg.as_deref() == Some(keyword))
    {
        return Arg::Expr(kw.value);
    }
    let star_before = args.iter().take(index + 1).any(|&a| starred(a));
    if let Some(&found) = args.get(index)
        && !star_before
    {
        return Arg::Expr(found);
    }
    if args.iter().any(|&a| starred(a)) || keywords.iter().any(|kw| kw.arg.is_none()) {
        return Arg::Unknown;
    }
    Arg::Missing
}

impl Program<'_> {
    fn arg(&self, call: E, index: usize, keyword: &str) -> Arg {
        arg(
            self.ast.expr(call),
            |a| matches!(self.ast.expr(a), Expr::Starred(_)),
            index,
            keyword,
        )
    }

    fn arg_value(&self, a: Arg) -> Option<String> {
        match a {
            Arg::Expr(e) => self.value(e, 0),
            Arg::Unknown | Arg::Missing => None,
        }
    }

    fn flag(flags: &[bool], e: E) -> bool {
        usize::try_from(e)
            .ok()
            .and_then(|i| flags.get(i))
            .copied()
            .unwrap_or(false)
    }

    /// `_check_node`.
    pub fn check_node(&mut self, e: E) -> Result<(), Ambiguous> {
        match self.ast.expr(e) {
            Expr::Attribute { attr, .. } => {
                if attr.starts_with("__") && !DUNDERS_ALLOWED.contains(&attr.as_str()) {
                    return Err(Ambiguous);
                }
                self.bare_reference(e, self.dotted(e).as_deref())
            }
            Expr::Name { id, ctx: Ctx::Load } => {
                self.bare_reference(e, self.aliases.get(id.as_str()).map(String::as_str))
            }
            Expr::Call { .. } => self.check_call(e),
            _ => Ok(()),
        }
    }

    /// `_bare_reference`: a judged module, or one of its functions, handed
    /// around as a value hides which function finally runs.
    fn bare_reference(&self, e: E, full: Option<&str>) -> Result<(), Ambiguous> {
        let Some(full) = full else {
            return Ok(());
        };
        if Self::flag(&self.chained, e) || Self::flag(&self.called, e) {
            return Ok(());
        }
        if OS_VALUES.contains(&full)
            || ["os.path.", "os.O_", "os.environ"]
                .iter()
                .any(|p| full.starts_with(p))
        {
            return Ok(());
        }
        let root = full.split('.').next().unwrap_or_default();
        if JUDGED_MODULES.contains(&root) && !PATH_TYPES.contains(&full) {
            return Err(Ambiguous);
        }
        Ok(())
    }

    /// `_check_call`.
    fn check_call(&mut self, call: E) -> Result<(), Ambiguous> {
        let Expr::Call { func, .. } = self.ast.expr(call) else {
            return Ok(());
        };
        let func = *func;
        let name = self.dotted(func);
        let name = name.as_deref();
        if has(AMBIGUOUS_CALLS, name) || starts(AMBIGUOUS_PREFIXES, name) {
            return Err(Ambiguous);
        }
        if matches!(self.ast.expr(func), Expr::Attribute { .. }) && !self.module_rooted(func) {
            if self.check_method(call, func) {
                return Ok(());
            }
        } else if self.check_function(call, name) {
            return Ok(());
        }
        if let Expr::Name { id, .. } = self.ast.expr(func)
            && self.local_functions.contains(id.as_str())
        {
            return Ok(());
        }
        if call_args(self.ast.expr(call))
            .iter()
            .any(|&a| self.naming(Some(a), 0))
        {
            self.hit = true;
        }
        Ok(())
    }

    /// `_check_function`: a module function or a builtin; true when settled.
    fn check_function(&mut self, call: E, name: Option<&str>) -> bool {
        if has(CHDIR, name) {
            self.moved = true;
        } else if has(OPENERS, name) {
            self.check_open(self.arg(call, 0, "file"), self.arg(call, 1, "mode"));
        } else if name == Some("os.open") {
            self.check_os_open(call);
        } else if has(ONE_TARGET, name) {
            self.write(self.arg(call, 0, "path"));
        } else if has(BOTH_TARGETS, name) {
            self.write(self.arg(call, 0, "src"));
            self.write(self.arg(call, 1, "dst"));
        } else if has(SECOND_TARGET, name) {
            self.write(self.arg(call, 1, "dst"));
        } else if has(PATH_TYPES, name) || has(SAFE_CALLS, name) || starts(SAFE_PREFIXES, name) {
        } else if starts(&["os.", "shutil."], name) && !call_args(self.ast.expr(call)).is_empty() {
            self.write(Arg::Missing);
        } else {
            return false;
        }
        true
    }

    /// `_check_method`: a call on a value rather than on a module; true when
    /// settled.
    fn check_method(&mut self, call: E, func: E) -> bool {
        let Expr::Attribute {
            value: receiver,
            attr,
        } = self.ast.expr(func)
        else {
            return false;
        };
        let (receiver, attr) = (*receiver, attr.as_str());
        let args = call_args(self.ast.expr(call));
        if RECEIVER_WRITES.contains(&attr) {
            self.write(Arg::Expr(receiver));
        } else if attr == "rename" {
            self.write(Arg::Expr(receiver));
            self.write(self.arg(call, 0, "target"));
        } else if let ("replace", [only]) = (attr, args.as_slice()) {
            // `Path.replace(target)`; `str.replace` takes two.
            self.write(Arg::Expr(receiver));
            self.write(Arg::Expr(*only));
        } else if attr == "replace" && !self.names_types {
            // `str.replace(old, new)` hands back a string and opens nothing. A
            // program that asks for a `type` may hold a class instead.
        } else if attr == "link_to" {
            self.write(self.arg(call, 0, "target"));
        } else if attr == "open" {
            self.check_open(Arg::Expr(receiver), self.arg(call, 0, "mode"));
        } else if self.naming(Some(receiver), 0) && !SAFE_METHODS.contains(&attr) {
            self.hit = true;
        } else {
            return SAFE_METHODS.contains(&attr);
        }
        true
    }

    /// `_check_open`: no mode reads; a constant mode without `w`, `a`, `x` or
    /// `+` reads; anything else writes the target.
    fn check_open(&mut self, target: Arg, mode: Arg) {
        if matches!(mode, Arg::Missing) {
            return;
        }
        if let Some(value) = self.arg_value(mode)
            && !value.chars().any(|c| "wax+".contains(c))
        {
            return;
        }
        self.write(target);
    }

    /// `_check_os_open`: flags `0`, or only read flags, read.
    fn check_os_open(&mut self, call: E) {
        let flags = self.arg(call, 1, "flags");
        if let Arg::Expr(f) = flags
            && let Expr::Constant(Const::Num { zero: true } | Const::False) = self.ast.expr(f)
        {
            return;
        }
        let mut seen: HashSet<&str> = HashSet::new();
        if let Arg::Expr(f) = flags {
            let ast = self.ast;
            let _: ControlFlow<()> = walk(ast, [Node::Expr(f)], |node| {
                if let Node::Expr(e) = node {
                    match ast.expr(e) {
                        Expr::Attribute { attr, .. } => {
                            seen.insert(attr);
                        }
                        Expr::Constant(_) => {
                            seen.insert("?");
                        }
                        _ => {}
                    }
                }
                ControlFlow::Continue(())
            });
        }
        if !seen.is_empty() && seen.iter().all(|s| OS_READ_FLAGS.contains(s)) {
            return;
        }
        self.write(self.arg(call, 0, "path"));
    }

    /// `_write`: a target that is not a constant may be anything, so it is the
    /// path.
    fn write(&mut self, target: Arg) {
        self.write_calls += 1;
        if matches!(target, Arg::Missing) {
            self.hit = true;
            return;
        }
        match self.arg_value(target) {
            Some(value) if !(self.names)(&value) => {}
            _ => self.hit = true,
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
#[path = "check_tests.rs"]
mod tests;
