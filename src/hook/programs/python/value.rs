//! What an expression is: `_dotted`, `_module_rooted`, `_value`,
//! `_call_value` and `_naming`.
//!
//! `value` is the constant string an expression evaluates to, followed through
//! names bound exactly once, joins, `pathlib` and `os.path` calls, to depth 8.
//! `naming` asks whether an expression's value could be the path or a
//! directory above it, to depth 12, where a value it cannot compute is judged by
//! where it comes from: a tainted name, `sys.argv`, the environment, a
//! transparent call over any of those.

use super::ast::{E, Expr};
use super::program::Program;
use super::tables::{
    CWD_CALLS, EXTERNAL_CALLS, EXTERNAL_NAMES, HOME_CALLS, SAME_VALUE_METHODS, TRANSPARENT_METHODS,
    has, joining_call, transparent_call,
};
use crate::hook::pyos::dirname;

/// `_join`: a value starting with `/` replaces what is before it.
#[must_use]
pub fn join(left: &str, right: &str) -> String {
    if right.starts_with('/') {
        return right.to_owned();
    }
    format!("{}/{right}", left.trim_end_matches('/'))
}

/// `_args`: positional arguments, then keyword values (`**kw` included).
#[must_use]
pub fn call_args(expr: &Expr) -> Vec<E> {
    match expr {
        Expr::Call { args, keywords, .. } => args
            .iter()
            .copied()
            .chain(keywords.iter().map(|k| k.value))
            .collect(),
        _ => Vec::new(),
    }
}

impl Program<'_> {
    /// `_dotted`: `a.b.c` with the root name read through `aliases`.
    pub fn dotted(&self, e: E) -> Option<String> {
        let mut parts = Vec::new();
        let mut node = e;
        loop {
            match self.ast.expr(node) {
                Expr::Attribute { value, attr } => {
                    parts.push(attr.as_str());
                    node = *value;
                }
                Expr::Name { id, .. } => {
                    parts.push(
                        self.aliases
                            .get(id.as_str())
                            .map_or(id.as_str(), String::as_str),
                    );
                    break;
                }
                _ => return None,
            }
        }
        parts.reverse();
        Some(parts.join("."))
    }

    /// `_module_rooted`: an attribute chain on an imported name.
    pub fn module_rooted(&self, e: E) -> bool {
        let mut node = e;
        loop {
            match self.ast.expr(node) {
                Expr::Attribute { value, .. } => node = *value,
                Expr::Name { id, .. } => return self.aliases.contains_key(id.as_str()),
                _ => return false,
            }
        }
    }

    /// `_value`: the constant string this expression evaluates to.
    pub fn value(&self, e: E, depth: u32) -> Option<String> {
        if depth > 8 {
            return None;
        }
        match self.ast.expr(e) {
            Expr::Constant(super::ast::Const::Str(s)) => Some(s.clone()),
            Expr::JoinedStr(parts) => {
                let mut out = String::new();
                for &part in parts {
                    let part = match self.ast.expr(part) {
                        Expr::FormattedValue {
                            value,
                            conversion,
                            spec,
                        } => {
                            if spec.is_some() || !matches!(conversion, -1 | 115) {
                                return None;
                            }
                            *value
                        }
                        _ => part,
                    };
                    out.push_str(&self.value(part, depth + 1)?);
                }
                Some(out)
            }
            Expr::BinOp { left, op, right } if *op != super::ast::Op::Other => {
                let left = self.value(*left, depth + 1)?;
                let right = self.value(*right, depth + 1)?;
                Some(if *op == super::ast::Op::Add {
                    left + &right
                } else {
                    join(&left, &right)
                })
            }
            Expr::Name { id, .. } => match self.binding(id)? {
                [only] => self.value(*only, depth + 1),
                _ => None,
            },
            Expr::Call { .. } => self.call_value(e, depth),
            _ => None,
        }
    }

    /// `_call_value`.
    fn call_value(&self, e: E, depth: u32) -> Option<String> {
        let Expr::Call {
            func,
            args,
            keywords,
        } = self.ast.expr(e)
        else {
            return None;
        };
        let name = self.dotted(*func);
        let name = name.as_deref();
        if has(HOME_CALLS, name) {
            return Some("~".to_owned());
        }
        if has(CWD_CALLS, name) {
            return Some(".".to_owned());
        }
        if !keywords.is_empty() {
            return None;
        }
        if joining_call(name) {
            let values: Option<Vec<String>> =
                args.iter().map(|&a| self.value(a, depth + 1)).collect();
            let values = values?;
            let (first, rest) = values.split_first()?;
            return Some(rest.iter().fold(first.clone(), |out, v| join(&out, v)));
        }
        if name == Some("os.path.dirname")
            && let [only] = args.as_slice()
        {
            return self.value(*only, depth + 1).map(|v| dirname(&v));
        }
        if let Expr::Attribute {
            value: receiver,
            attr,
        } = self.ast.expr(*func)
            && !self.module_rooted(*func)
        {
            if SAME_VALUE_METHODS.contains(&attr.as_str()) && args.is_empty() {
                return self.value(*receiver, depth + 1);
            }
            if attr == "joinpath" && !args.is_empty() {
                let mut out = self.value(*receiver, depth + 1);
                for &arg in args {
                    let value = self.value(arg, depth + 1);
                    out = Some(join(&out?, &value?));
                }
                return out;
            }
        }
        None
    }

    /// `_naming`: could this expression's value be the path, or a directory
    /// above it?
    pub fn naming(&self, e: Option<E>, depth: u32) -> bool {
        let Some(e) = e else {
            return false;
        };
        if depth > 12 {
            return false;
        }
        if let Some(value) = self.value(e, 0) {
            return (self.names)(&value);
        }
        let expr = self.ast.expr(e);
        match expr {
            Expr::Name { id, .. } => self.tainted.contains(id.as_str()),
            Expr::Attribute { value, attr } => {
                has(EXTERNAL_NAMES, self.dotted(e).as_deref())
                    || ((attr == "parent" || attr == "parents")
                        && self.naming(Some(*value), depth + 1))
            }
            Expr::JoinedStr(children)
            | Expr::BoolOp(children)
            | Expr::List(children)
            | Expr::Tuple(children)
            | Expr::Set(children) => children.iter().any(|&c| self.naming(Some(c), depth + 1)),
            Expr::BinOp { left, right, .. }
            | Expr::Subscript {
                value: left,
                slice: right,
            } => self.naming(Some(*left), depth + 1) || self.naming(Some(*right), depth + 1),
            Expr::IfExp { test, body, orelse } => [test, body, orelse]
                .iter()
                .any(|&&c| self.naming(Some(c), depth + 1)),
            Expr::Starred(value) => self.naming(Some(*value), depth + 1),
            Expr::FormattedValue { value, spec, .. } => std::iter::once(value)
                .chain(spec)
                .any(|&c| self.naming(Some(c), depth + 1)),
            Expr::Call { func, .. } => {
                let name = self.dotted(*func);
                if has(EXTERNAL_CALLS, name.as_deref()) {
                    return true;
                }
                let args = call_args(expr);
                if transparent_call(name.as_deref()) {
                    return args.iter().any(|&a| self.naming(Some(a), depth + 1));
                }
                if let Expr::Attribute {
                    value: receiver,
                    attr,
                } = self.ast.expr(*func)
                    && TRANSPARENT_METHODS.contains(&attr.as_str())
                    && !self.module_rooted(*func)
                {
                    return self.naming(Some(*receiver), depth + 1)
                        || args.iter().any(|&a| self.naming(Some(a), depth + 1));
                }
                false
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
#[path = "value_tests.rs"]
mod tests;
