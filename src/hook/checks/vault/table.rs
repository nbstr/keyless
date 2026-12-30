//! The two user-overridable tables, `vault_verbs` and `vendor_runners`, read
//! row by row and compiled only for a binary the call actually runs.
//!
//! Each row's patterns are Python regular expressions, lookahead included, and
//! a person's `hooks.json` can replace or extend them, so they compile with
//! `fancy-regex` (ADR 0006). A row whose pattern does not compile is skipped,
//! and that row alone: a config error never takes out the rows that parsed.
//! `keyless doctor` is what names such a row; the hook says nothing on a tool
//! call about a file the session cannot change.
//!
//! A pattern is compiled the first time a statement's head equals its row's
//! binary, never before. Every hook call is a fresh process and the tables are
//! forty rows long, so building them whole would be paid on every Bash call;
//! a call whose heads name no vault binary compiles nothing.
//!
//! A row is read with the Python engine's failure modes kept, because they
//! decide whether the check answers at all. A row that is not a list, or is too
//! short, is skipped. A pattern that is not a string, and a list or an object
//! where the binary goes, made Python's table build raise, which failed the
//! whole check with an `error` row on every call that built the table; that is
//! [`Raised`] here.

use std::cell::OnceCell;

use fancy_regex::Regex;
use serde_json::Value;

use crate::hook::pyos::Raised;

/// Python's truth value of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// A list or an object cannot key a Python dict.
fn unhashable(v: &Value) -> bool {
    matches!(v, Value::Array(_) | Value::Object(_))
}

fn compiles(pattern: &str) -> bool {
    Regex::new(pattern).is_ok()
}

/// One row whose binary is a string, and so can equal a head.
pub struct Row<'a> {
    pub binary: &'a str,
    /// The pattern as written, which a decision row names.
    pub pattern: &'a str,
    /// The flag condition, when the row has a non-empty one.
    flag: Option<&'a str>,
    /// `vault_verbs`' alternative, as written: any JSON value.
    pub alternative: Option<&'a Value>,
    compiled: OnceCell<Option<(Regex, Option<Regex>)>>,
}

impl Row<'_> {
    /// The row's patterns, compiled once; `None` when either does not compile.
    fn compiled(&self) -> Option<&(Regex, Option<Regex>)> {
        self.compiled
            .get_or_init(|| {
                let rx = Regex::new(self.pattern).ok()?;
                let frx = match self.flag {
                    Some(flag) => Some(Regex::new(flag).ok()?),
                    None => None,
                };
                Some((rx, frx))
            })
            .as_ref()
    }

    /// True when the row's pattern finds a match in `path` and its flag
    /// condition, if any, in `rest`. A row that does not compile matches
    /// nothing.
    ///
    /// # Errors
    ///
    /// A match that exceeded `fancy-regex`'s backtracking limit has no
    /// answer, so the check fails as a whole rather than guess one.
    pub fn matches(&self, path: &str, rest: Option<&str>) -> Result<bool, Raised> {
        let Some((rx, frx)) = self.compiled() else {
            return Ok(false);
        };
        if !search(rx, path)? {
            return Ok(false);
        }
        match (frx, rest) {
            (Some(frx), Some(rest)) => search(frx, rest),
            _ => Ok(true),
        }
    }
}

fn search(rx: &Regex, text: &str) -> Result<bool, Raised> {
    rx.is_match(text)
        .map_err(|_| Raised("fancy_regex: a table pattern exceeded its backtracking limit"))
}

/// A table: its string-keyed rows, in the config's order.
pub struct Table<'a> {
    rows: Vec<Row<'a>>,
}

impl<'a> Table<'a> {
    /// The rows for `head`, in order.
    pub fn rows_for<'t>(&'t self, head: &'t str) -> impl Iterator<Item = &'t Row<'a>> + 't {
        self.rows.iter().filter(move |r| r.binary == head)
    }

    /// `vault_cli._build_vault_table`: rows of at least three, `[binary,
    /// pattern, alternative, flag?]`.
    ///
    /// # Errors
    ///
    /// Where Python's build raised: a pattern that is not a string; a truthy
    /// flag that is not a string, once the pattern compiled; a list or object
    /// binary, once both compiled.
    pub fn vault(list: &'a [Value]) -> Result<Self, Raised> {
        let mut rows = Vec::new();
        for row in list {
            let Value::Array(cells) = row else { continue };
            let (Some(binary), Some(pattern), Some(alternative)) =
                (cells.first(), cells.get(1), cells.get(2))
            else {
                continue;
            };
            let Value::String(pattern) = pattern else {
                return Err(Raised(
                    "TypeError: first argument must be string or compiled pattern",
                ));
            };
            let flag = cells.get(3).filter(|f| truthy(f));
            let flag = match flag {
                None => None,
                Some(Value::String(flag)) => Some(flag.as_str()),
                Some(_) if compiles(pattern) => {
                    return Err(Raised(
                        "TypeError: first argument must be string or compiled pattern",
                    ));
                }
                Some(_) => continue,
            };
            if unhashable(binary) {
                if compiles(pattern) && flag.is_none_or(compiles) {
                    return Err(Raised("TypeError: unhashable type"));
                }
                continue;
            }
            if let Value::String(binary) = binary {
                rows.push(Row {
                    binary,
                    pattern,
                    flag,
                    alternative: Some(alternative),
                    compiled: OnceCell::new(),
                });
            }
        }
        Ok(Table { rows })
    }

    /// `vendor_runner._build_runner_table`: rows of at least two, `[binary,
    /// pattern]`.
    ///
    /// # Errors
    ///
    /// Where Python's build raised: a pattern that is not a string; a list or
    /// object binary, once the pattern compiled.
    pub fn runners(list: &'a [Value]) -> Result<Self, Raised> {
        let mut rows = Vec::new();
        for row in list {
            let Value::Array(cells) = row else { continue };
            let (Some(binary), Some(pattern)) = (cells.first(), cells.get(1)) else {
                continue;
            };
            let Value::String(pattern) = pattern else {
                return Err(Raised(
                    "TypeError: first argument must be string or compiled pattern",
                ));
            };
            if unhashable(binary) {
                if compiles(pattern) {
                    return Err(Raised("TypeError: unhashable type"));
                }
                continue;
            }
            if let Value::String(binary) = binary {
                rows.push(Row {
                    binary,
                    pattern,
                    flag: None,
                    alternative: None,
                    compiled: OnceCell::new(),
                });
            }
        }
        Ok(Table { rows })
    }

    /// `runner_hit`: the pattern of the first row for `head` whose pattern
    /// finds `path`. The pattern may be empty, which the callers read as no
    /// hit, as Python's truth test on it does.
    ///
    /// # Errors
    ///
    /// Where [`Row::matches`] does.
    pub fn hit(&self, head: &str, path: &str) -> Result<Option<&'a str>, Raised> {
        for row in self.rows_for(head) {
            if row.matches(path, None)? {
                return Ok(Some(row.pattern));
            }
        }
        Ok(None)
    }
}
