//! One recorded call, run through the Rust grammar, answered in the corpus's
//! JSON shape: Python's units and Python's spelling of "none".
//!
//! Each arm reads the call's arguments the way `grammar_trace.encode` wrote
//! them, converts any offset among them from code points to bytes against the
//! string it indexes, calls the Rust function, and converts any offset or view
//! in its answer back. An argument Python gave a default is given the same
//! default here.

use std::collections::{BTreeMap, HashSet};

use keyless::hook::shell::{self, Binding, Heredoc, Lists, Names, Reading};
use serde_json::{Value, json};

use super::units::{byte_of, char_of, py_view};

/// The default lists a call names as `{"default": <name>}`.
pub struct Defaults {
    pub interpreters: HashSet<String>,
    pub pattern_tools: HashSet<String>,
    pub pattern_subcommands: HashSet<String>,
}

type Answer = Result<Value, String>;

struct Args<'a> {
    text: &'a str,
    rest: &'a [Value],
    defaults: &'a Defaults,
}

impl<'a> Args<'a> {
    fn get(&self, i: usize) -> Option<&'a Value> {
        self.rest.get(i)
    }
    fn str(&self, i: usize) -> Result<&'a str, String> {
        self.get(i)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("argument {i} is not a string"))
    }
    fn int_or(&self, i: usize, default: i64) -> Result<i64, String> {
        match self.get(i) {
            None => Ok(default),
            Some(v) => v
                .as_i64()
                .ok_or_else(|| format!("argument {i} is not an int")),
        }
    }
    fn bool_or(&self, i: usize, default: bool) -> Result<bool, String> {
        match self.get(i) {
            None => Ok(default),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| format!("argument {i} is not a bool")),
        }
    }
    fn strings(&self, i: usize) -> Result<Vec<&'a str>, String> {
        self.get(i)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("argument {i} is not a list"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| "a list entry is not a string".to_owned())
            })
            .collect()
    }
    fn names(&self, i: usize) -> Result<HashSet<String>, String> {
        let v = self
            .get(i)
            .ok_or_else(|| format!("argument {i} is missing"))?;
        if v.get("default").and_then(Value::as_str) == Some("interpreters") {
            return Ok(self.defaults.interpreters.clone());
        }
        set_of(v.get("set")).ok_or_else(|| format!("argument {i} is not a set"))
    }
    fn usize_at(&self, i: usize, default: usize) -> Result<usize, String> {
        usize::try_from(self.int_or(i, i64::try_from(default).unwrap_or(0))?)
            .map_err(|_| format!("argument {i} is negative"))
    }
    /// A code-point offset into `of`, as a byte offset; `None` for `-1`.
    fn offset(&self, i: usize, of: &str) -> Result<Option<usize>, String> {
        let k = self.int_or(i, -1)?;
        Ok(if k < 0 { None } else { byte_of(of, k) })
    }
}

fn set_of(v: Option<&Value>) -> Option<HashSet<String>> {
    v?.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}

fn docs_of(v: &Value, of: Option<&str>) -> Result<Vec<Heredoc>, String> {
    let list = v.as_array().ok_or("docs is not a list")?;
    list.iter()
        .map(|d| {
            let h = d.get("heredoc").ok_or("a doc is not a heredoc")?;
            let s = |k: &str| h.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
            let spans = h
                .get("spans")
                .and_then(Value::as_array)
                .ok_or("spans is not a list")?
                .iter()
                .map(|p| {
                    let a = p.get(0).and_then(Value::as_i64).unwrap_or(0);
                    let b = p.get(1).and_then(Value::as_i64).unwrap_or(0);
                    // The spans index the command the docs were found in. A
                    // call that does not say which command (`fed_bodies`) reads
                    // no span, so they pass through unconverted.
                    match of {
                        Some(cmd) => (byte_of(cmd, a).unwrap_or(0), byte_of(cmd, b).unwrap_or(0)),
                        None => (a as usize, b as usize),
                    }
                })
                .collect();
            Ok(Heredoc {
                tag: s("tag"),
                quoted: h.get("quoted").and_then(Value::as_bool).unwrap_or(false),
                opener: s("opener"),
                body: s("body"),
                spans,
                start: None,
                nested: false,
            })
        })
        .collect()
}

fn offset_out(of: &str, b: Option<usize>) -> Answer {
    match b {
        None => Ok(json!(-1)),
        Some(b) => char_of(of, b)
            .map(Value::from)
            .ok_or_else(|| format!("byte {b} is inside a character")),
    }
}

fn spans_out(of: &str, spans: &[(usize, usize)]) -> Answer {
    spans
        .iter()
        .map(|&(a, b)| Ok(json!([offset_out(of, Some(a))?, offset_out(of, Some(b))?])))
        .collect::<Result<Vec<_>, String>>()
        .map(Value::from)
}

fn view_out(raw: &str, view: &str) -> Answer {
    py_view(raw, view)
        .map(Value::from)
        .ok_or_else(|| format!("{view:?} is not a blanking of {raw:?}"))
}

fn head_out(of: &str, head: Option<&shell::Head>) -> Answer {
    match head {
        None => Ok(json!(["", -1])),
        Some(h) => Ok(json!([h.name, offset_out(of, Some(h.end))?])),
    }
}

/// A head walk's reading, in `grammar_trace.encode`'s shape.
fn reading_out(of: &str, r: &Reading) -> Answer {
    let (name, start, end) = match &r.head {
        None => (String::new(), json!(-1), json!(-1)),
        Some(w) => (
            w.name.clone(),
            offset_out(of, Some(w.start))?,
            offset_out(of, Some(w.end))?,
        ),
    };
    Ok(json!({"reading": {
        "name": name, "start": start, "end": end,
        "last_wrapper": head_out(of, r.last_wrapper.as_ref())?,
        "wrapped_at": offset_out(of, r.wrapped_at)?,
    }}))
}

fn heredocs_out(cmd: &str, docs: &[Heredoc]) -> Answer {
    docs.iter()
        .map(|d| {
            Ok(json!({"heredoc": {
                "tag": d.tag, "quoted": d.quoted, "opener": d.opener, "body": d.body,
                "spans": spans_out(cmd, &d.spans)?,
            }}))
        })
        .collect::<Result<Vec<_>, String>>()
        .map(Value::from)
}

fn bindings_of(text: &str, v: &Value) -> Result<BTreeMap<String, Binding>, String> {
    v.get("dict")
        .and_then(Value::as_array)
        .ok_or("bindings is not a dict")?
        .iter()
        .map(|kv| {
            let name = kv
                .get(0)
                .and_then(Value::as_str)
                .ok_or("a key is not a string")?;
            let pair = kv.get(1).ok_or("a binding has no value")?;
            let value = pair
                .get(0)
                .and_then(Value::as_str)
                .ok_or("a value is not a string")?;
            let end = pair
                .get(1)
                .and_then(Value::as_i64)
                .ok_or("an end is not an int")?;
            Ok((
                name.to_owned(),
                Binding {
                    value: value.to_owned(),
                    end: byte_of(text, end).ok_or("an end is negative")?,
                },
            ))
        })
        .collect()
}

/// Run `fn_name` on `text` and `rest`, in Python's shape.
pub fn call(fn_name: &str, text: Option<&str>, rest: &[Value], defaults: &Defaults) -> Answer {
    let Some(text) = text else {
        // Only `fed_bodies` takes something other than a string first.
        if fn_name != "fed_bodies" {
            return Err(format!("{fn_name} recorded without a text"));
        }
        let a = Args {
            text: "",
            rest,
            defaults,
        };
        let docs = docs_of(a.get(0).ok_or("no docs")?, None)?;
        return Ok(json!(shell::fed_bodies(&docs, &a.names(1)?)));
    };
    let a = Args {
        text,
        rest,
        defaults,
    };
    let t = a.text;
    let interps = || a.names(0);
    Ok(match fn_name {
        "strip_quoted" => view_out(t, &shell::strip_quoted(t))?,
        "heredocs" => heredocs_out(t, &shell::heredocs(t))?,
        "strip_heredocs" => view_out(t, &shell::strip_heredocs(t))?,
        "stripped" => view_out(t, &shell::stripped(t))?,
        "separator_positions" => Value::from(
            shell::separator_positions(t)
                .into_iter()
                .map(|b| offset_out(t, Some(b)))
                .collect::<Result<Vec<_>, String>>()?,
        ),
        "statement_spans" => spans_out(t, &shell::statement_spans(t))?,
        "statements" => json!(shell::statements(t)),
        "words" => spans_out(t, &shell::words(t))?,
        "unquote" => json!(shell::unquote(t)),
        "tokens" => json!(shell::tokens(t)),
        "assignment_split" => match shell::assignment_split(t, a.bool_or(0, false)?) {
            None => Value::Null,
            Some((name, value)) => json!([name, value]),
        },
        "is_wrapper" => json!(shell::is_wrapper(t)),
        "walk_head" => {
            let w = shell::walk_head(t);
            let mut head = head_out(t, w.head.as_ref())?;
            if let Some(list) = head.as_array_mut() {
                list.push(head_out(t, w.last_wrapper.as_ref())?);
            }
            head
        }
        "head_of" => json!(shell::head_of(t)),
        "head_or_wrapper" => head_out(t, shell::head_or_wrapper(t).as_ref())?,
        "candidate_operands" => json!(shell::candidate_operands(t)),
        "file_operands" => json!(shell::file_operands(t, a.str(0)?, &a.names(1)?)),
        "file_operands_spanned" => Value::from(
            shell::file_operands_spanned(t, a.str(0)?, &a.names(1)?)
                .into_iter()
                .map(|(c, b)| Ok(json!([c, offset_out(t, Some(b))?])))
                .collect::<Result<Vec<_>, String>>()?,
        ),
        "flatten_substitutions" => view_out(t, &shell::flatten_substitutions(t))?,
        "substitution_payloads" => json!(shell::substitution_payloads(t, a.usize_at(0, 2)?)),
        "arithmetic_end" => {
            let i = a
                .offset(0, t)?
                .ok_or("arithmetic_end at a negative offset")?;
            match shell::arithmetic_end(t, i) {
                0 => json!(0),
                b => offset_out(t, Some(b))?,
            }
        }
        "substitution_spans" => Value::from(
            shell::substitution_spans(t)
                .into_iter()
                .map(|(x, y, bq)| {
                    Ok(json!([
                        offset_out(t, Some(x))?,
                        offset_out(t, Some(y))?,
                        bq
                    ]))
                })
                .collect::<Result<Vec<_>, String>>()?,
        ),
        "interpreter_payloads" => {
            json!(shell::interpreter_payloads(
                t,
                &interps()?,
                a.usize_at(1, 2)?
            ))
        }
        "first_positional" => json!(shell::first_positional(t)),
        "positional_span" => match shell::positional_span(t, a.usize_at(0, 0)?) {
            None => json!(["", -1]),
            Some((word, b)) => json!([word, offset_out(t, Some(b))?]),
        },
        "delegated_head" => json!(shell::delegated_head(t)),
        "delegated_heads" => json!(shell::delegated_heads(t)),
        "head_readings" => Value::from(
            shell::head_readings(t)
                .iter()
                .map(|r| reading_out(t, r))
                .collect::<Result<Vec<_>, String>>()?,
        ),
        "option_values" => {
            let offsets = shell::option_values(t)
                .into_iter()
                .map(|b| offset_out(t, Some(b)))
                .collect::<Result<Vec<_>, String>>()?;
            json!({ "set": offsets })
        }
        "wrapper_command_strings" => json!(shell::wrapper_command_strings(t)),
        "rest_after_head" => json!(shell::rest_after_head(t)),
        "expand_local_assignments" => json!(shell::expand_local_assignments(
            t,
            a.usize_at(0, shell::EXPAND_LIMIT)?
        )),
        "expansion" => match shell::expansion(t) {
            None => Value::Null,
            Some(text) => json!(text),
        },
        "runs_local_shell_code" => json!(shell::runs_local_shell_code(t, &a.strings(0)?)),
        "shell_globs" => json!(shell::shell_globs(t)),
        "keeps_glob" => json!(shell::keeps_glob(t, &a.strings(0)?)),
        "local_shell_payloads" => json!(shell::local_shell_payloads(t, a.usize_at(0, 2)?)),
        "is_foreign" => json!(shell::is_foreign(t)),
        "runs_inline_code" => json!(shell::runs_inline_code(t, &a.strings(0)?)),
        "executed_view" => match a.get(0) {
            None | Some(Value::Null) => view_out(t, &shell::executed_view(t))?,
            Some(docs) => view_out(t, &shell::executed_view_with(t, &docs_of(docs, Some(t))?))?,
        },
        "command_texts" => json!(shell::command_texts(t, &interps()?)),
        "literal_bindings" => {
            let pairs = shell::literal_bindings(t)
                .into_iter()
                .map(|(name, b)| Ok(json!([name, [b.value, offset_out(t, Some(b.end))?]])))
                .collect::<Result<Vec<_>, String>>()?;
            json!({ "dict": pairs })
        }
        "only_reads_elsewhere" => {
            let name = a.str(0)?;
            let at = a.offset(1, t)?.ok_or("a negative name offset")?;
            json!(shell::only_reads_elsewhere(t, name, at))
        }
        "resolve" => {
            let bindings = bindings_of(t, a.get(0).ok_or("no bindings")?)?;
            let before = a.offset(1, t)?.ok_or("a negative offset")?;
            json!(shell::resolve(t, &bindings, before))
        }
        "pattern_token_start" => {
            let lists_v = a.get(1).ok_or("no lists")?;
            let owned;
            let (interpreters, tools, subs): (&dyn Names, &dyn Names, &dyn Names) =
                if lists_v.get("default").is_some() {
                    (
                        &a.defaults.interpreters,
                        &a.defaults.pattern_tools,
                        &a.defaults.pattern_subcommands,
                    )
                } else {
                    let cfg = lists_v.get("cfg").ok_or("lists is not a cfg")?;
                    let list = |k: &str| -> Result<HashSet<String>, String> {
                        set_of(cfg.get(k)).ok_or_else(|| format!("cfg.{k} is not a list"))
                    };
                    owned = (
                        list("interpreters")?,
                        list("pattern_tools")?,
                        list("pattern_subcommands")?,
                    );
                    (&owned.0, &owned.1, &owned.2)
                };
            let lists = Lists {
                interpreters,
                pattern_tools: tools,
                pattern_subcommands: subs,
            };
            offset_out(t, shell::pattern_token_start(t, a.str(0)?, lists))?
        }
        "received" => match shell::received(t) {
            None => Value::Null,
            Some(r) => json!(r),
        },
        "is_unmistakable_regex" => {
            json!(shell::is_unmistakable_regex(t, a.offset(0, t)?))
        }
        other => return Err(format!("no Rust port for {other}")),
    })
}
