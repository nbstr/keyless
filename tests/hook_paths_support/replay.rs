//! One recorded or generated call, answered by the Rust port, in the JSON
//! shape `tests/hook_paths/pyside.py` writes Python's answer in.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;

use keyless::hook::pyos::{Host, Raised};
use keyless::hook::secretpaths::{self, Origin, Protection};
use keyless::hook::served::{self, Served};
use keyless::hook::{scriptpaths, targets};
use keyless::paths::Resolution;
use serde_json::{Value, json};

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn opt(v: Option<String>) -> Value {
    v.map_or(Value::Null, Value::String)
}

fn origin(name: &str) -> Origin {
    match name {
        "home" => Origin::Home,
        "cwd" => Origin::Cwd,
        "symlink" => Origin::Symlink,
        "glob" => Origin::Glob,
        "glob-symlink" => Origin::GlobSymlink,
        _ => Origin::Literal,
    }
}

fn protection_json(p: Option<Protection>) -> Value {
    p.map_or(Value::Null, |p| {
        json!([p.pattern, p.path, p.origin.as_str(), p.via])
    })
}

fn list(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

fn served_of(v: &Value) -> Served {
    Served {
        names: list(&v["names"]).iter().map(|n| s(n).to_owned()).collect(),
        complete: v["complete"].as_bool().unwrap_or(false),
    }
}

fn served_json(s: &Served) -> Value {
    json!({"names": s.names.iter().collect::<Vec<_>>(), "complete": s.complete})
}

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn wrap(r: Result<Value, Raised>) -> Value {
    match r {
        Ok(v) => json!({ "result": v }),
        Err(Raised(what)) => json!({ "raised": what.split(':').next().unwrap_or(what) }),
    }
}

/// The Rust port's answer to one call, or `None` for a function this harness
/// does not know.
pub fn answer(name: &str, args: &[Value], host: &Host) -> Option<Value> {
    let a = |i: usize| args.get(i).cloned().unwrap_or(Value::Null);
    let globs = |i: usize| a(i).as_bool().unwrap_or(true);
    Some(match name {
        "secretpaths.expansions_spanned" => wrap(
            secretpaths::expansions_spanned(s(&a(0)), s(&a(1)), globs(2), host).map(|forms| {
                Value::Array(
                    forms
                        .into_iter()
                        .map(|f| json!([f.path, f.origin.as_str(), f.via]))
                        .collect(),
                )
            }),
        ),
        "secretpaths.expansions" => {
            wrap(secretpaths::expansions(s(&a(0)), s(&a(1)), globs(2), host).map(|p| json!(p)))
        }
        "secretpaths.resolve" => wrap(secretpaths::resolve(s(&a(0)), s(&a(1)), host).map(opt)),
        "secretpaths.is_allowed" => {
            wrap(secretpaths::is_allowed(s(&a(0)), s(&a(1)), &list(&a(2)), globs(3), host).map(opt))
        }
        "secretpaths.is_protected" => wrap(
            secretpaths::is_protected(
                s(&a(0)),
                s(&a(1)),
                &list(&a(2)),
                &list(&a(3)),
                globs(4),
                host,
            )
            .map(protection_json),
        ),
        "secretpaths.match_sentence" => {
            let p = a(0);
            let protection = Protection {
                pattern: s(&p[0]).to_owned(),
                path: s(&p[1]).to_owned(),
                origin: origin(s(&p[2])),
                via: p[3].as_str().map(str::to_owned),
            };
            wrap(Ok(json!(secretpaths::match_sentence(
                &protection,
                s(&a(1))
            ))))
        }
        "secretpaths.names_in" => {
            let (names, note) = secretpaths::names_in(s(&a(0)));
            wrap(Ok(json!([names, note])))
        }
        "targets.reader_class" => wrap(Ok(json!(targets::reader_class(s(&a(0))).as_str()))),
        "targets.expands" => wrap(Ok(json!(targets::expands(s(&a(0)))))),
        "targets.rewritable" => wrap(Ok(json!(targets::rewritable(s(&a(0)))))),
        "scriptpaths.resolve" => wrap(scriptpaths::resolve(s(&a(0)), s(&a(1)), host).map(opt)),
        "scriptpaths.regular" => wrap(Ok(json!(scriptpaths::regular(s(&a(0)))))),
        "scriptpaths.executable" => wrap(Ok(json!(scriptpaths::executable(s(&a(0)))))),
        "scriptpaths.size" => wrap(Ok(json!(scriptpaths::size(s(&a(0)))))),
        "scriptpaths.read" => {
            let limit = usize::try_from(a(1).as_u64().unwrap_or(0)).unwrap_or(usize::MAX);
            wrap(Ok(opt(scriptpaths::read(s(&a(0)), limit).map(|b| b64(&b)))))
        }
        "scriptpaths.home" => wrap(scriptpaths::home(host).map(Value::String)),
        "served.served" => {
            wrap(served::served(Path::new(s(&a(0))), a(1).as_str(), host).map(|r| served_json(&r)))
        }
        "served.classify" => wrap(Ok(json!(
            served::classify(s(&a(0)), &served_of(&a(1))).as_str()
        ))),
        "served.advice_lines" => {
            let names: Vec<String> = list(&a(0)).iter().map(|n| s(n).to_owned()).collect();
            wrap(Ok(json!(served::advice_lines(&names, &served_of(&a(1))))))
        }
        "served.ask_daemon" => wrap(Ok(served::ask_daemon(s(&a(0)))
            .map_or(Value::Null, |names| {
                json!(names.into_iter().collect::<Vec<_>>())
            }))),
        "paths.resolve" => {
            let env: HashMap<String, String> = a(0)
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), s(v).to_owned()))
                        .collect()
                })
                .unwrap_or_default();
            let resolved = Resolution::from_lookup(
                |k| env.get(k).map(OsString::from),
                keyless::paths::resolve::passwd_home,
                None::<&Path>,
            );
            let mut out = serde_json::Map::new();
            for (key, located) in resolved.named() {
                out.insert(
                    key.to_owned(),
                    json!([located.path.to_string_lossy(), located.source]),
                );
            }
            wrap(Ok(Value::Object(out)))
        }
        _ => return None,
    })
}

/// The host a recorded call ran under.
pub fn host_of(row: &Value) -> Host {
    Host {
        home_var: row["home"].as_str().map(str::to_owned),
        cwd: row["cwd"].as_str().map(str::to_owned),
    }
}
