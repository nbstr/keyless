//! Shell lines a task runner reads out of a manifest: package.json and
//! Makefile.
//!
//! `npm run deploy` carries no command; `scripts.deploy` in package.json does,
//! and npm hands it to `sh -c`. `make deploy` is the same with a Makefile
//! recipe. Both are read precisely rather than generously: only the named
//! script (with npm's `pre`/`post` hooks) and only the named target (with its
//! prerequisites), because refusing `make test` for what `make release` runs
//! would be a false positive with no remedy.
//!
//! debt: make variables are not expanded, so a head spelled `$(RUNNER) run` is
//!       not a runner here; `include`d makefiles, pattern rules and npm
//!       workspaces (`--filter`, `-w`) are not followed.
//!       Upgrade trigger: a replayed session or an adversarial row reaches a
//!       vendor runner through one of those.

use serde_json::Value;

use super::Found;
use super::make::parse_make;
use crate::hook::pyos::{self, Host, Raised};
use crate::hook::scriptpaths::{MAX_SCRIPT_BYTES, read, regular, resolve, size};
use crate::hook::shell::{rest_after_head, tokens};

/// The package managers whose verb runs a package.json script.
pub const NPM_HEADS: &[&str] = &["npm", "pnpm", "yarn", "bun"];
const NPM_RUN: &[&str] = &["run", "run-script", "rum", "urn"];
const NPM_DIR_FLAGS: &[&str] = &["--prefix", "-C", "--dir", "--cwd"];
const MAKEFILES: &[&str] = &["GNUmakefile", "makefile", "Makefile"];
const MAKE_TARGET_LIMIT: usize = 64;

/// npm's own verbs that run the script of the same name.
fn npm_direct(verb: &str) -> Option<&'static str> {
    match verb {
        "test" | "t" | "tst" => Some("test"),
        "start" => Some("start"),
        "stop" => Some("stop"),
        "restart" => Some("restart"),
        _ => None,
    }
}

fn small_text(path: &str) -> Option<String> {
    if path.is_empty() || !regular(path) {
        return None;
    }
    if usize::try_from(size(path)).is_ok_and(|n| n > MAX_SCRIPT_BYTES) {
        return None;
    }
    read(path, MAX_SCRIPT_BYTES).map(|raw| String::from_utf8_lossy(&raw).into_owned())
}

/// `npm_lines`: the package.json script this statement runs, with its `pre`
/// and `post` hooks.
pub(super) fn npm_lines(
    stmt: &str,
    head: &str,
    cwd: &str,
    host: &Host,
) -> Result<Vec<Found>, Raised> {
    let toks = tokens(rest_after_head(stmt));
    let mut where_ = Some(cwd.to_owned()).filter(|c| !c.is_empty());
    let mut name: Option<String> = None;
    let mut k = 0;
    while let Some(&tok) = toks.get(k) {
        k += 1;
        if NPM_DIR_FLAGS.contains(&tok)
            && let Some(dir) = toks.get(k)
        {
            where_ = resolve(dir, cwd, host)?;
            k += 1;
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        if NPM_RUN.contains(&tok) {
            name = toks.get(k).map(|s| (*s).to_owned());
        } else if head == "npm" {
            name = npm_direct(tok).map(str::to_owned);
        } else {
            // pnpm, yarn and bun run a script named as the verb itself.
            name = Some(tok.to_owned());
        }
        break;
    }
    let (Some(name), Some(where_)) = (name.filter(|n| !n.is_empty()), where_) else {
        return Ok(Vec::new());
    };
    let path = pyos::join(&where_, &["package.json"]);
    let Some(text) = small_text(&path) else {
        return Ok(Vec::new());
    };
    let Ok(Value::Object(doc)) = serde_json::from_str::<Value>(&text) else {
        return Ok(Vec::new());
    };
    let Some(Value::Object(scripts)) = doc.get("scripts") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for key in [format!("pre{name}"), name.clone(), format!("post{name}")] {
        if let Some(Value::String(line)) = scripts.get(&key)
            && !crate::hook::shell::text::py_strip(line).is_empty()
        {
            out.push(Found {
                text: line.clone(),
                origin: format!("{path}#scripts.{key}"),
                cwd: where_.clone(),
            });
        }
    }
    Ok(out)
}

/// `make_lines`: the recipes of the targets this `make` statement builds,
/// prerequisites followed, as one text.
pub(super) fn make_lines(stmt: &str, cwd: &str, host: &Host) -> Result<Vec<Found>, Raised> {
    let toks = tokens(rest_after_head(stmt));
    let mut where_ = Some(cwd.to_owned()).filter(|c| !c.is_empty());
    let mut makefile: Option<&str> = None;
    let mut targets: Vec<String> = Vec::new();
    let mut k = 0;
    while let Some(&tok) = toks.get(k) {
        k += 1;
        if matches!(tok, "-C" | "--directory") && k < toks.len() {
            let dir = toks.get(k).copied().unwrap_or("");
            where_ = resolve(dir, where_.as_deref().unwrap_or(""), host)?;
            k += 1;
        } else if matches!(tok, "-f" | "--file" | "--makefile") && k < toks.len() {
            makefile = toks.get(k).copied();
            k += 1;
        } else if tok.starts_with('-') || tok.contains('=') {
            continue;
        } else {
            targets.push(tok.to_owned());
        }
    }
    let Some(where_) = where_ else {
        return Ok(Vec::new());
    };
    let path = match makefile.filter(|m| !m.is_empty()) {
        Some(m) => resolve(m, &where_, host)?,
        None => MAKEFILES
            .iter()
            .map(|m| pyos::join(&where_, &[m]))
            .find(|p| regular(p)),
    };
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let Some(text) = small_text(&path) else {
        return Ok(Vec::new());
    };
    let (rules, first) = parse_make(&text);
    let mut pending: std::collections::VecDeque<String> = if targets.is_empty() {
        first.into_iter().collect()
    } else {
        targets.into()
    };
    let mut seen: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    while seen.len() < MAKE_TARGET_LIMIT {
        let Some(t) = pending.pop_front() else { break };
        if seen.contains(&t) {
            continue;
        }
        let Some(rule) = rules.get(&t) else {
            continue;
        };
        pending.extend(rule.prereqs.iter().cloned());
        lines.extend(rule.recipe.iter().cloned());
        seen.push(t);
    }
    if lines.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![Found {
        text: lines.join("\n"),
        origin: format!("{path}#{}", seen.join(",")),
        cwd: where_,
    }])
}
