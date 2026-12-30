//! A Makefile read as make reads its rules: each target's prerequisites and
//! recipe lines, and the default target.

use std::collections::HashMap;

use crate::hook::shell::text::{py_space, py_strip};

/// One rule: its prerequisites and its recipe lines as shell.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Rule {
    pub prereqs: Vec<String>,
    pub recipe: Vec<String>,
}

/// `str.split()`.
fn split(s: &str) -> impl Iterator<Item = &str> {
    s.split(py_space).filter(|w| !w.is_empty())
}

/// `_MAKE_RULE`, `^([^\t#:=][^:=]*?)\s*::?(?!=)\s*([^;=]*?)\s*(?:;(.*))?$`, on a
/// line holding no newline: the targets, the prerequisites, and the recipe
/// written after a `;`.
///
/// Read as the pattern reads, without its lookahead. The targets cannot hold
/// `:` or `=`, so they end at the first of the two, which must be a `:`. Then
/// `::` unless a `=` follows it, else `:`; `:=` is an assignment, refused by
/// the next rule. What remains cannot hold a `=` before its first `;`; after the
/// `;` is the inline recipe, whatever it holds. Each group's surrounding
/// whitespace is the `\s*` beside it, which `split` and `strip` drop anyway.
pub(super) fn rule_line(line: &str) -> Option<(&str, &str, Option<&str>)> {
    let first = line.chars().next()?;
    if matches!(first, '\t' | '#' | ':' | '=') {
        return None;
    }
    let p = line.find([':', '='])?;
    if line.get(p..=p) != Some(":") {
        return None;
    }
    let targets = line.get(..p)?;
    let after = line.get(p + 1..)?;
    // `:=` needs no case of its own: its `=` is the first of `;` and `=` in
    // what remains, which no rule may hold.
    let rest = after
        .strip_prefix(':')
        .filter(|r| !r.starts_with('='))
        .unwrap_or(after);
    match rest.find([';', '=']) {
        None => Some((targets, rest, None)),
        Some(at) if rest.get(at..=at) == Some(";") => {
            Some((targets, rest.get(..at)?, Some(rest.get(at + 1..)?)))
        }
        Some(_) => None,
    }
}

/// `parse_make`: every rule, and the default target.
pub(super) fn parse_make(text: &str) -> (HashMap<String, Rule>, Option<String>) {
    let text = text.replace("\\\n", " ");
    let mut rules: HashMap<String, Rule> = HashMap::new();
    let mut first: Option<String> = None;
    let mut current: Vec<String> = Vec::new();
    for line in text.split('\n') {
        if let Some(body) = line.strip_prefix('\t') {
            // `@` silences, `-` ignores errors, `+` runs under -n: all
            // prefixes, none part of the command. `$$` is make's `$`.
            let body = body
                .trim_start_matches(['@', '-', '+', ' ', '\t'])
                .replace("$$", "$");
            for t in &current {
                if let Some(rule) = rules.get_mut(t) {
                    rule.recipe.push(body.clone());
                }
            }
            continue;
        }
        if py_strip(line).is_empty() || line.trim_start_matches(py_space).starts_with('#') {
            continue;
        }
        let Some((targets, prereqs, inline)) = rule_line(line) else {
            current = Vec::new();
            continue;
        };
        let names: Vec<String> = split(targets).map(str::to_owned).collect();
        let prereqs: Vec<String> = split(prereqs)
            .filter(|p| *p != "|")
            .map(str::to_owned)
            .collect();
        for t in &names {
            let rule = rules.entry(t.clone()).or_default();
            rule.prereqs.extend(prereqs.iter().cloned());
            if let Some(inline) = inline {
                let inline = py_strip(inline);
                if !inline.is_empty() {
                    rule.recipe.push(inline.to_owned());
                }
            }
            if first.is_none() && !t.starts_with('.') {
                first = Some(t.clone());
            }
        }
        current = names;
    }
    (rules, first)
}
