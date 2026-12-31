//! Blocks and functions: a block whose output is redirected or piped away
//! prints nothing, and a function's body prints only where a printing
//! statement calls it.

use std::collections::{HashMap, HashSet};

use super::scan::{function_bodies, marks, sent_away};
use crate::hook::shell::text::sub;
use crate::hook::shell::tokens;

/// One function definition: its name, and the offsets of its `{` and `}`.
pub(super) type Function = (String, usize, usize);

/// The closers, each with the opener it closes.
fn opener_of(mark: &str) -> Option<&'static str> {
    Some(match mark {
        "}" => "{",
        ")" => "(",
        "done" => "do",
        "fi" => "if",
        "esac" => "case",
        _ => return None,
    })
}

/// `_blocks`: the spans of every block whose output is redirected or piped,
/// and of every array literal, whose words `NAME=(env …)` run nothing; and
/// every function body.
pub(super) fn blocks(view: &str) -> (Vec<(usize, usize)>, Vec<Function>) {
    let named = function_bodies(view);
    let mut away = Vec::new();
    let mut arrays: HashSet<usize> = HashSet::new();
    let mut functions = Vec::new();
    let mut stack: Vec<(&str, usize)> = Vec::new();
    for (mark, start, end) in marks(view) {
        if let Some(opener) = opener_of(mark) {
            if let Some(depth) = stack.iter().rposition(|&(m, _)| m == opener) {
                let open = stack.get(depth).map_or(0, |&(_, s)| s);
                stack.truncate(depth);
                if let Some(name) = named.get(&open) {
                    functions.push((name.clone(), open, start));
                }
                if arrays.contains(&open) || sent_away(view, end) {
                    away.push((open, start));
                }
            }
        } else {
            stack.push((mark, start));
            // `view.startswith("=", start - 1)`, whose `-1` reads the last
            // character when the parenthesis opens the text.
            let before = match start.checked_sub(1) {
                Some(k) => view.as_bytes().get(k).copied(),
                None => view.as_bytes().last().copied(),
            };
            if mark == "(" && before == Some(b'=') {
                arrays.insert(start);
            }
        }
    }
    (away, functions)
}

/// `_called`: `prints`, with each function body silent until a printing
/// statement outside every silent body calls the function.
pub(super) fn called(
    base: &str,
    spans: &[(usize, usize)],
    prints: Vec<bool>,
    mut functions: Vec<Function>,
) -> Vec<bool> {
    if functions.is_empty() {
        return prints;
    }
    functions.sort_by_key(|f| (f.1, std::cmp::Reverse(f.2)));
    let (parents, members) = nesting(spans, &functions);
    let mut named: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, (name, _, _)) in functions.iter().enumerate() {
        named.entry(name.as_str()).or_default().push(index);
    }
    let mut out = vec![false; spans.len()];
    let mut live: HashSet<String> = HashSet::new();
    let mut opened: HashSet<Option<usize>> = HashSet::new();
    let mut pending: Vec<Option<usize>> = vec![None];
    while let Some(body) = pending.pop() {
        if !opened.insert(body) {
            continue;
        }
        for (inner, parent) in parents.iter().enumerate() {
            if *parent == body && functions.get(inner).is_some_and(|f| live.contains(&f.0)) {
                pending.push(Some(inner));
            }
        }
        for &k in members.get(&body).map(Vec::as_slice).unwrap_or_default() {
            let shown = prints.get(k).copied().unwrap_or(false);
            if let Some(slot) = out.get_mut(k) {
                *slot = shown;
            }
            if !shown {
                continue;
            }
            let Some(&(a, b)) = spans.get(k) else {
                continue;
            };
            let first = tokens(sub(base, a, b)).first().map(|t| (*t).to_owned());
            if let Some(name) = first
                && let Some(indices) = named.get(name.as_str())
                && live.insert(name)
            {
                for &index in indices {
                    if parents.get(index).is_some_and(|p| opened.contains(p)) {
                        pending.push(Some(index));
                    }
                }
            }
        }
    }
    out
}

/// For each function, the function it sits in; for each function, the
/// statements directly in it. `None` is the text outside every function.
type Nesting = (Vec<Option<usize>>, HashMap<Option<usize>, Vec<usize>>);

/// `_nesting`: the function each function sits in, and the statements
/// directly in each function.
fn nesting(spans: &[(usize, usize)], functions: &[Function]) -> Nesting {
    let mut parents = Vec::with_capacity(functions.len());
    let mut members: HashMap<Option<usize>, Vec<usize>> = HashMap::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut coming = 0;
    let end_of = |index: usize| functions.get(index).map_or(0, |f| f.2);
    for (k, &(start, _)) in spans.iter().enumerate() {
        while let Some(f) = functions.get(coming).filter(|f| f.1 <= start) {
            while stack.last().is_some_and(|&top| end_of(top) <= f.1) {
                stack.pop();
            }
            parents.push(stack.last().copied());
            stack.push(coming);
            coming += 1;
        }
        while stack.last().is_some_and(|&top| end_of(top) <= start) {
            stack.pop();
        }
        members.entry(stack.last().copied()).or_default().push(k);
    }
    parents.resize(functions.len(), None);
    (parents, members)
}
