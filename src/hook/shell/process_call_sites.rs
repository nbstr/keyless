//! Where a program calls a process API: the calls [`super::process_calls`]
//! reads the arguments of, searched on the program's `view`, where strings and
//! comments are blanked.
//!
//! A name other code uses for something else (`run`, `call`, a regex's or a
//! database's `exec`) counts only on its own module: `subprocess.run`, a
//! `run` imported from `subprocess`, or `exec` on a module bound to
//! `child_process`. Deno's and Bun's own calls need no import.

use std::collections::{BTreeMap, HashSet};

use super::call_arguments::Program;
use super::patterns::{Pattern, re};
use super::process_patterns::{
    CALL_JS, CALL_OPAQUE, CALL_PERL, CALL_PHP, CALL_PY, CALL_RUBY, CALLED, Found, JS_INLINE,
    JS_MODULE, JS_RUNTIME, PY_MODULE, PY_NAMES, before, behind, skip_spaces,
};
use super::program_source::Language;
use super::text::{from, py_space, py_strip, sub};

/// `(index after the name, bare name)` of every process call, in order.
pub(super) fn calls(program: &Program<'_>) -> Vec<(usize, String)> {
    let view = program.view.as_str();
    let mut found: BTreeMap<usize, String> = BTreeMap::new();
    let mut own = true;
    match program.language {
        Language::Python => {
            let (names, modules) = python_names(view);
            found = named(program, &names, &modules);
        }
        Language::Js if program.code.contains("child_process") => {
            found = js_module_calls(program);
        }
        Language::Js => own = false,
        Language::Perl | Language::Ruby | Language::Php | Language::Opaque => {}
    }
    let mut add = |hits: Vec<Found<'_>>| {
        for f in hits {
            found.insert(
                program.view_index(f.end),
                sub(view, f.start, f.end).to_owned(),
            );
        }
    };
    if own {
        add(own_calls(program.language, view));
    }
    if program.language == Language::Js {
        add(search(&JS_RUNTIME, view, None, 1, |_, _| true));
    }
    found
        .into_iter()
        .map(|(at, name)| {
            let bare = name.rsplit('.').next().unwrap_or("");
            (at, py_strip(bare).to_owned())
        })
        .collect()
}

/// Every match of `pattern`, through [`behind`].
fn search<'t>(
    pattern: &'static Pattern,
    text: &'t str,
    refuses: Option<&str>,
    consumed: usize,
    ahead: impl Fn(&regex::Captures<'t>, usize) -> bool,
) -> Vec<Found<'t>> {
    re(pattern).map_or_else(Vec::new, |rx| behind(rx, text, refuses, consumed, ahead))
}

/// The calls of the language's own process API.
fn own_calls(language: Language, view: &str) -> Vec<Found<'_>> {
    match language {
        Language::Python => search(&CALL_PY, view, Some(""), 1, |_, _| true),
        // The `exec` alternative also refuses a `.` before it: a regex's or a
        // database's `exec` is no process call.
        Language::Js => search(&CALL_JS, view, Some("$"), 1, |caps, _| {
            let start = caps.get(0).map_or(0, |m| m.start());
            !(caps.get(1).is_some_and(|g| g.as_str() == "exec") && before(view, start) == Some('.'))
        }),
        Language::Perl => search(&CALL_PERL, view, Some("$@%&>{:-"), 0, |_, end| {
            let after = from(view, skip_spaces(view, end));
            !(after.starts_with("=>") || after.starts_with('}'))
        }),
        Language::Ruby => search(&CALL_RUBY, view, Some("$@:."), 0, |_, end| {
            !from(view, end).starts_with(['?', '!', ':'])
                && !from(view, skip_spaces(view, end)).starts_with('=')
        }),
        Language::Php => search(&CALL_PHP, view, Some("$>:"), 1, |_, _| true),
        Language::Opaque => search(&CALL_OPAQUE, view, None, 0, |_, _| true),
    }
}

/// The calls on a module bound to `child_process`, by name or inline.
fn js_module_calls(program: &Program<'_>) -> BTreeMap<usize, String> {
    let code = program.code;
    // Only the first alternative carries `(?<!\w)`; the second begins with
    // `\b` before a word character, which a word character before it refuses
    // just the same.
    let modules: HashSet<String> = search(&JS_MODULE, code, Some(""), 0, |_, _| true)
        .iter()
        .filter_map(|f| f.caps.get(1).or_else(|| f.caps.get(2)))
        .map(|g| g.as_str().to_owned())
        .collect();
    let mut found = named(program, &HashSet::new(), &modules);
    for f in search(&JS_INLINE, code, None, 1, |_, _| true) {
        let at = program.code_index(f.end);
        if program.view_at(at) == Some('(') {
            found.insert(at, "exec".to_owned());
        }
    }
    found
}

/// (names `run` and its siblings go by, names the module goes by) in a Python
/// program: `from subprocess import run as r`, `import subprocess as sp`.
fn python_names(view: &str) -> (HashSet<String>, HashSet<String>) {
    let mut names = HashSet::new();
    if let Some(rx) = re(&PY_NAMES) {
        for caps in rx.captures_iter(view) {
            let Some(list) = caps.get(1) else { continue };
            for item in list.as_str().split(',') {
                let words: Vec<&str> = item.split(py_space).filter(|w| !w.is_empty()).collect();
                match words.as_slice() {
                    [_, "as", alias, ..] => {
                        names.insert((*alias).to_owned());
                    }
                    [first, ..] if *first == "run" || *first == "call" => {
                        names.insert((*first).to_owned());
                    }
                    _ => {}
                }
            }
        }
    }
    let modules = re(&PY_MODULE).map_or_else(HashSet::new, |rx| {
        rx.captures_iter(view)
            .filter_map(|c| c.get(1).map(|g| g.as_str().to_owned()))
            .collect()
    });
    (names, modules)
}

/// `{index after the name: name}` for each call of one of `names`, or of `run`,
/// `call` or `exec` on one of `modules`. The names are looked up and not
/// spelled into a pattern, which would try each of them at every word.
fn named(
    program: &Program<'_>,
    names: &HashSet<String>,
    modules: &HashSet<String>,
) -> BTreeMap<usize, String> {
    let mut out = BTreeMap::new();
    if names.is_empty() && modules.is_empty() {
        return out;
    }
    let view = program.view.as_str();
    for f in search(&CALLED, view, Some("$."), 1, |_, _| true) {
        let Some(name) = f.caps.get(1) else { continue };
        let table = if f.caps.get(2).is_some() {
            modules
        } else {
            names
        };
        if table.contains(name.as_str()) {
            out.insert(
                program.view_index(f.end),
                sub(view, f.start, f.end).to_owned(),
            );
        }
    }
    out
}
