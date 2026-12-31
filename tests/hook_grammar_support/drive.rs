//! Every grammar function on one string, with the promises its answers keep
//! asserted. The seeded fuzz floor (`tests/hook_grammar_fuzz.rs`) and the
//! libFuzzer target (`fuzz/fuzz_targets/shell_grammar.rs`) both include this
//! file, so the two drive the same calls.

use keyless::hook::shell::{self, Lists};

const INTERPRETERS: [&str; 8] = [
    "bash", "sh", "eval", "python3", "node", "perl", "ssh", "deno",
];
const TOOLS: [&str; 3] = ["grep", "jq", "sed"];
const SUBS: [&str; 1] = ["git grep"];

fn boundary(s: &str, b: usize, what: &str) {
    assert!(
        b <= s.len() && s.is_char_boundary(b),
        "{what}: {b} is not a boundary of {s:?}"
    );
}

fn spans(s: &str, spans: &[(usize, usize)], what: &str) {
    for &(a, b) in spans {
        boundary(s, a, what);
        boundary(s, b, what);
        assert!(a <= b, "{what}: ({a}, {b}) is reversed in {s:?}");
    }
}

fn view(s: &str, v: &str, what: &str) {
    assert_eq!(v.len(), s.len(), "{what} changed the length of {s:?}");
    for (b, c) in s.char_indices() {
        let piece = &v[b..b + c.len_utf8()];
        let mut buf = [0u8; 4];
        assert!(
            piece == c.encode_utf8(&mut buf) || piece.bytes().all(|x| x == b' '),
            "{what} is not a blanking of {s:?} at byte {b}"
        );
    }
}

pub fn everything(s: &str) {
    let interps = &INTERPRETERS;
    view(s, &shell::strip_quoted(s), "strip_quoted");
    view(s, &shell::strip_heredocs(s), "strip_heredocs");
    view(s, &shell::stripped(s), "stripped");
    view(s, &shell::executed_view(s), "executed_view");
    view(s, &shell::flatten_substitutions(s), "flatten_substitutions");
    for doc in shell::heredocs(s) {
        spans(s, &doc.spans, "heredocs");
    }
    let stripped = shell::stripped(s);
    for b in shell::separator_positions(&stripped) {
        boundary(&stripped, b, "separator_positions");
    }
    spans(s, &shell::statement_spans(s), "statement_spans");
    spans(s, &shell::words(s), "words");
    for b in (0..=s.len() + 1).filter(|&b| b > s.len() || s.is_char_boundary(b)) {
        let end = shell::arithmetic_end(s, b);
        assert!(
            end == 0 || (end > b && end <= s.len()),
            "arithmetic_end({b}) = {end}"
        );
    }
    for (a, b, _) in shell::substitution_spans(s) {
        spans(s, &[(a, b)], "substitution_spans");
    }
    let w = shell::walk_head(s);
    for h in w.head.iter().chain(w.last_wrapper.iter()) {
        boundary(s, h.end, "walk_head");
    }
    let head = shell::head_of(s);
    let _ = shell::head_or_wrapper(s);
    let _ = shell::rest_after_head(s);
    let _ = shell::delegated_head(s);
    let _ = shell::delegated_heads(s);
    for r in shell::head_readings(s) {
        if let Some(w) = &r.head {
            spans(s, &[(w.start, w.end)], "head_readings");
        }
        for b in r
            .wrapped_at
            .iter()
            .chain(r.last_wrapper.iter().map(|h| &h.end))
        {
            boundary(s, *b, "head_readings");
        }
    }
    for b in shell::option_values(s) {
        boundary(s, b, "option_values");
    }
    for c in shell::head_walk(s).strings {
        spans(s, &[(c.start, c.end)], "head_walk strings");
    }
    let _ = shell::wrapper_command_strings(s);
    let _ = shell::assignment_split(s, false);
    let _ = shell::assignment_split(s, true);
    let _ = shell::tokens(s);
    let _ = shell::candidate_operands(s);
    for (_, b) in shell::file_operands_spanned(s, &head, interps) {
        boundary(s, b, "file_operands_spanned");
    }
    for index in 0..3 {
        if let Some((_, b)) = shell::positional_span(s, index) {
            boundary(s, b, "positional_span");
        }
    }
    let _ = shell::first_positional(s);
    let _ = shell::substitution_payloads(s, 3);
    let _ = shell::interpreter_payloads(s, interps, 3);
    let _ = shell::expand_local_assignments(s, shell::EXPAND_LIMIT);
    let _ = shell::expansion(s);
    let _ = shell::local_shell_payloads(s, 3);
    let toks = shell::tokens(s);
    let _ = shell::runs_local_shell_code(&head, &toks);
    let _ = shell::runs_inline_code(&head, &shell::raw_words(s));
    let _ = shell::shell_globs(s);
    let _ = shell::keeps_glob(s, &[head.as_str()]);
    let _ = shell::fed_bodies(&shell::heredocs(s), interps);
    let texts = shell::command_texts(s, interps);
    let unfolded: usize = texts.iter().map(|t| t.chars().count()).sum();
    let longest = texts.iter().map(|t| t.chars().count()).max().unwrap_or(0);
    assert!(
        unfolded <= shell::work_bound(s) + longest,
        "command_texts unfolded {unfolded} characters"
    );
    let bindings = shell::literal_bindings(s);
    for b in bindings.values() {
        boundary(s, b.end, "literal_bindings");
    }
    let _ = shell::resolve(s, &bindings, s.len());
    let lists = Lists {
        interpreters: interps,
        pattern_tools: &TOOLS,
        pattern_subcommands: &SUBS,
    };
    for h in [head.as_str(), "grep", "git"] {
        if let Some(b) = shell::pattern_token_start(s, h, lists) {
            boundary(s, b, "pattern_token_start");
            let _ = shell::is_unmistakable_regex(s, Some(b));
        }
    }
    let _ = shell::received(s);
    for (a, _) in shell::words(s) {
        let _ = shell::is_unmistakable_regex(s, Some(a));
    }
}
