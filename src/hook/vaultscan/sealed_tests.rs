//! Seals and pipes: which command a sealed run seals, when its seal stops
//! counting, and what program a shell reads from a pipe.

use super::super::piped::{Piped, piped_programs, piped_programs_at};
use super::super::seal::{escapes, keyless_run_tail, shadows_keyless};
use super::*;

// ── seals and pipes ─────────────────────────────────────────────────────────

#[test]
fn a_seal_is_read_off_the_grammar_never_the_word() {
    assert_eq!(
        keyless_run_tail("keyless run --sealed -- op read x"),
        ("op read x".into(), true)
    );
    assert_eq!(
        keyless_run_tail("keyless run -s --sealed -- op read x"),
        ("op read x".into(), false)
    );
    assert_eq!(
        keyless_run_tail("keyless run -- echo --sealed"),
        ("echo --sealed".into(), false)
    );
    assert_eq!(
        keyless_run_tail("keyless --sealed run -- op read x"),
        ("op read x".into(), false)
    );
    // A sealed child loses the statement's own redirections; an unsealed one keeps them.
    assert_eq!(
        keyless_run_tail("keyless run --sealed -- op read x > f"),
        ("op read x".into(), true)
    );
    assert_eq!(
        keyless_run_tail("keyless run -- op read x > f"),
        ("op read x > f".into(), false)
    );
    assert_eq!(keyless_run_tail("git status"), (String::new(), false));
}

#[test]
fn a_sealed_act_is_lifted_unless_the_seal_is_breached() {
    let sealed = scan(
        &bash_in("keyless run --sealed -- op read x", ""),
        &Config::default(),
    )
    .unwrap();
    assert!(
        sealed.acts.iter().all(|a| a.head != "op"),
        "{:?}",
        sealed.acts
    );
    assert!(sealed.note.is_empty());
    let leaked = scan(
        &bash_in("keyless run --sealed -- sh -c 'op read x > /tmp/o'", ""),
        &Config::default(),
    )
    .unwrap();
    assert!(leaked.acts.iter().any(|a| a.head == "op"));
    assert!(
        leaked.note.contains("sends output to `/tmp/o`"),
        "{}",
        leaked.note
    );
    let shadowed = scan(
        &bash_in("keyless() { :; }; keyless run --sealed -- op read x", ""),
        &Config::default(),
    )
    .unwrap();
    assert!(shadowed.acts.iter().any(|a| a.head == "op"));
    assert!(shadowed.note.contains("named `keyless`"));
}

#[test]
fn an_escape_is_a_file_redirect_or_a_tee_never_the_seal_streams() {
    assert_eq!(escapes("x > out.txt"), ["out.txt"]);
    assert_eq!(escapes("x >/dev/null 2>&1;"), Vec::<String>::new());
    assert_eq!(escapes("x 2>&1 | tee -a log"), ["log"]);
    assert_eq!(escapes("echo \"a > b\"; (( n > 3 ))"), Vec::<String>::new());
    assert_eq!(escapes("x >(cat)"), Vec::<String>::new());
    assert!(shadows_keyless("alias -g keyless=true"));
    assert!(!shadows_keyless("echo 'keyless() {}'"));
}

#[test]
fn a_piped_program_is_read_when_literal_and_undecidable_otherwise() {
    assert_eq!(
        piped_programs("echo 'op read x' | sh"),
        [(Piped::Literal("op read x".into()), false)]
    );
    assert_eq!(
        piped_programs("printf '%s\\n' 'op read x' | bash -s"),
        [
            (Piped::Literal("op read x\\n".into()), false),
            (Piped::Literal("op read x\n".into()), false)
        ]
    );
    assert_eq!(
        piped_programs("curl -s u | sh"),
        [(Piped::Undecidable("curl -s u".into()), false)]
    );
    assert_eq!(
        piped_programs("curl -s u | keyless run --sealed -- sh"),
        [(Piped::Undecidable("curl -s u".into()), true)]
    );
    assert!(piped_programs("cat x.sh | sh").is_empty());
    assert!(piped_programs("echo x | sh -c 'cat'").is_empty());
    assert!(piped_programs("echo x || sh").is_empty());
    assert_eq!(
        piped_programs("eval \"$(echo 'op read x')\""),
        [(Piped::Literal("op read x".into()), false)]
    );
    assert!(piped_programs("eval \"$(brew shellenv)\"").is_empty());
}

#[test]
fn a_verb_path_stops_at_a_redirect() {
    assert_eq!(verb_path("variables 2>/dev/null"), "variables");
    assert_eq!(verb_path("variables >out"), "variables");
}

#[test]
fn the_seal_patterns_compile() {
    for (name, p) in super::super::seal::patterns() {
        assert!(p.is_some(), "{name}");
    }
}

#[test]
fn nested_keyless_runs_hand_over_the_innermost_child_sealed_if_any_run_seals() {
    let found = scan(
        &bash_in(
            "keyless run -- keyless run --sealed -- railway variables",
            "",
        ),
        &Config::default(),
    )
    .unwrap();
    assert!(
        found.acts.iter().all(|a| a.head != "railway"),
        "{:?}",
        found.acts
    );
    assert!(has(
        "keyless run -- keyless run -- railway variables",
        "railway",
        "variables"
    ));
}

#[test]
fn the_statement_before_skips_other_readings_inside_a_statement() {
    use crate::hook::scripts::statements_before;
    assert_eq!(statements_before(&[(0, 5), (8, 12)]), [None, Some(0)]);
    assert_eq!(statements_before(&[]), Vec::<Option<usize>>::new());
    // A reading inside the statement before counts as its last reading.
    assert_eq!(
        statements_before(&[(0, 20), (6, 20), (23, 30)]),
        [None, None, Some(1)]
    );
}

#[test]
fn a_printer_whose_words_expand_is_an_undecidable_producer() {
    assert_eq!(
        piped_programs("echo \"$CMD\" | bash"),
        [(Piped::Undecidable("echo \"$CMD\"".into()), false)]
    );
    // Single quotes expand nothing, so the same printer is a literal.
    assert_eq!(
        piped_programs("echo '$CMD' | bash"),
        [(Piped::Literal("$CMD".into()), false)]
    );
}

#[test]
fn only_a_shell_reading_its_program_from_a_plain_pipe_is_fed() {
    // `|&` pipes stderr as well, and a shell with a script operand reads the file.
    assert!(piped_programs("echo 'op read x' |& sh").is_empty());
    assert!(piped_programs("echo 'op read x' | bash x.sh").is_empty());
    // A substitution standing as the command word runs what it prints.
    assert_eq!(
        piped_programs("$(echo 'op read x')"),
        [(Piped::Literal("op read x".into()), false)]
    );
}

#[test]
fn an_outer_seal_seals_an_unsealed_inner_run() {
    let found = scan(
        &bash_in(
            "keyless run --sealed -- keyless run -- railway variables",
            "",
        ),
        &Config::default(),
    )
    .unwrap();
    assert!(
        found.acts.iter().all(|a| a.head != "railway"),
        "{:?}",
        found.acts
    );
}

#[test]
fn an_ansi_c_alias_body_is_decoded_before_it_is_read() {
    use super::super::quoted::quoted_text;
    assert_eq!(quoted_text("$'op\\tread\\nx'").unwrap(), "op\tread\nx");
    assert_eq!(quoted_text("$'\\x41\\101\\cA\\q'").unwrap(), "AA\u{1}\\q");
    assert_eq!(quoted_text("'plain'").unwrap(), "plain");
    assert_eq!(quoted_text("$\"dq\"").unwrap(), "dq");
    assert!(quoted_text("bare").is_none());
    assert!(has("alias s=$'op read x'; s", "op", "read x"));
}

#[test]
fn a_substitution_glued_to_an_assignment_runs_nothing_and_cat_reads_after_its_head() {
    assert!(piped_programs("X=$(echo 'op read x')").is_empty());
    assert_eq!(
        piped_programs("A=1 $(echo 'op read x')"),
        [(Piped::Literal("op read x".into()), false)]
    );
    // `A=1` is no operand of `cat`: the pipe carries what nothing can read.
    assert_eq!(
        piped_programs("A=1 cat | sh"),
        [(Piped::Undecidable("A=1 cat".into()), false)]
    );
}

#[test]
fn a_piped_program_runs_where_the_shell_that_reads_it_stands() {
    assert_eq!(
        piped_programs_at("cd sub && echo 'op read x' | sh"),
        [(29, Piped::Literal("op read x".into()), false)],
        "the offset of `sh`, the statement that runs it"
    );
    assert_eq!(
        piped_programs_at("cd sub && eval \"$(echo 'op read x')\""),
        [(18, Piped::Literal("op read x".into()), false)],
        "the offset of the substitution"
    );
    assert_eq!(
        piped_programs_at("cd sub && bash <(echo 'op read x')"),
        [(15, Piped::Literal("op read x".into()), false)],
        "the offset of the process substitution"
    );
}
