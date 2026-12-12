//! The differential parity harness of ADR 0006.
//!
//! `python3 hooks/keyless_hook.py` and `keyless hook <event> --agent
//! claude-code` run on every case of every corpus, in the same isolated home,
//! state directory and config paths, with no daemon socket, and must agree on
//! the exit class, stdout as JSON, the decision-log rows and the names-only
//! views, except where `tests/hook_parity/differences.toml` lists a difference.
//!
//! The comparison is proved before it is trusted: the Python engine against
//! itself must agree on every case, while doing real work on enough of them
//! that agreement means something, and a control engine with one difference
//! seeded into one facet must be caught on that facet, every time, and nowhere
//! else.

mod hook_parity_support;

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use hook_parity_support::compare::{Facet, Mismatch};
use hook_parity_support::corpus::{self, Case, Corpus, corpus_dir};
use hook_parity_support::differences::{self, Entry, judge};
use hook_parity_support::engine::{Engine, ExitClass, Observation, Stdout, keyless_bin, kind};
use hook_parity_support::{Pass, pass};

// Floors under the measured sizes, so a corpus that collapsed fails by name
// rather than comparing two engines on a handful of cases.
const BATTERY_FLOOR: usize = 1300;
const GENERATED_FLOOR: usize = 650;
// Of the cases, how many must make the engine DO something, per facet, for an
// agreement on that facet to be evidence.
const STDOUT_FLOOR: usize = 800;
const ROWS_FLOOR: usize = 800;
const VIEWS_FLOOR: usize = 15;

/// The check the panic-isolation pass registers first, and the switch that
/// registers it. Both are named in ADR 0006; only a debug build honours the
/// switch.
const PANIC_PROBE_ENV: &str = "KEYLESS_HOOK_TEST_PANICKING_CHECK";
const PANIC_PROBE_CHECK: &str = "KL-TEST-PANIC";

fn load() -> Corpus {
    corpus::load(&corpus_dir())
}

fn every(_: &Case) -> bool {
    true
}

fn all_ids(corpus: &Corpus) -> BTreeSet<String> {
    corpus.cases().map(|c| c.id.clone()).collect()
}

fn report(pass: &Pass) -> String {
    let e = &pass.exercised;
    format!(
        "{} cases {:?}; the reference engine wrote stdout on {}, decision rows on {}, views on {}",
        e.cases, e.per_source, e.stdout, e.rows, e.views
    )
}

/// `keyless hook --help` exits 0 when the verb exists and 2 when clap has no
/// such subcommand.
fn keyless_hook_exists() -> bool {
    Command::new(keyless_bin())
        .args(["hook", "--help"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

// ── the corpus ──────────────────────────────────────────────────────────────

#[test]
fn the_committed_corpus_is_whole() {
    let corpus = load();
    let battery = corpus.sources["battery"].len();
    let generated = corpus.sources["generated"].len();
    eprintln!(
        "parity corpus: battery {battery}, generated {generated}, recorded {}, trees {}",
        corpus.sources.get(corpus::RECORDED).map_or(0, Vec::len),
        corpus.trees.len()
    );
    assert!(
        battery >= BATTERY_FLOOR,
        "battery corpus: {battery} cases, floor {BATTERY_FLOOR}"
    );
    assert!(
        generated >= GENERATED_FLOOR,
        "generated corpus: {generated} cases, floor {GENERATED_FLOOR}"
    );
    let ids = all_ids(&corpus);
    assert_eq!(ids.len(), corpus.len(), "two cases share an id");
}

#[test]
fn the_differences_list_parses() {
    let entries = differences::load(&corpus_dir().join("differences.toml"));
    let ids = all_ids(&load());
    for entry in &entries {
        for case in &entry.cases {
            assert!(
                ids.contains(case),
                "differences.toml entry {} lists {case}, which no corpus holds",
                entry.index
            );
        }
    }
}

/// The recorder masks a synthetic transcript of decoys, keeps the table words,
/// and its two detectors refuse a masker that lets a word or a credential
/// through. It reads no real transcript here or anywhere it is not named.
#[test]
fn the_recorder_leaves_no_literal_and_its_detectors_refuse_a_leak() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks/tests/record_corpus.py");
    let out = Command::new("python3")
        .arg(&script)
        .arg("--self-test")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("cannot run the recorder");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("self-test: ok"),
        "recorder self-test failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // And it never reads a transcript nobody named.
    let refused = Command::new("python3")
        .arg(&script)
        .output()
        .expect("cannot run the recorder");
    assert_eq!(
        refused.status.code(),
        Some(2),
        "the recorder ran with no transcript named"
    );
}

// ── the comparison, proved ──────────────────────────────────────────────────

/// The control: the Python engine against itself. Every case must agree, and
/// enough of them must do real work that agreement is evidence.
#[test]
fn python_against_python_agrees_on_every_case() {
    let corpus = load();
    let run = pass(&corpus, "self", &Engine::Python, &Engine::Python, &every);
    eprintln!("self-parity: {}", report(&run));
    let verdict = judge(&run.mismatches, &all_ids(&corpus), &[]);
    assert!(
        verdict.is_clean(),
        "SELF-PARITY FAILED\n{}",
        verdict.render()
    );
    // Replay fidelity: the isolated replay must reproduce what the battery's
    // own run of each call returned, or the export lost part of a case.
    let unfaithful: Vec<String> = corpus
        .cases()
        .filter_map(|case| {
            let want = case.observed.as_ref()?.get("kind")?.as_str()?;
            let got = kind(&run.observations[&case.id].0);
            (got != want).then(|| format!("{}: battery {want}, replay {got}", case.id))
        })
        .collect();
    assert!(
        unfaithful.is_empty(),
        "REPLAY UNFAITHFUL: {} cases replay differently from the battery's own run, so the \
         export lost part of them:\n{}",
        unfaithful.len(),
        unfaithful.join("\n")
    );
    let e = &run.exercised;
    assert_eq!(e.cases, corpus.len(), "the pass skipped cases");
    assert!(
        e.stdout >= STDOUT_FLOOR,
        "only {} cases wrote stdout",
        e.stdout
    );
    assert!(
        e.rows >= ROWS_FLOOR,
        "only {} cases wrote a decision row",
        e.rows
    );
    assert!(
        e.views >= VIEWS_FLOOR,
        "only {} cases wrote a view",
        e.views
    );
}

fn seeded(seed: &str) -> Engine {
    Engine::Script(
        corpus_dir().join("seeded_engine.py"),
        vec![("KEYLESS_PARITY_SEED".into(), seed.into())],
    )
}

/// One case in seven, chosen by id, so the four seeded passes cost a fraction
/// of a full one and still cover every source.
fn sample(case: &Case) -> bool {
    case.id
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)))
        % 7
        == 0
}

/// Every call to a file-reading tool: the only calls that write a view, which
/// are too rare for a hash sample to be sure of catching.
fn reads(case: &Case) -> bool {
    let stdin = case.stdin.as_deref().unwrap_or("");
    stdin.contains("\"tool_name\": \"Read\"") || stdin.contains("\"tool_name\": \"NotebookRead\"")
}

/// Run the seeded engine and require: a mismatch on `facet` exactly where
/// `applies` says the seed changed something, and on no other facet anywhere.
fn seed_is_caught(
    seed: &str,
    facet: Facet,
    floor: usize,
    keep: fn(&Case) -> bool,
    applies: fn(&Observation) -> bool,
) {
    let corpus = load();
    let run = pass(&corpus, seed, &Engine::Python, &seeded(seed), &keep);
    let expected: BTreeSet<&String> = run
        .observations
        .iter()
        .filter(|(_, (l, _))| applies(l))
        .map(|(id, _)| id)
        .collect();
    assert!(
        expected.len() >= floor,
        "the {seed} seed applied to only {} cases, floor {floor}",
        expected.len()
    );
    let mut caught = BTreeSet::new();
    for (id, list) in &run.mismatches {
        for m in list {
            assert_eq!(
                m.facet, facet,
                "{seed} seed reported on {:?} for {id}: {m:?}",
                m.facet
            );
            caught.insert(id);
        }
    }
    let missed: Vec<_> = expected.difference(&caught).collect();
    assert!(
        missed.is_empty(),
        "the {seed} seed went uncaught on {} cases: {missed:?}",
        missed.len()
    );
    let spurious: Vec<_> = caught.difference(&expected).collect();
    assert!(
        spurious.is_empty(),
        "the {seed} seed was reported where it changed nothing: {spurious:?}"
    );
    // And the harness, given an empty list, fails the pass by name.
    let verdict = judge(&run.mismatches, &all_ids(&corpus), &[]);
    assert!(!verdict.is_clean());
    eprintln!(
        "{seed} seed: caught on {} of {} sampled cases",
        caught.len(),
        run.exercised.cases
    );
}

#[test]
fn a_seeded_stdout_difference_is_caught() {
    seed_is_caught("stdout", Facet::Stdout, 50, sample, |o| match &o.stdout {
        Stdout::Json(v) => {
            let hso = v.get("hookSpecificOutput");
            hso.and_then(|h| h.get("permissionDecisionReason"))
                .is_some()
                || hso.and_then(|h| h.get("additionalContext")).is_some()
                || v.get("reason").is_some()
        }
        _ => false,
    });
}

#[test]
fn a_seeded_row_difference_is_caught() {
    seed_is_caught("rows", Facet::Rows, 50, sample, |o| !o.rows.is_empty());
}

#[test]
fn a_seeded_view_difference_is_caught() {
    seed_is_caught("views", Facet::Views, 15, reads, |o| !o.views.is_empty());
}

#[test]
fn a_seeded_exit_difference_is_caught() {
    seed_is_caught("exit", Facet::Exit, 50, sample, |o| {
        o.exit == ExitClass::Zero
    });
}

/// The opposite control: whitespace between JSON tokens is not compared.
#[test]
fn whitespace_between_tokens_is_not_a_difference() {
    let corpus = load();
    let run = pass(
        &corpus,
        "ws",
        &Engine::Python,
        &seeded("whitespace"),
        &sample,
    );
    let reformatted = run
        .observations
        .values()
        .filter(|(l, _)| l.stdout != Stdout::Empty)
        .count();
    assert!(
        reformatted >= 10,
        "only {reformatted} sampled cases wrote stdout"
    );
    let verdict = judge(&run.mismatches, &all_ids(&corpus), &[]);
    assert!(
        verdict.is_clean(),
        "whitespace was compared\n{}",
        verdict.render()
    );
}

// ── the differences list, judged ────────────────────────────────────────────

fn mismatch(facet: Facet) -> Mismatch {
    Mismatch {
        facet,
        left: "l".into(),
        right: "r".into(),
    }
}

fn entry(facets: &[Facet], cases: &[&str]) -> Entry {
    Entry {
        index: 1,
        facets: facets.iter().copied().collect(),
        cases: cases.iter().map(|c| (*c).to_owned()).collect(),
        why: "a justification long enough to pass".into(),
    }
}

fn ids(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|c| (*c).to_owned()).collect()
}

#[test]
fn a_listed_difference_is_excused_on_its_facet_only() {
    let found = BTreeMap::from([(
        "a".to_owned(),
        vec![mismatch(Facet::Stdout), mismatch(Facet::Rows)],
    )]);
    let v = judge(
        &found,
        &ids(&["a", "b"]),
        &[entry(&[Facet::Stdout], &["a"])],
    );
    assert_eq!(v.excused, 1);
    assert_eq!(v.unlisted.len(), 1);
    assert_eq!(v.unlisted[0].1.facet, Facet::Rows);
    assert!(!v.is_clean());
}

#[test]
fn an_entry_no_case_exercises_fails_the_harness() {
    let found = BTreeMap::from([("a".to_owned(), vec![mismatch(Facet::Stdout)])]);
    // `b` agrees on everything; an entry listing it excuses nothing.
    let v = judge(
        &found,
        &ids(&["a", "b"]),
        &[entry(&[Facet::Stdout], &["a", "b"])],
    );
    assert_eq!(v.unexercised, vec![(1, "b".to_owned())]);
    assert!(!v.is_clean(), "an unexercised entry passed");
    // A case that differs, but not on the entry's facet, does not exercise it.
    let v = judge(&found, &ids(&["a"]), &[entry(&[Facet::Rows], &["a"])]);
    assert_eq!(v.unexercised, vec![(1, "a".to_owned())]);
    assert!(!v.is_clean());
}

#[test]
fn an_entry_naming_no_case_in_the_corpus_fails_the_harness() {
    let v = judge(
        &BTreeMap::new(),
        &ids(&["a"]),
        &[entry(&[Facet::Exit], &["gone"])],
    );
    assert_eq!(v.unknown, vec![(1, "gone".to_owned())]);
    assert!(!v.is_clean());
}

#[test]
fn a_clean_pass_with_a_fully_exercised_list_is_clean() {
    let found = BTreeMap::from([("a".to_owned(), vec![mismatch(Facet::Views)])]);
    let v = judge(&found, &ids(&["a", "b"]), &[entry(&[Facet::Views], &["a"])]);
    assert!(v.is_clean(), "{}", v.render());
    assert_eq!(v.excused, 1);
}

#[test]
fn an_entry_without_a_justification_is_refused() {
    let text = "[[difference]]\nfacets = [\"stdout\"]\ncases = [\"a\"]\nwhy = \"because\"\n";
    let refused = std::panic::catch_unwind(|| differences::parse(text, "inline"));
    assert!(refused.is_err(), "a one-word justification was accepted");
    let text = "[[difference]]\nfacets = [\"stdin\"]\ncases = [\"a\"]\nwhy = \"a justification long enough to pass\"\n";
    let refused = std::panic::catch_unwind(|| differences::parse(text, "inline"));
    assert!(refused.is_err(), "an unknown facet was accepted");
}

// ── the port ────────────────────────────────────────────────────────────────

/// The harness itself: the Python engine against `keyless hook`.
///
/// Until the Rust engine exists this fails by name, never vacuously, when run
/// with `--ignored`; `the_parity_pass_is_not_left_pending` fails the moment the
/// verb exists while this is still ignored.
#[test]
#[ignore = "pending L2: `keyless hook` does not exist yet (ADR 0006). \
            Remove this once it does; the_parity_pass_is_not_left_pending enforces that"]
fn python_against_keyless_hook_agrees_on_every_corpus() {
    assert!(
        keyless_hook_exists(),
        "PARITY HARNESS: `keyless hook` does not exist in {}. The Rust engine of ADR 0006 \
         has not landed, so nothing was compared.",
        keyless_bin().display()
    );
    let corpus = load();
    let entries = differences::load(&corpus_dir().join("differences.toml"));
    let run = pass(
        &corpus,
        "port",
        &Engine::Python,
        &Engine::Keyless(keyless_bin()),
        &every,
    );
    eprintln!("parity: {}", report(&run));
    let verdict = judge(&run.mismatches, &all_ids(&corpus), &entries);
    eprintln!(
        "parity: {} differences excused by differences.toml",
        verdict.excused
    );
    assert!(verdict.is_clean(), "PARITY FAILED\n{}", verdict.render());
}

/// A test-only check that always panics, registered first, costs that check
/// alone: every case gets the verdict, messages and rows it gets without it,
/// plus that check's `error` row.
#[test]
#[ignore = "pending L2: needs the Rust engine and its panicking test check (ADR 0006). \
            Remove this once they exist; the_parity_pass_is_not_left_pending enforces that"]
fn a_panicking_check_costs_that_check_alone() {
    assert!(
        keyless_hook_exists(),
        "PANIC ISOLATION: `keyless hook` does not exist in {}, so nothing was tested.",
        keyless_bin().display()
    );
    let corpus = load();
    let bin = keyless_bin();
    let probe = Engine::KeylessWith(bin.clone(), vec![(PANIC_PROBE_ENV.into(), "1".into())]);
    let run = pass(&corpus, "panic", &Engine::Keyless(bin), &probe, &every);
    let mut failures = Vec::new();
    for (id, (plain, probed)) in &run.observations {
        let (errors, rest): (Vec<_>, Vec<_>) = probed.rows.iter().cloned().partition(|row| {
            row.get("check").and_then(|c| c.as_str()) == Some(PANIC_PROBE_CHECK)
                && row.get("verdict").and_then(|v| v.as_str()) == Some("error")
        });
        let same = plain.exit == probed.exit
            && plain.stdout == probed.stdout
            && plain.views == probed.views
            && plain.rows == rest;
        if !same || errors.len() != 1 {
            failures.push(format!(
                "{id}: {} error rows, same otherwise: {same}",
                errors.len()
            ));
        }
    }
    assert_eq!(run.exercised.cases, corpus.len());
    assert!(
        failures.is_empty(),
        "PANIC ISOLATION FAILED on {} cases:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The two tests above are ignored only while there is nothing to run them
/// against. The moment the verb exists, this fails until they are un-ignored.
#[test]
fn the_parity_pass_is_not_left_pending() {
    if keyless_hook_exists() {
        panic!(
            "`keyless hook` now exists: remove #[ignore] from \
             python_against_keyless_hook_agrees_on_every_corpus and \
             a_panicking_check_costs_that_check_alone in tests/hook_parity.rs, and restore \
             IGNORED_EXACTLY in scripts/verify.sh"
        );
    }
    eprintln!("PENDING L2: `keyless hook` does not exist yet; the parity pass is ignored");
}
