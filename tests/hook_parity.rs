//! The differential parity harness of ADR 0006.
//!
//! `python3 hooks/keyless_engine.py` and `keyless hook <event> --agent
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
use hook_parity_support::{Pass, limits, pass};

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
/// The debug-build switch that aborts the engine at the top of its check loop,
/// which is how the isolation pass tells a case that reaches the checks from one
/// that never does.
const REACH_PROBE_ENV: &str = "KEYLESS_TEST_PANIC";
const REACH_PROBE_SITE: &str = "hook-engine";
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
        "{} cases {:?}; the reference engine wrote stdout on {}, decision rows on {}, views on {}; \
         the heaviest case spent {:?} of CPU against a {}s budget, and the longest took {:?} on \
         the wall against a {:?} backstop; ended by the harness: {:?}",
        e.cases,
        e.per_source,
        e.stdout,
        e.rows,
        e.views,
        e.heaviest_cpu,
        limits::CPU_BUDGET_SECS,
        e.longest_wall,
        limits::BACKSTOP,
        e.ended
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
        "{seed} seed: caught on {} of {} sampled cases; {}",
        caught.len(),
        run.exercised.cases,
        report(&run)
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

/// The case the hang controls run on: one the Python engine answers at once.
const HANG_CASE: &str = "battery/test_failopen._child_cpu#a1f82a5f0c40";

/// A hung engine is ended by the arm meant for it, and reported as a timeout
/// on the exit facet and on nothing else.
fn a_hang_is_a_timeout(seed: &str, engine: &Engine, ended_by: &str) {
    let corpus = load();
    let run = pass(&corpus, seed, &Engine::Python, engine, &|c: &Case| {
        c.id == HANG_CASE
    });
    assert_eq!(run.exercised.cases, 1, "the hang control's case is gone");
    let (plain, hung) = &run.observations[HANG_CASE];
    assert_eq!(
        plain.exit,
        ExitClass::Zero,
        "{HANG_CASE} no longer answers at once"
    );
    assert_eq!(
        hung.exit,
        ExitClass::Timeout,
        "the {seed} seed was not ended as a timeout; stderr: {}",
        hung.stderr
    );
    assert_eq!(
        hung.cost.ended_by,
        Some(ended_by),
        "the {seed} seed was ended by the wrong arm"
    );
    let facets: Vec<Facet> = run.mismatches[HANG_CASE].iter().map(|m| m.facet).collect();
    assert_eq!(
        facets,
        [Facet::Exit],
        "the {seed} seed was reported on {facets:?}"
    );
}

#[test]
fn an_engine_that_hangs_spending_nothing_is_a_timeout() {
    // Its own short backstop, so the control proves the arm without waiting
    // out the real one; the hung engine never finishes either way.
    let Engine::Script(script, env) = seeded("stall") else {
        unreachable!("seeded is a script engine")
    };
    let engine = Engine::ScriptWithin(script, env, std::time::Duration::from_secs(5));
    a_hang_is_a_timeout("stall", &engine, "backstop");
}

#[test]
fn an_engine_that_spins_on_its_cpu_budget_is_a_timeout() {
    a_hang_is_a_timeout("spin", &seeded("spin"), "cpu budget");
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

/// The ids of the checks the Rust registry carries.
fn ported() -> BTreeSet<&'static str> {
    keyless::hook::registry::CHECKS
        .iter()
        .map(|c| c.id)
        .collect()
}

/// Every check an observation names: the `check` of each decision row, and each
/// `[KL-…]` a message on stdout opens with. Both, because a call whose decision
/// log cannot be written still answers, and its answer still names the check.
fn checks_named(o: &Observation) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = o
        .rows
        .iter()
        .filter_map(|row| row.get("check").and_then(|c| c.as_str()))
        .map(str::to_owned)
        .collect();
    let text = match &o.stdout {
        Stdout::Empty => String::new(),
        Stdout::Json(value) => value.to_string(),
        Stdout::Raw(raw) => raw.clone(),
    };
    let mut rest = text.as_str();
    while let Some(at) = rest.find("[KL-") {
        let tail = &rest[at + 1..];
        match tail.find(']') {
            Some(end) => {
                out.insert(tail[..end].to_owned());
                rest = &tail[end..];
            }
            None => break,
        }
    }
    out
}

/// The port pass split in two: the cases whose Python decision rows name only
/// ported checks, which are compared, and every other case, which is pending
/// and counted against each unported check it names.
struct Split {
    compared: BTreeMap<String, Vec<Mismatch>>,
    compared_cases: usize,
    pending: BTreeMap<String, usize>,
    pending_cases: usize,
}

fn split(run: &Pass, ported: &BTreeSet<&str>) -> Split {
    let mut out = Split {
        compared: BTreeMap::new(),
        compared_cases: 0,
        pending: BTreeMap::new(),
        pending_cases: 0,
    };
    for (id, (python, _)) in &run.observations {
        let unported: BTreeSet<String> = checks_named(python)
            .into_iter()
            .filter(|check| !ported.contains(check.as_str()))
            .collect();
        if unported.is_empty() {
            out.compared_cases += 1;
            if let Some(found) = run.mismatches.get(id) {
                out.compared.insert(id.clone(), found.clone());
            }
        } else {
            out.pending_cases += 1;
            for check in unported {
                *out.pending.entry(check).or_default() += 1;
            }
        }
    }
    out
}

/// What every port pass prints, whatever it found: one line per unported check
/// with the cases it holds pending, and the pending total. A pending case is
/// never agreement, so this is said on every run, zero included.
fn pending_report(
    pending: &BTreeMap<String, usize>,
    pending_cases: usize,
    compared: usize,
) -> String {
    let mut out = String::new();
    for (check, cases) in pending {
        out.push_str(&format!(
            "parity: PENDING {check}: {cases} cases (not ported)\n"
        ));
    }
    out.push_str(&format!(
        "parity: pending total: {pending_cases} cases not compared; {compared} cases compared. \
         The flip requires a pending total of zero (ADR 0006)."
    ));
    out
}

#[test]
fn the_pending_total_is_reported_on_every_run() {
    let none = pending_report(&BTreeMap::new(), 0, 12);
    assert!(
        none.contains("pending total: 0 cases not compared; 12 cases compared"),
        "{none}"
    );
    let mut pending = BTreeMap::new();
    pending.insert("KL-FILE".to_owned(), 3);
    pending.insert("KL-VAULT".to_owned(), 2);
    let some = pending_report(&pending, 4, 9);
    assert!(some.contains("PENDING KL-FILE: 3 cases"), "{some}");
    assert!(some.contains("PENDING KL-VAULT: 2 cases"), "{some}");
    assert!(
        some.contains("pending total: 4 cases not compared; 9 cases compared"),
        "{some}"
    );
}

#[test]
fn a_pending_case_is_never_counted_as_agreement() {
    use serde_json::json;
    let obs = |rows: Vec<serde_json::Value>| Observation {
        exit: ExitClass::Zero,
        stdout: Stdout::Empty,
        rows,
        views: BTreeMap::new(),
        stderr: String::new(),
        cost: Default::default(),
    };
    let mut run = Pass {
        mismatches: BTreeMap::new(),
        exercised: Default::default(),
        observations: BTreeMap::new(),
    };
    run.observations
        .insert("silent".into(), (obs(vec![]), obs(vec![])));
    run.observations.insert(
        "fired".into(),
        (
            obs(vec![json!({"check": "KL-FILE", "verdict": "deny"})]),
            obs(vec![]),
        ),
    );
    run.mismatches
        .insert("fired".into(), vec![mismatch(Facet::Rows)]);
    // A deny whose decision log could not be written names its check on
    // stdout alone.
    let mut unlogged = obs(vec![]);
    unlogged.stdout = Stdout::Json(json!({"hookSpecificOutput": {
        "permissionDecisionReason": "[KL-FILE] .env matched"}}));
    run.observations
        .insert("unlogged".into(), (unlogged, obs(vec![])));
    run.mismatches
        .insert("unlogged".into(), vec![mismatch(Facet::Stdout)]);
    let none: BTreeSet<&str> = BTreeSet::new();
    let s = split(&run, &none);
    assert_eq!((s.compared_cases, s.pending_cases), (1, 2));
    assert!(
        s.compared.is_empty(),
        "a pending case's mismatch reached the comparison"
    );
    assert_eq!(s.pending.get("KL-FILE"), Some(&2));
    let with_file: BTreeSet<&str> = ["KL-FILE"].into_iter().collect();
    let s = split(&run, &with_file);
    assert_eq!((s.compared_cases, s.pending_cases), (3, 0));
    assert_eq!(
        s.compared.len(),
        2,
        "a ported check's mismatch must be compared"
    );
}

/// The harness itself: the Python engine against `keyless hook`, over the cases
/// whose Python decision names only ported checks. Every other case is pending,
/// reported on every run, and never counted as agreement.
#[test]
fn python_against_keyless_hook_agrees_on_every_corpus() {
    assert!(
        keyless_hook_exists(),
        "PARITY HARNESS: `keyless hook` does not exist in {}, so nothing was compared.",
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
    let ported = ported();
    let s = split(&run, &ported);
    eprintln!(
        "{}",
        pending_report(&s.pending, s.pending_cases, s.compared_cases)
    );
    assert_eq!(s.compared_cases + s.pending_cases, corpus.len());
    assert!(
        s.compared_cases > 0,
        "PARITY HARNESS: every case is pending, so nothing was compared"
    );
    let verdict = judge(&s.compared, &all_ids(&corpus), &entries);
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
fn a_panicking_check_costs_that_check_alone() {
    assert!(
        keyless_hook_exists(),
        "PANIC ISOLATION: `keyless hook` does not exist in {}, so nothing was tested.",
        keyless_bin().display()
    );
    let corpus = load();
    let bin = keyless_bin();
    let probe = Engine::KeylessWith(bin.clone(), vec![(PANIC_PROBE_ENV.into(), "1".into())]);
    let run = pass(
        &corpus,
        "panic",
        &Engine::Keyless(bin.clone()),
        &probe,
        &every,
    );
    // Which cases reach the checks at all: a debug build aborts at the top of
    // the check loop under this switch, so a signal here means the probe ran.
    let reach = Engine::KeylessWith(
        bin.clone(),
        vec![(REACH_PROBE_ENV.into(), REACH_PROBE_SITE.into())],
    );
    let reached = pass(&corpus, "reach", &Engine::Keyless(bin), &reach, &every);
    let by_id: BTreeMap<&str, &Case> = corpus.cases().map(|c| (c.id.as_str(), c)).collect();
    let mut failures = Vec::new();
    let mut with_row = 0;
    for (id, (plain, probed)) in &run.observations {
        let (errors, rest): (Vec<_>, Vec<_>) = probed.rows.iter().cloned().partition(|row| {
            row.get("check").and_then(|c| c.as_str()) == Some(PANIC_PROBE_CHECK)
                && row.get("verdict").and_then(|v| v.as_str()) == Some("error")
        });
        let same = plain.exit == probed.exit
            && plain.stdout == probed.stdout
            && plain.views == probed.views
            && plain.rows == rest;
        // No row is right only where the probe never ran, or where the case
        // supplies the state directory, which is how the fail-open layer makes
        // the decision log unwritable.
        let ran = reached
            .observations
            .get(id)
            .is_some_and(|(_, r)| r.exit == ExitClass::Signal);
        let shaped_state = by_id
            .get(id.as_str())
            .is_some_and(|c| c.state_tree.is_some());
        let rows_ok = match errors.len() {
            1 => {
                with_row += 1;
                true
            }
            0 => !ran || shaped_state,
            _ => false,
        };
        if !same || !rows_ok {
            failures.push(format!(
                "{id}: {} error rows, probe ran: {ran}, same otherwise: {same}; exit {:?} \
                 ended by {:?}, probed exit {:?} ended by {:?}",
                errors.len(),
                plain.exit,
                plain.cost.ended_by,
                probed.exit,
                probed.cost.ended_by
            ));
        }
    }
    assert_eq!(run.exercised.cases, corpus.len());
    eprintln!("panic isolation pass: {}", report(&run));
    eprintln!("reach pass: {}", report(&reached));
    eprintln!(
        "panic isolation: the error row on {with_row} of {} cases; the rest never reached a check \
         or could not write a row",
        corpus.len()
    );
    assert!(
        with_row >= corpus.len() * 9 / 10,
        "PANIC ISOLATION: the probe left its row on only {with_row} of {} cases",
        corpus.len()
    );
    assert!(
        failures.is_empty(),
        "PANIC ISOLATION FAILED on {} cases:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
