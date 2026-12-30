//! The engine's rules, each against test-only checks.
//!
//! debt: every engine rule's test in one file, which is one responsibility today.
//!       Upgrade trigger: a rule is added to `super`, or the code count passes 300.

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Map, Value, json};

use super::{Context, evaluate};
use crate::hook::adapter::Capabilities;
use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::decisions::{Row, Sink};
use crate::hook::event::Event;
use crate::hook::pyos::Raised;
use crate::hook::registry::{Check, Tier};
use crate::hook::verdict::{Opinion, Verdict};

#[derive(Default)]
struct Rows(RefCell<Vec<Row>>);

impl Sink for Rows {
    fn record(&self, row: &Row) {
        self.0.borrow_mut().push(row.clone());
    }
}

impl Rows {
    fn seen(&self) -> Vec<(String, &'static str, &'static str)> {
        self.0
            .borrow()
            .iter()
            .map(|r| (r.check.clone(), r.verdict, r.mode))
            .collect()
    }
}

const SESSION: &str = "s";

fn call(event: Event) -> Call {
    Call {
        event,
        tool: "Bash".into(),
        kind: ToolKind::Shell,
        input: json!({"command": "x", "keep": 1})
            .as_object()
            .unwrap()
            .clone(),
        command: "x".into(),
        file_path: String::new(),
        content: String::new(),
        cwd: "/w".into(),
        session_id: SESSION.into(),
        permission_mode: String::new(),
        response: Value::Null,
    }
}

fn detail(note: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("note".into(), Value::String(note.into()));
    m
}

fn deny(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    Ok(Some(Opinion::Deny {
        message: "denied".into(),
        detail: detail("d"),
    }))
}
fn deny_two(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    Ok(Some(Opinion::Deny {
        message: "second".into(),
        detail: Map::new(),
    }))
}
fn warn(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    Ok(Some(Opinion::Warn {
        message: "careful".into(),
        detail: detail("w"),
    }))
}
fn rewrite(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    let mut fields = Map::new();
    fields.insert("command".into(), json!("y"));
    fields.insert("b".into(), json!(2));
    Ok(Some(Opinion::Rewrite {
        message: "rewrote".into(),
        fields,
    }))
}
fn rewrite_again(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    let mut fields = Map::new();
    fields.insert("command".into(), json!("z"));
    Ok(Some(Opinion::Rewrite {
        message: "again".into(),
        fields,
    }))
}
fn silent(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    Ok(None)
}
fn empty_message(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    Ok(Some(Opinion::Deny {
        message: String::new(),
        detail: Map::new(),
    }))
}
fn panics(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    panic!("a check that panics")
}

static AFTER_DENY: AtomicUsize = AtomicUsize::new(0);
fn counts(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    AFTER_DENY.fetch_add(1, Ordering::SeqCst);
    Ok(None)
}

fn row(id: &'static str, tier: Tier, run: crate::hook::registry::Run) -> Check {
    Check {
        id,
        event: Event::PreToolUse,
        tier,
        run,
    }
}

fn run_with(checks: &[Check], observe: bool, rewrite: bool, event: Event) -> (Verdict, Rows) {
    let rows = Rows::default();
    let verdict = evaluate(
        &call(event),
        &Config::default(),
        &Context {
            observe,
            capabilities: Capabilities { rewrite },
            checks,
            log: &rows,
        },
    );
    (verdict, rows)
}

fn run(checks: &[Check]) -> (Verdict, Rows) {
    run_with(checks, false, true, Event::PreToolUse)
}

fn proceed(updated: Value, context: &[&str]) -> Verdict {
    Verdict::Proceed {
        updated: updated.as_object().unwrap().clone(),
        context: context.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[test]
fn the_first_deny_wins_and_nothing_after_it_runs() {
    let before = AFTER_DENY.load(Ordering::SeqCst);
    let (verdict, rows) = run(&[
        row("A", Tier::Warn, warn),
        row("B", Tier::Block, deny),
        row("C", Tier::Block, counts),
        row("D", Tier::Block, deny_two),
    ]);
    assert_eq!(
        verdict,
        Verdict::Deny {
            reason: "denied".into()
        }
    );
    assert_eq!(
        AFTER_DENY.load(Ordering::SeqCst),
        before,
        "a check after the deny ran"
    );
    assert_eq!(
        rows.seen(),
        vec![
            ("A".into(), "warn", "enforce"),
            ("B".into(), "deny", "enforce")
        ]
    );
    assert_eq!(rows.0.borrow()[1].detail, Some(detail("d")));
}

#[test]
fn with_no_opinion_the_verdict_is_silent_and_nothing_is_recorded() {
    let (verdict, rows) = run(&[
        row("A", Tier::Block, silent),
        row("B", Tier::Block, empty_message),
    ]);
    assert_eq!(verdict, Verdict::silent());
    assert!(rows.seen().is_empty());
}

#[test]
fn a_deny_from_a_tier_that_cannot_block_is_advice() {
    for tier in [Tier::Rewrite, Tier::Warn] {
        let (verdict, rows) = run(&[row("A", tier, deny)]);
        assert_eq!(verdict, proceed(json!({}), &["denied"]));
        assert_eq!(rows.seen(), vec![("A".into(), "warn", "enforce")]);
    }
}

#[test]
fn a_rewrite_from_a_warn_check_is_dropped_without_a_row() {
    let (verdict, rows) = run(&[row("A", Tier::Warn, rewrite)]);
    assert_eq!(verdict, Verdict::silent());
    assert!(rows.seen().is_empty());
}

#[test]
fn a_rewrite_is_honoured_from_block_and_rewrite_and_later_fields_win() {
    let (verdict, rows) = run(&[
        row("A", Tier::Rewrite, rewrite),
        row("B", Tier::Block, rewrite_again),
    ]);
    assert_eq!(
        verdict,
        proceed(json!({"command": "z", "b": 2}), &["rewrote", "again"])
    );
    assert_eq!(
        rows.seen(),
        vec![
            ("A".into(), "rewrite", "enforce"),
            ("B".into(), "rewrite", "enforce")
        ]
    );
    assert_eq!(
        rows.0.borrow()[0]
            .detail
            .as_ref()
            .map(|d| d["fields"].clone()),
        Some(json!(["b", "command"]))
    );
}

#[test]
fn an_observe_check_records_and_never_acts() {
    let (verdict, rows) = run(&[
        row("A", Tier::Observe, deny),
        row("B", Tier::Observe, rewrite),
        row("C", Tier::Warn, warn),
    ]);
    assert_eq!(
        verdict,
        proceed(
            json!({}),
            &[
                "[observe] A would block this call.\n\ndenied",
                "[observe] B would rewrite this call.\n\nrewrote",
                "careful",
            ]
        )
    );
    assert_eq!(
        rows.seen(),
        vec![
            ("A".into(), "deny", "observe"),
            ("B".into(), "rewrite", "observe"),
            ("C".into(), "warn", "enforce"),
        ]
    );
}

#[test]
fn session_observe_mode_records_every_block_and_rewrite() {
    let (verdict, rows) = run_with(
        &[
            row("A", Tier::Block, deny),
            row("B", Tier::Block, rewrite),
            row("C", Tier::Warn, warn),
        ],
        true,
        true,
        Event::PreToolUse,
    );
    assert_eq!(
        verdict,
        proceed(
            json!({}),
            &[
                "[observe] A would block this call.\n\ndenied",
                "[observe] B would rewrite this call.\n\nrewrote",
                "careful",
            ]
        )
    );
    assert_eq!(
        rows.seen(),
        vec![
            ("A".into(), "deny", "observe"),
            ("B".into(), "rewrite", "observe"),
            ("C".into(), "warn", "observe"),
        ]
    );
}

#[test]
fn an_agent_that_cannot_rewrite_gets_a_deny_with_the_rewrites_message() {
    for tier in [Tier::Block, Tier::Rewrite] {
        let (verdict, rows) = run_with(
            &[row("A", tier, rewrite), row("B", Tier::Block, deny)],
            false,
            false,
            Event::PreToolUse,
        );
        assert_eq!(
            verdict,
            Verdict::Deny {
                reason: "rewrote".into()
            }
        );
        assert_eq!(rows.seen(), vec![("A".into(), "deny", "enforce")]);
        let detail = rows.0.borrow()[0].detail.clone().unwrap();
        assert_eq!(
            Value::Object(detail),
            json!({"fields": ["b", "command"], "unrewritable": true})
        );
    }
}

#[test]
fn a_panicking_check_costs_that_check_alone() {
    let (verdict, rows) = run(&[
        row("P", Tier::Block, panics),
        row("A", Tier::Warn, warn),
        row("B", Tier::Block, deny),
    ]);
    assert_eq!(
        verdict,
        Verdict::Deny {
            reason: "denied".into()
        }
    );
    assert_eq!(
        rows.seen(),
        vec![
            ("P".into(), "error", "enforce"),
            ("A".into(), "warn", "enforce"),
            ("B".into(), "deny", "enforce"),
        ]
    );
    let error = rows.0.borrow()[0].clone();
    assert_eq!(
        (
            error.tool.as_str(),
            error.session.as_str(),
            error.cwd.as_str()
        ),
        ("", "", "")
    );
    assert_eq!(error.detail, None);
}

fn raises(_: &Call, _: &Config) -> Result<Option<Opinion>, Raised> {
    Err(Raised("ValueError: embedded null byte"))
}

#[test]
fn a_check_that_raises_fails_alone_as_a_panicking_one_does() {
    let (verdict, rows) = run(&[
        row("R", Tier::Block, raises),
        row("A", Tier::Warn, warn),
        row("B", Tier::Block, deny),
    ]);
    assert_eq!(
        verdict,
        Verdict::Deny {
            reason: "denied".into()
        }
    );
    assert_eq!(
        rows.seen(),
        vec![
            ("R".into(), "error", "enforce"),
            ("A".into(), "warn", "enforce"),
            ("B".into(), "deny", "enforce"),
        ]
    );
    let error = rows.0.borrow()[0].clone();
    assert_eq!(error.detail, None, "a raise leaves nothing from the call");
    assert_eq!(error.tool, "");
}

#[test]
fn only_the_calls_events_checks_run() {
    const POST: &str = "POST";
    let post = Check {
        id: POST,
        event: Event::PostToolUse,
        tier: Tier::Block,
        run: deny,
    };
    let (verdict, rows) = run(&[post]);
    assert_eq!(verdict, Verdict::silent());
    assert!(rows.seen().is_empty());
    let (verdict, _) = run_with(&[post], false, true, Event::PostToolUse);
    assert_eq!(
        verdict,
        Verdict::Deny {
            reason: "denied".into()
        }
    );
}
