//! Every call the parity corpora make into the ported modules, recorded inside
//! the Python engine and replayed through the Rust port in the same tree.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

use super::Tally;
use super::python::pyside;
use super::replay::{answer, host_of};
use crate::hook_parity_support::corpus::{Case, Corpus};
use crate::hook_parity_support::engine::{Engine, observe};
use crate::hook_parity_support::workspace::Workspace;

/// Python's answer in a record: the record without its context.
fn python_answer(row: &Value) -> Value {
    let mut answer = serde_json::Map::new();
    for key in ["result", "raised"] {
        if let Some(v) = row.get(key) {
            answer.insert(key.to_owned(), v.clone());
        }
    }
    Value::Object(answer)
}

fn workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 12)
}

/// Run the recording engine on every case, replaying each case's calls while
/// its tree is still standing.
pub fn replay_corpus(corpus: &Corpus) -> (Tally, usize) {
    let ws = Workspace::new(corpus, "paths");
    let records = ws.root.join("records");
    std::fs::create_dir_all(&records).expect("mkdir records");
    let cases: Vec<&Case> = corpus.cases().collect();
    let next = AtomicUsize::new(0);
    let tally = Mutex::new(Tally::default());
    std::thread::scope(|scope| {
        for _ in 0..workers() {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(case) = cases.get(n) else { break };
                    let file = records.join(format!("{n}.jsonl"));
                    let engine = Engine::Script(
                        pyside(),
                        vec![(
                            "KEYLESS_PATHS_RECORD".to_owned(),
                            file.to_string_lossy().into_owned(),
                        )],
                    );
                    let dirs = ws.case_dirs(n, case, corpus);
                    let _ = observe(&engine, case, &ws, &dirs);
                    let text = std::fs::read_to_string(&file).unwrap_or_default();
                    let mut local = Tally::default();
                    for line in text.lines() {
                        let row: Value = serde_json::from_str(line).unwrap_or_else(|e| {
                            panic!("{}: a record does not parse: {e}", case.id)
                        });
                        if row.get("unrepresentable").is_some() {
                            local.unrepresentable += 1;
                            continue;
                        }
                        let function = row["fn"].as_str().unwrap_or_default().to_owned();
                        let args = row["args"].as_array().cloned().unwrap_or_default();
                        let rust = answer(&function, &args, &host_of(&row));
                        local.compare(
                            &case.id,
                            &function,
                            &row["args"],
                            &python_answer(&row),
                            rust,
                        );
                    }
                    let mut all = tally.lock().expect("a worker panicked");
                    for (k, v) in local.per_function {
                        *all.per_function.entry(k).or_default() += v;
                    }
                    all.disagreements.extend(local.disagreements);
                    all.unrepresentable += local.unrepresentable;
                }
            });
        }
    });
    (tally.into_inner().expect("a worker panicked"), cases.len())
}
