//! The corpus: the cases `hooks/tests/export_corpus.py` wrote, and the fixture
//! trees they name.
//!
//! Loading refuses rather than shrinks. A source file that is missing, empty or
//! holds a line that does not parse is a harness that would compare two engines
//! on less than it claims, and that reads exactly like a pass.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Join run-length pieces back into the text they stand for.
pub fn unpack(runs: &[(String, usize)]) -> String {
    runs.iter()
        .map(|(piece, count)| piece.repeat(*count))
        .collect()
}

/// Where the committed corpus lives.
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/hook_parity")
}

/// One recorded hook call.
#[derive(Debug, Clone, Deserialize)]
pub struct Case {
    pub id: String,
    pub source: String,
    pub site: String,
    /// The payload as text, with placeholders. Absent when it is not UTF-8.
    #[serde(default)]
    pub stdin: Option<String>,
    /// The payload as run-length pieces, when it holds a long run of one
    /// character: `[piece, count]`, with placeholders.
    #[serde(default)]
    pub stdin_runs: Option<Vec<(String, usize)>>,
    /// The payload as base64, when it is not UTF-8. Carries no placeholders.
    #[serde(default)]
    pub stdin_b64: Option<String>,
    /// Environment overrides the test made, with placeholders.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// A `hooks.json` the case runs under, with placeholders.
    #[serde(default)]
    pub hooks_json: Option<String>,
    /// Every tree a placeholder in this case names.
    #[serde(default)]
    pub trees: Vec<String>,
    /// What the battery's own run of this call returned, where the battery
    /// read it: `{"kind": "deny"|"rewrite"|"warn"|"silent"|…, "exit": 0}`.
    #[serde(default)]
    pub observed: Option<serde_json::Value>,
    /// The tree the case's state directory starts as, when the test supplied one.
    #[serde(default)]
    pub state_tree: Option<String>,
}

/// One entry of a fixture tree.
#[derive(Debug, Clone, Deserialize)]
pub struct Entry {
    pub path: String,
    pub kind: String,
    pub mode: u32,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub runs: Option<Vec<(String, usize)>>,
    #[serde(default)]
    pub b64: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

/// A directory a case depends on, content-addressed.
#[derive(Debug, Clone, Deserialize)]
pub struct Tree {
    pub id: String,
    pub mode: u32,
    pub entries: Vec<Entry>,
}

/// Every case of every source, and every tree.
pub struct Corpus {
    pub sources: BTreeMap<String, Vec<Case>>,
    pub trees: BTreeMap<String, Tree>,
}

impl Corpus {
    pub fn cases(&self) -> impl Iterator<Item = &Case> {
        self.sources.values().flatten()
    }

    pub fn len(&self) -> usize {
        self.sources.values().map(Vec::len).sum()
    }
}

/// The two committed sources. Each must exist and hold cases.
pub const COMMITTED: [&str; 2] = ["battery", "generated"];
/// The recorded source, local only. Read when present.
pub const RECORDED: &str = "recorded";

fn read_lines<T: for<'de> Deserialize<'de>>(path: &Path) -> Vec<T> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| {
        panic!(
            "PARITY CORPUS MISSING: {} cannot be read ({error}). \
             Run `python3 hooks/tests/export_corpus.py`.",
            path.display()
        )
    });
    text.lines()
        .enumerate()
        .map(|(n, line)| {
            serde_json::from_str(line).unwrap_or_else(|error| {
                panic!(
                    "PARITY CORPUS CORRUPT: {} line {} does not parse ({error})",
                    path.display(),
                    n + 1
                )
            })
        })
        .collect()
}

/// Load the corpus in `dir`. Panics, by file name, on anything short of whole.
pub fn load(dir: &Path) -> Corpus {
    let mut sources = BTreeMap::new();
    for name in COMMITTED {
        let cases: Vec<Case> = read_lines(&dir.join(format!("{name}.jsonl")));
        assert!(
            !cases.is_empty(),
            "PARITY CORPUS EMPTY: {name}.jsonl holds no case"
        );
        sources.insert(name.to_owned(), cases);
    }
    let recorded = dir.join(format!("{RECORDED}.jsonl"));
    if recorded.exists() {
        sources.insert(RECORDED.to_owned(), read_lines(&recorded));
    }
    let trees: BTreeMap<String, Tree> = read_lines::<Tree>(&dir.join("trees.jsonl"))
        .into_iter()
        .map(|t| (t.id.clone(), t))
        .collect();
    let corpus = Corpus { sources, trees };
    for case in corpus.cases() {
        assert!(
            case.stdin.is_some() || case.stdin_runs.is_some() || case.stdin_b64.is_some(),
            "PARITY CORPUS CORRUPT: case {} has no stdin",
            case.id
        );
        for tree in case.trees.iter().chain(case.state_tree.iter()) {
            assert!(
                corpus.trees.contains_key(tree),
                "PARITY CORPUS CORRUPT: case {} names tree {tree}, which trees.jsonl lacks",
                case.id
            );
        }
    }
    corpus
}
