//! The isolated filesystem a case runs in: the fixture trees, built once, and a
//! per-case home and state directory both engines share in turn.
//!
//! Both engines must see the SAME paths, because a path is part of what they
//! print (a view's location, a refused file's name, a decision row's `cwd`). So
//! a case's directory is built, the first engine runs, the directory is rebuilt
//! from scratch at the same place, and the second engine runs.

use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::corpus::{Case, Corpus, Tree, unpack};

/// The root every case and tree lives under. Removed on drop.
pub struct Workspace {
    pub root: PathBuf,
    trees: BTreeMap<String, PathBuf>,
}

/// The paths one case runs against.
pub struct CaseDirs {
    pub dir: PathBuf,
    pub state: PathBuf,
    pub home: PathBuf,
    pub tmp: PathBuf,
}

pub fn b64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        let value = ALPHABET
            .iter()
            .position(|&c| c == byte)
            .unwrap_or_else(|| panic!("PARITY CORPUS CORRUPT: {byte:#x} is not base64"));
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

impl Workspace {
    /// Build every tree the corpus holds.
    pub fn new(corpus: &Corpus, tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("kl-parity-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("t")).expect("cannot create the parity workspace");
        std::fs::create_dir_all(base.join("c")).expect("cannot create the parity workspace");
        std::fs::create_dir_all(base.join("tmpbase")).expect("cannot create the parity workspace");
        let trees = corpus
            .trees
            .keys()
            .map(|id| (id.clone(), base.join("t").join(id)))
            .collect();
        let ws = Workspace { root: base, trees };
        for tree in corpus.trees.values() {
            let at = ws.trees[&tree.id].clone();
            ws.materialise(tree, &at);
        }
        ws
    }

    /// Replace every placeholder in `text`. `self_root` expands `@SELF@`.
    pub fn expand(&self, text: &str, dirs: Option<&CaseDirs>, self_root: Option<&Path>) -> String {
        if !text.contains('@') {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find('@') {
            out.push_str(&rest[..at]);
            let tail = &rest[at + 1..];
            let Some(end) = tail.find('@') else {
                out.push_str(&rest[at..]);
                return out;
            };
            let token = &tail[..end];
            match self.resolve(token, dirs, self_root) {
                Some(value) => {
                    out.push_str(&value);
                    rest = &tail[end + 1..];
                }
                None => {
                    out.push('@');
                    rest = tail;
                }
            }
        }
        out.push_str(rest);
        out
    }

    fn resolve(
        &self,
        token: &str,
        dirs: Option<&CaseDirs>,
        self_root: Option<&Path>,
    ) -> Option<String> {
        let path = |p: &Path| p.to_string_lossy().into_owned();
        let real = |p: &Path| {
            std::fs::canonicalize(p)
                .map(|c| path(&c))
                .unwrap_or_else(|_| path(p))
        };
        if let Some(id) = token.strip_prefix("TREE:") {
            return self.trees.get(id).map(|p| path(p));
        }
        if let Some(id) = token.strip_prefix("TREENAME:") {
            return self.trees.contains_key(id).then(|| id.to_owned());
        }
        if let Some(id) = token.strip_prefix("REALTREE:") {
            return self.trees.get(id).map(|p| real(p));
        }
        match token {
            "SELF" => self_root.map(path),
            "STATE" => dirs.map(|d| path(&d.state)),
            "HOME" => dirs.map(|d| path(&d.home)),
            "REPO" => Some(env!("CARGO_MANIFEST_DIR").to_owned()),
            "TMPBASE" => Some(path(&self.root.join("tmpbase"))),
            _ => None,
        }
    }

    fn materialise(&self, tree: &Tree, at: &Path) {
        std::fs::create_dir_all(at).expect("cannot create a tree root");
        let mut modes = Vec::new();
        for entry in &tree.entries {
            let target = at.join(&entry.path);
            match entry.kind.as_str() {
                "dir" => {
                    std::fs::create_dir_all(&target).expect("cannot create a tree dir");
                    modes.push((target, entry.mode));
                }
                "file" => {
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent).expect("cannot create a tree dir");
                    }
                    let bytes = match (&entry.text, &entry.runs, &entry.b64) {
                        (Some(text), _, _) => self.expand(text, None, Some(at)).into_bytes(),
                        (None, Some(runs), _) => {
                            self.expand(&unpack(runs), None, Some(at)).into_bytes()
                        }
                        (None, None, Some(b64)) => b64_decode(b64),
                        (None, None, None) => Vec::new(),
                    };
                    std::fs::write(&target, bytes).expect("cannot write a tree file");
                    modes.push((target, entry.mode));
                }
                "symlink" => {
                    let to = self.expand(entry.target.as_deref().unwrap_or(""), None, Some(at));
                    let _ = symlink(to, &target);
                }
                other => panic!("PARITY CORPUS CORRUPT: tree {} has a {other}", tree.id),
            }
        }
        // Modes last and deepest first, so a read-only directory is filled
        // before it is closed.
        modes.push((at.to_path_buf(), tree.mode));
        modes.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
        for (path, mode) in modes {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
        }
    }

    /// A fresh directory for case `n`, rebuilt from nothing on every call.
    pub fn case_dirs(&self, n: usize, case: &Case, corpus: &Corpus) -> CaseDirs {
        let dir = self.root.join("c").join(n.to_string());
        reset(&dir);
        let dirs = CaseDirs {
            state: dir.join("s"),
            home: dir.join("h"),
            tmp: dir.join("x"),
            dir,
        };
        std::fs::create_dir_all(&dirs.home).expect("cannot create a case home");
        std::fs::create_dir_all(&dirs.tmp).expect("cannot create a case tmp");
        match &case.state_tree {
            Some(id) => self.materialise(&corpus.trees[id], &dirs.state),
            None => std::fs::create_dir_all(&dirs.state).expect("cannot create a case state"),
        }
        dirs
    }
}

/// Remove a directory, re-opening read-only directories first.
fn reset(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+rwx"])
        .arg(dir)
        .status();
    std::fs::remove_dir_all(dir).expect("cannot reset a case directory");
}

impl Drop for Workspace {
    fn drop(&mut self) {
        reset(&self.root);
    }
}
