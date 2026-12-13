//! Generated calls: a fixed-seed walk over the shapes the path functions have
//! to tell apart, against a fixture tree that holds each kind of file they
//! meet — a credential file, its example, a symlink onto it, a loop, a
//! directory, a dotfile, a name that is not ASCII.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use keyless::hook::config::Config;
use keyless::hook::pyos::Host;
use serde_json::{Value, json};

/// xorshift64*: enough for a fixed walk, and needs no dependency.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// The tree every generated call runs against.
pub struct Tree {
    pub root: PathBuf,
    base: PathBuf,
}

impl Tree {
    pub fn build(tag: &str) -> Tree {
        let base = std::env::temp_dir().join(format!("keyless-paths-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Four levels down, so no candidate's run of `..` climbs out into a
        // temporary directory other tests are writing to while this runs.
        let root = base.join("w/x/y/z");
        std::fs::create_dir_all(&root).expect("mkdir tree");
        // Canonical, so the tree's own spelling holds no symlink of the
        // temporary directory's.
        let root = root.canonicalize().expect("canonical tree");
        for dir in ["hm/.ssh", "sub/deep", "dir.env", "é"] {
            std::fs::create_dir_all(root.join(dir)).expect("mkdir");
        }
        for (file, text) in [
            (".env", "DATABASE_URL=x\nDEBUG=true\n"),
            (".env.example", "DATABASE_URL=\n"),
            ("prod.env", "A=1\r\nB=2\r\n# c\n"),
            (
                "id_rsa",
                "-----BEGIN KEY-----\nabc\ndef\n-----END KEY-----\n",
            ),
            ("cert.pem", "x"),
            ("notes.md", "# hi\n"),
            ("sub/.npmrc", "//registry.example/:_authToken=x\n"),
            ("sub/deep/app.env", "{\"a\": 1, \"b\": {\"c\": 2}}\n"),
            ("hm/.ssh/id_ed25519", "k"),
            ("é/.env", "É=1\n"),
            ("run.sh", "#!/bin/sh\necho hi\n"),
        ] {
            std::fs::write(root.join(file), text).expect("write fixture");
        }
        let _ = symlink(root.join(".env"), root.join("link-env"));
        let _ = symlink("loop-b", root.join("loop-a"));
        let _ = symlink("loop-a", root.join("loop-b"));
        let _ = symlink(root.join("missing"), root.join("dangling"));
        let _ = symlink(root.join("sub"), root.join("sublink"));
        Tree { root, base }
    }

    pub fn path(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }

    pub fn hosts(&self) -> Vec<Host> {
        let root = self.path();
        vec![
            Host {
                home_var: Some(format!("{root}/hm")),
                cwd: Some(root.clone()),
            },
            Host {
                home_var: Some(format!("{root}/hm/")),
                cwd: Some(format!("{root}/sub")),
            },
            // An empty HOME: `~` is `/` to expanduser and nothing to resolve.
            // An unset one would send `~` to this user's real home, which no
            // test here may list; `pyos_tests.rs` covers it on its own.
            Host {
                home_var: Some(String::new()),
                cwd: Some(root),
            },
        ]
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// Pieces a candidate is built from.
fn pieces(root: &str) -> Vec<String> {
    let mut out: Vec<String> = [
        ".env",
        ".env.example",
        "prod",
        ".env.local",
        "*",
        "?",
        "[",
        "]",
        "!",
        "-",
        "[!.]",
        "[a-c]",
        "[z-a]",
        "[]]",
        "~",
        "~/",
        "~root",
        "~nosuchuser/",
        "$HOME",
        "${HOME}",
        "$HOME}",
        "$W",
        "/",
        "//",
        "///",
        "..",
        ".",
        "./",
        "'",
        "\"",
        " ",
        "\t",
        "\u{1c}",
        "\u{a0}",
        "é",
        "==",
        "a",
        "sub",
        "deep",
        "id_*",
        "id_rsa",
        ".pem",
        "cert",
        "link-env",
        "loop-a",
        "dangling",
        "sublink",
        "dir.env",
        "process.env",
        "...process.env",
        ".npmrc",
        "*.env",
        ".*",
        "run.sh",
        "\\",
        "`",
        "notes.md",
        "Dockerfile",
        ".ENV",
        ".Sh",
        "x.yml",
        ".json",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    out.push(root.to_owned());
    out.push(format!("{root}/"));
    out
}

/// One candidate string.
pub fn candidate(rng: &mut Rng, pieces: &[String]) -> String {
    let n = 1 + rng.below(5);
    (0..n).map(|_| rng.pick(pieces).clone()).collect()
}

/// A glob pattern for `allowed` or `protected`.
fn pattern(rng: &mut Rng) -> String {
    let parts = [
        "*", "?", "[", "]", "!", "-", "a", "e", "n", "v", ".", "/", "\\", "[!a]", "[a-]", "[-z]",
        "[]-]", "[!]", "**", "~", "~/", "^", "&", "é", "[é-ê]", "[--0]", "[a-e]", "[m-p]",
        "[!a-e]", "[d-e]", "[t-v]",
    ];
    let n = 1 + rng.below(6);
    (0..n).map(|_| *rng.pick(&parts)).collect()
}

/// Globs shaped like the files in the tree, so a class whose range ends on
/// the very character a name holds there is asked about, not only reached by
/// chance.
const SHAPED_PATTERNS: &[&str] = &[
    ".[d-e]nv",
    "*[t-v]",
    ".e[m-n]v",
    "[!a-e]*",
    "*.p[d-e]m",
    "*.[d-e]nv",
    "id_[r-s]sa",
    "[a-c]ert.pem",
];

fn strings(list: &[Value]) -> Vec<Value> {
    list.to_vec()
}

/// `count` generated calls over `tree`, each with the host it runs under.
pub fn calls(tree: &Tree, count: usize, seed: u64) -> Vec<(String, Value, Host)> {
    let mut rng = Rng::new(seed);
    let root = tree.path();
    let pieces = pieces(&root);
    let hosts = tree.hosts();
    let defaults = Config::default();
    let protected = strings(&defaults.protected);
    let allowed = strings(&defaults.allowed);
    let cwds = [
        root.clone(),
        format!("{root}/sub"),
        String::new(),
        "rel".to_owned(),
    ];
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let host = rng.pick(&hosts).clone();
        let cand = candidate(&mut rng, &pieces);
        let cwd = rng.pick(&cwds).clone();
        let globs = rng.below(4) != 0;
        let (function, args) = match rng.below(10) {
            0 | 1 => ("secretpaths.expansions_spanned", json!([cand, cwd, globs])),
            2 | 3 => (
                "secretpaths.is_protected",
                json!([cand, cwd, protected, allowed, globs]),
            ),
            4 => (
                "secretpaths.is_allowed",
                json!([
                    cand,
                    cwd,
                    [pattern(&mut rng), *rng.pick(SHAPED_PATTERNS)],
                    globs
                ]),
            ),
            5 => ("secretpaths.resolve", json!([cand, cwd])),
            6 => ("scriptpaths.resolve", json!([cand, cwd])),
            7 => (
                *rng.pick(&[
                    "targets.reader_class",
                    "targets.expands",
                    "targets.rewritable",
                ]),
                json!([cand]),
            ),
            8 => (
                "secretpaths.match_sentence",
                json!([
                    [
                        pattern(&mut rng),
                        cand,
                        *rng.pick(&["literal", "home", "cwd", "symlink", "glob", "glob-symlink"]),
                        if rng.below(2) == 0 {
                            Value::Null
                        } else {
                            json!(cwd)
                        }
                    ],
                    candidate(&mut rng, &pieces)
                ]),
            ),
            _ => {
                let path = format!("{root}/{}", candidate(&mut rng, &pieces));
                (
                    *rng.pick(&[
                        "scriptpaths.regular",
                        "scriptpaths.size",
                        "scriptpaths.executable",
                        "secretpaths.names_in",
                    ]),
                    json!([path]),
                )
            }
        };
        out.push((function.to_owned(), args, host));
    }
    out
}

/// Files of generated bytes for `names_in`: valid and invalid UTF-8, every
/// newline convention, key/value shapes and noise.
pub fn name_files(dir: &Path, count: usize, seed: u64) -> Vec<String> {
    let mut rng = Rng::new(seed);
    let lines: &[&[u8]] = &[
        b"KEY=value",
        b"export TOKEN=abc",
        b"Export X=1",
        b"# comment",
        b"; comment",
        b"[section]",
        b"{",
        b"},",
        b"  \"name\": \"v\",",
        b"{\"a\": {\"b\": 1}, 'c': 2}",
        b"//host/:_authToken=x",
        b"base64AAAA+/==",
        b"=",
        b"key:",
        b"\xff\xfe bad",
        b"\xe2\x82",
        b"\xed\xa0\x80=x",
        b"\x1cKEY=1",
        b"\xc2\xa0SPACED=1",
        b"LONG_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=1",
        b"\"q\":1",
        b"",
    ];
    let ends: &[&[u8]] = &[b"\n", b"\r\n", b"\r", b""];
    (0..count)
        .map(|n| {
            let mut bytes = Vec::new();
            for _ in 0..rng.below(12) {
                bytes.extend_from_slice(rng.pick(lines));
                bytes.extend_from_slice(rng.pick(ends));
            }
            let path = dir.join(format!("names-{n}"));
            std::fs::write(&path, bytes).expect("write a names file");
            path.to_string_lossy().into_owned()
        })
        .collect()
}
