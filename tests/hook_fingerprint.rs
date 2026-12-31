//! `keyless::hook::fingerprint::scan` against Python's `fingerprint.scan`,
//! call for call, on generated text.
//!
//! The parity harness compares whole verdicts, and four checks reading one
//! scanner can hide a wrong span or a wrong name behind an identical message.
//! This compares the scanner itself: a fixed-seed generator splices the pieces
//! every rule turns on (vendor prefixes, credential keywords, separators,
//! quotes, URL and header grammar, placeholders, references, newlines, and the
//! characters outside ASCII where Python's `re` and the port could part:
//! `İ ı ſ K`, a combining mark, a non-ASCII decimal digit, a superscript) with
//! varied alphanumeric runs, and both scanners answer every text at two
//! limits. Python's offsets are code points and the port's are bytes; that is
//! bridged and nothing else is. Every text is synthetic: no value comes from
//! anywhere.

use std::io::Write;
use std::process::{Command, Stdio};

use keyless::hook::fingerprint::scan;
use serde_json::{Value, json};

const CASES: usize = 6000;
const LIMITS: [usize; 2] = [64, 3];

/// Pieces that each rule turns on. Prefixes are split so no line here is
/// credential-shaped.
const PIECES: &[&str] = &[
    "AK",
    "IA",
    "AS",
    "gh",
    "p_",
    "o_",
    "github",
    "_pat_",
    "xox",
    "b-",
    "sk",
    "-",
    "proj-",
    "ant-api",
    "_live_",
    "_test_",
    "rk",
    "AI",
    "za",
    "SG.",
    "npm_",
    "dp.",
    "pt.",
    "scim.",
    "glpat-",
    "hf_",
    "shp",
    "at_",
    "lin_api_",
    "ops_ey",
    "st.",
    "EAA",
    "pypi-",
    "eyJ",
    ".eyJ",
    "-----BEGIN ",
    "RSA ",
    "PRIVATE KEY-----",
    "token",
    "TOKEN",
    "Token",
    "secret",
    "_key",
    "-key",
    "password",
    "passwd",
    "pgpassword",
    "apikey",
    "api_key",
    "access_key",
    "private-key",
    "credentials",
    "credential",
    "auth_token",
    "API_",
    "STRIPE_",
    "next",
    "=",
    ":",
    ": ",
    " = ",
    "\"",
    "'",
    "`",
    " ",
    "  ",
    "\t",
    "\n",
    ",",
    "(",
    ")",
    ";",
    ".",
    "/",
    "@",
    "~",
    "+",
    "_",
    "[",
    "]",
    "<",
    ">",
    "%",
    "{{",
    "}}",
    "${",
    "}",
    "$(",
    "$",
    "Authorization",
    "Bearer ",
    "basic ",
    "--",
    "--api-key ",
    "--token=",
    "postgres://",
    "u",
    "user:",
    "@host/db",
    "https://",
    "your",
    "example",
    "changeme",
    "keyless:",
    "[keyless:",
    "secrets.",
    "this.",
    "config.",
    "process.env.",
    "X_Y_Z",
    "\u{130}",
    "\u{131}",
    "\u{17f}",
    "\u{212a}",
    "\u{e9}",
    "\u{301}",
    "\u{661}",
    "\u{b2}",
    "\u{4e00}",
];

/// A small fixed-seed generator: the same texts on every run.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next()).unwrap_or(0) % n.max(1)
    }
}

/// The vendor prefixes whole, assembled from halves so no line holds one.
fn prefixes() -> Vec<String> {
    [
        ("AK", "IA"),
        ("AS", "IA"),
        ("gh", "p_"),
        ("gh", "s_"),
        ("github", "_pat_"),
        ("xo", "xb-"),
        ("sk", "-"),
        ("sk", "-proj-"),
        ("sk", "-ant-api03-"),
        ("sk", "-ant-api\u{661}\u{662}-"),
        ("sk", "_live_"),
        ("rk", "_test_"),
        ("AI", "za"),
        ("SG", "."),
        ("npm", "_"),
        ("dp", ".pt."),
        ("dp", ".scim."),
        ("glpat", "-"),
        ("hf", "_"),
        ("shp", "at_"),
        ("lin_api", "_"),
        ("ops", "_ey"),
        ("st", "."),
        ("EA", "A"),
        ("pypi", "-"),
        ("ey", "J"),
    ]
    .iter()
    .map(|(a, b)| format!("{a}{b}"))
    .collect()
}

const SEPARATORS: &[&str] = &[
    "=", ":", ": ", " = ", "=\"", ": '", "\"=", " :\t", "=\n", "",
];

fn run_of(rng: &mut Lcg) -> String {
    const CLASSES: [&[u8]; 4] = [
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        b"0123456789abcdef",
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456789_-.",
    ];
    const LENGTHS: [usize; 13] = [1, 7, 8, 11, 12, 16, 20, 22, 30, 32, 36, 40, 60];
    let class = CLASSES[rng.below(CLASSES.len())];
    let n = if rng.below(40) == 0 {
        250 + rng.below(12)
    } else {
        LENGTHS[rng.below(LENGTHS.len())] + rng.below(3)
    };
    (0..n)
        .map(|_| char::from(class[rng.below(class.len())]))
        .collect()
}

fn piece(rng: &mut Lcg) -> String {
    PIECES[rng.below(PIECES.len())].to_owned()
}

/// One stretch of text shaped for one rule family, or noise.
fn segment(rng: &mut Lcg, prefixes: &[String]) -> String {
    match rng.below(8) {
        0 | 1 => format!("{}{}", prefixes[rng.below(prefixes.len())], run_of(rng)),
        2 | 3 => format!(
            "{}{}{}{}",
            piece(rng),
            SEPARATORS[rng.below(SEPARATORS.len())],
            run_of(rng),
            ["", "\"", "'", ",", "(", ")", "\n", ".x"][rng.below(8)]
        ),
        4 => format!(
            "{}://{}:{}@{}",
            ["postgres", "h", "a1+b.c-d", "x".repeat(17).as_str()][rng.below(4)],
            run_of(rng),
            run_of(rng),
            piece(rng)
        ),
        5 => format!(
            "{} {}",
            [
                "Authorization: Bearer",
                "authorization:basic",
                "--api-key",
                "-token",
                "--auth_token="
            ][rng.below(5)],
            run_of(rng)
        ),
        6 => {
            // The shapes a free splice rarely reaches: exact lengths and
            // dotted segments.
            let fixed = |rng: &mut Lcg, class: &[u8], n: usize| -> String {
                (0..n)
                    .map(|_| char::from(class[rng.below(class.len())]))
                    .collect()
            };
            match rng.below(4) {
                0 => {
                    let n = 16 + rng.below(2);
                    format!(
                        "{}{}{}",
                        "AK",
                        "IA",
                        fixed(rng, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", n)
                    )
                }
                1 => {
                    let n = 32 + rng.below(2);
                    format!(
                        "{}{}{}",
                        "shp",
                        "ss_",
                        fixed(rng, b"0123456789abcdefABCDEF", n)
                    )
                }
                2 => format!(
                    "{}{}{}.{}.{}",
                    "st",
                    ".",
                    run_of(rng),
                    run_of(rng),
                    run_of(rng)
                ),
                _ => format!(
                    "{}{}{}.{}{}.{}",
                    "ey",
                    "J",
                    run_of(rng),
                    "eyJ",
                    run_of(rng),
                    run_of(rng)
                ),
            }
        }
        _ => {
            if rng.below(2) == 0 {
                run_of(rng)
            } else {
                piece(rng)
            }
        }
    }
}

fn texts() -> Vec<String> {
    let prefixes = prefixes();
    let mut rng = Lcg(0x6b65_796c_6573_7333);
    (0..CASES)
        .map(|_| {
            let parts = 1 + rng.below(6);
            let mut text = String::new();
            for _ in 0..parts {
                text.push_str(&segment(&mut rng, &prefixes));
                if rng.below(2) == 0 {
                    text.push_str(&piece(&mut rng));
                }
            }
            text
        })
        .collect()
}

const PYTHON: &str = r#"
import json, sys
sys.path.insert(0, sys.argv[1])
from keyless_hooks import fingerprint
cases = json.load(sys.stdin)
out = []
for text in cases:
    row = []
    for limit in json.loads(sys.argv[2]):
        row.append([[f.kind, f.start, f.end, f.name] for f in fingerprint.scan(text, limit=limit)])
    out.append(row)
json.dump(out, sys.stdout)
"#;

fn python(texts: &[String]) -> Vec<Value> {
    let hooks = concat!(env!("CARGO_MANIFEST_DIR"), "/hooks");
    let mut child = Command::new("python3")
        .args(["-I", "-c", PYTHON, hooks, &json!(LIMITS).to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 runs");
    let input = serde_json::to_vec(texts).unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "python3 failed");
    serde_json::from_slice::<Vec<Value>>(&output.stdout).unwrap()
}

/// The code-point index of byte offset `b` in `text`.
fn char_of(text: &str, b: usize) -> usize {
    text[..b].chars().count()
}

#[test]
fn scan_answers_every_generated_text_as_python_does() {
    let texts = texts();
    let expected = python(&texts);
    assert_eq!(expected.len(), texts.len());
    let mut found_any = 0;
    let mut kinds = std::collections::BTreeSet::new();
    let mut failures = Vec::new();
    for (text, want) in texts.iter().zip(&expected) {
        for (k, limit) in LIMITS.iter().enumerate() {
            let got: Vec<Value> = scan(text, *limit)
                .into_iter()
                .map(|f| {
                    kinds.insert(f.kind);
                    json!([f.kind, char_of(text, f.start), char_of(text, f.end), f.name])
                })
                .collect();
            if !got.is_empty() {
                found_any += 1;
            }
            if Value::Array(got.clone()) != want[k] {
                failures.push(format!(
                    "limit {limit} on {text:?}:\n  rust   {got:?}\n  python {}",
                    want[k]
                ));
            }
        }
    }
    eprintln!(
        "fingerprint parity: {} texts at {} limits, {found_any} answers with a finding, kinds {kinds:?}",
        texts.len(),
        LIMITS.len()
    );
    assert!(
        failures.is_empty(),
        "{} differences, the first:\n{}",
        failures.len(),
        failures
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    // A generator that stopped reaching the rules would agree vacuously.
    assert!(
        found_any > CASES / 4,
        "only {found_any} answers found anything"
    );
    assert!(
        kinds.len() >= 22,
        "only these kinds were reached: {kinds:?}"
    );
}
