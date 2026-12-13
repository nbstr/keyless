//! Arbitrary strings through every function of the shell grammar, from a fixed
//! seed, on every run of the suite.
//!
//! `fuzz/fuzz_targets/shell_grammar.rs` is the same drive under libFuzzer, for
//! a campaign; this is its floor, which needs no nightly compiler and runs in
//! the gate. Each string must come back without a panic, and with what the
//! module promises about its answers: a view as long as its text and a
//! blanking of it, every offset a character boundary inside the string it
//! indexes, every span ordered.
//!
//! The strings are built from the grammar's own edges (quotes, escapes,
//! here-documents, substitutions, arithmetic, separators, keywords, wrappers,
//! interpreters, multi-byte and Python-only whitespace), spliced into the
//! generated corpus's texts and cut at random, plus raw bytes read as UTF-8.

#[path = "hook_grammar_support/drive.rs"]
mod drive;

/// xorshift64*: deterministic, and enough to wander a string's shape.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const PIECES: &[&str] = &[
    "'",
    "\"",
    "\\",
    "`",
    "$(",
    "$((",
    "((",
    "))",
    ")",
    "(",
    "{",
    "}",
    "${",
    "<<",
    "<<-",
    "<<<",
    "<<'EOF'",
    "<<\"EOF'",
    "EOF",
    "\nEOF\n",
    "\n",
    ";",
    "&&",
    "||",
    "|",
    "&",
    ">",
    ">>",
    "2>&1",
    "<",
    " ",
    "\t",
    "\u{1c}",
    "\u{a0}",
    "\u{3000}",
    "é",
    "日",
    "\u{10348}",
    "\u{0}",
    "=",
    "==",
    "F=",
    "$F",
    "${F}",
    "*",
    "?",
    "[",
    "]",
    "-c",
    "-e",
    "--",
    "--command=",
    "do ",
    "done",
    "if ",
    "then ",
    "for ",
    "in ",
    "case ",
    "esac",
    "fi",
    "sudo ",
    "env ",
    "timeout 5 ",
    "script -qc ",
    "cq run -- ",
    "find . -exec ",
    "eval ",
    "bash -c ",
    "sh -c ",
    "python3 -c ",
    "perl -e ",
    "deno eval ",
    "grep ",
    "git grep ",
    "cat ",
    ".env",
    "x",
    "P",
    "export ",
    "read ",
    "\\\n",
];

fn piece_string(rng: &mut Rng) -> String {
    (0..rng.below(24))
        .map(|_| PIECES[rng.below(PIECES.len())])
        .collect()
}

fn corpus_texts() -> Vec<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("hook_grammar")
        .join("generated.jsonl");
    std::fs::read_to_string(path)
        .expect("the generated grammar corpus is present")
        .lines()
        .filter_map(|line| {
            serde_json::from_str::<serde_json::Value>(line).ok()?["text"]
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

fn cut(rng: &mut Rng, s: &str) -> String {
    let mut at = rng.below(s.len() + 1);
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    s[..at].to_owned()
}

#[test]
fn arbitrary_strings_never_panic_and_keep_every_promise() {
    let mut rng = Rng(0x7368_656c_6c67_7261);
    let texts = corpus_texts();
    assert!(
        texts.len() > 500,
        "only {} corpus texts to splice",
        texts.len()
    );
    let mut driven = 0;
    for round in 0..6000 {
        let s = match round % 4 {
            0 => piece_string(&mut rng),
            1 => {
                let base = &texts[rng.below(texts.len())];
                let mut at = rng.below(base.len() + 1);
                while !base.is_char_boundary(at) {
                    at -= 1;
                }
                format!("{}{}{}", &base[..at], piece_string(&mut rng), &base[at..])
            }
            2 => {
                let base = &texts[rng.below(texts.len())];
                cut(&mut rng, base)
            }
            _ => {
                let bytes: Vec<u8> = (0..rng.below(48)).map(|_| rng.next() as u8).collect();
                String::from_utf8_lossy(&bytes).into_owned()
            }
        };
        drive::everything(&s);
        driven += 1;
    }
    assert_eq!(driven, 6000);
}

#[test]
fn every_corpus_text_keeps_every_promise() {
    let texts = corpus_texts();
    for s in &texts {
        drive::everything(s);
    }
    assert!(texts.len() > 500);
}
