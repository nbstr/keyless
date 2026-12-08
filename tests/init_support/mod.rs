//! `keyless init` — the detection, the one question, and the guards row.
//!
//! # Why these suites exist at all
//!
//! A mutation campaign over `src/cmd/init.rs` changed more than half of what
//! this verb does and the whole suite stayed green. The clusters were the ones
//! nothing had ever driven: the interactive prompt (never fed a byte of stdin),
//! the NEXT section, the GUARDS row, and every per-backend sentence — each of
//! which could be emptied, or swapped for another backend's, without a single
//! assertion noticing.
//!
//! # How detection is made deterministic, on any machine
//!
//! `init` probes all three backends against the config it is about to write
//! into, so what is "usable" is normally a fact about the developer's laptop.
//! Every probe here is aimed at a stub instead, which is what lets a test say
//! "exactly these two proved" and mean it:
//!
//! - **The keychain answers or it does not, and neither depends on macOS.**
//!   `KeychainStore` skips its modal-dialog guard entirely when the binary is
//!   not the stock `/usr/bin/security`, so a stub proves on Linux and on macOS
//!   alike — and the real `security` is never spawned, from any test here.
//! - **A backend is made unreachable by naming a binary that is not there**,
//!   never by disabling it: `sole_store` turns the `enabled` flags on and off
//!   itself, so a config that says `"enabled": false` proves nothing about what
//!   detection does.
//!
//! # `HOME` is redirected in the subprocess cases, and only there
//!
//! `settings_file` reads `HOME` and nothing else — no flag reaches it, which is
//! the documented difference between this verb and `setup`. So the GUARDS row
//! can only be driven by moving `HOME`, and moving `HOME` inside a test process
//! that runs on several threads is a race. Those cases spawn the built binary
//! instead, with `HOME` pointed inside the scratch directory.
//!
//! Doing that is safe here for the same reason `keychain::default_keychain_is_reachable`
//! exists: with `HOME` moved, the stock `security` is refused before it is
//! spawned rather than after, so no modal window can reach anybody's screen.
//! Those runs also name a keychain binary that does not exist, so the question
//! never arises.
//!
//! **Nothing here reads the developer's own `~/.claude/settings.json`.** A
//! GUARDS assertion that passed by looking at the real home directory would be
//! green on the machine that wrote it and red everywhere else, which is worse
//! than no assertion.

#![allow(dead_code)]

use std::io::Cursor;
use std::path::PathBuf;
use std::process::{Command, Output};

use keyless::cmd::init::{InitRequest, init};
use keyless::cmd::status::Style;
use keyless::config::Config;
use keyless::paths::Paths;

use crate::support::{
    Backend, Stub, scratch, stub_infisical, stub_op, stub_pass_cli_discovery, stub_security,
};

pub const BIN: &str = env!("CARGO_BIN_EXE_keyless");

/// One vault, which is all a `vault list` health probe has to come back with.
pub const ONE_VAULT: &str = r#"{"vaults":[{"name":"personal","id":"V1"}]}"#;

// ---------------------------------------------------------------------------
// the fixture
// ---------------------------------------------------------------------------

/// A machine with a config, and a stub for each backend that is meant to answer.
pub struct Machine {
    pub root: PathBuf,
}

/// Whether a backend answers its health probe.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Backing {
    /// A stub that proves the read path.
    Answers,
    /// A binary that is not on this machine, so the probe cannot even start.
    Missing,
}

impl Machine {
    pub fn fresh(tag: &str) -> Machine {
        Machine { root: scratch(tag) }
    }

    pub fn paths(&self) -> Paths {
        Paths::under(&self.root)
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    /// A path inside the scratch directory that deliberately holds no file.
    pub fn absent(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Write a config whose four backends are backed as asked.
    ///
    /// The coordinates are always present — a `project_id`, a declared name with
    /// an `env`, a session directory, a pinned vault. Detection reads them
    /// through the real config, so a fixture that left them out would make the
    /// vault backends unprovable for a reason that has nothing to do with the
    /// case at hand.
    pub fn write_config(
        &self,
        keychain: Backing,
        infisical: Backing,
        onepassword: Backing,
        proton: Backing,
    ) {
        let keychain = match keychain {
            Backing::Answers => stub_security(&self.root, &Stub::NotFound),
            Backing::Missing => self.absent("no-security-here"),
        };
        let infisical = match infisical {
            Backing::Answers => stub_infisical(&self.root, &Backend::Injects("probe")),
            Backing::Missing => self.absent("no-infisical-here"),
        };
        let onepassword = match onepassword {
            Backing::Answers => stub_op(&self.root, &Backend::Injects("probe")),
            Backing::Missing => self.absent("no-op-here"),
        };
        let proton = match proton {
            Backing::Answers => stub_pass_cli_discovery(&self.root, ONE_VAULT, "{}", "{}"),
            Backing::Missing => self.absent("no-pass-cli-here"),
        };
        let session = self.root.join("proton-session");
        std::fs::create_dir_all(&session).expect("the session directory");

        let body = format!(
            r#"{{"stores": {{
                 "keychain": {{"binary": "{keychain}", "timeout_ms": 60000}},
                 "infisical": {{"binary": "{infisical}", "project_id": "proj-init", "timeout_ms": 60000}},
                 "onepassword": {{"binary": "{onepassword}", "vault": "company", "timeout_ms": 60000}},
                 "proton": {{"binary": "{proton}", "session_dir": "{session}", "timeout_ms": 60000}}
               }},
               "secrets": {{"DECOY": {{"store": "infisical", "env": "staging"}}}}}}"#,
            keychain = keychain.display(),
            infisical = infisical.display(),
            onepassword = onepassword.display(),
            proton = proton.display(),
            session = session.display(),
        );
        std::fs::write(self.config_path(), &body).expect("write the config");
    }

    /// The config as `detect` would be handed it.
    pub fn config(&self) -> Config {
        let loaded = Config::load(&self.config_path());
        assert!(
            loaded.problem.is_none(),
            "the fixture config does not parse: {:?}",
            loaded.problem
        );
        loaded.config
    }

    /// What is on disk right now, whether or not `init` rewrote it.
    pub fn config_text(&self) -> String {
        std::fs::read_to_string(self.config_path()).expect("read the config")
    }
}

/// Everything `init` needs, with the guards row off.
///
/// `report_guards` is false because that row reads the real `HOME` and would
/// run `python3` against the developer's own agent settings. The subprocess
/// cases in `tests/init_hooks.rs` own it.
pub fn request<'a>(paths: &'a Paths, interactive: bool) -> InitRequest<'a> {
    InitRequest {
        paths,
        // The fixture always writes a config first, so every case that is meant
        // to reach the write has to be allowed past the never-clobber return.
        force: true,
        assume_yes: false,
        only: None,
        interactive,
        install_hooks: false,
        report_guards: false,
        style: Style::PLAIN,
    }
}

/// Drive `init` with `answer` on stdin. Returns the exit code, stdout, stderr.
pub fn drive(request: &InitRequest<'_>, answer: &str) -> (i32, String, String) {
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let code = init(
        request,
        &mut Cursor::new(answer.as_bytes().to_vec()),
        &mut out,
        &mut err,
    )
    .expect("init must not fail to write");
    (
        code,
        String::from_utf8(out).expect("utf-8"),
        String::from_utf8(err).expect("utf-8"),
    )
}

/// The report with every run of whitespace collapsed to one space.
///
/// Every line the report emits is word-wrapped at a fixed column, so a sentence
/// these suites assert on is one line today and two after somebody adds a word
/// ahead of it. Flattening makes the assertion about the WORDS rather than
/// about the wrap, and it cannot hide a difference: wrapping only ever breaks
/// at a space it already had.
pub fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The state word on the row for `subject`, in a `Style::PLAIN` report.
pub fn state_of(text: &str, subject: &str) -> String {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(glyph) = parts.next() else { continue };
        if !["+", "~", "x", "X", "-"].contains(&glyph) {
            continue;
        }
        if parts.next() != Some(subject) {
            continue;
        }
        return parts.next().unwrap_or_default().to_owned();
    }
    panic!("no row for `{subject}` in:\n{text}");
}

// ---------------------------------------------------------------------------
// GUARDS: the row that reads HOME, driven against the built binary
// ---------------------------------------------------------------------------

/// A scratch machine for the subprocess cases: its own `HOME`, its own config.
pub struct Guarded {
    pub root: PathBuf,
}

impl Guarded {
    /// A machine that has an agent harness, which is what a Claude Code user has.
    pub fn fresh(tag: &str) -> Guarded {
        let machine = Guarded::bare(tag);
        std::fs::create_dir_all(machine.home().join(".claude")).expect("the agent directory");
        machine
    }

    /// A machine with no agent harness at all.
    ///
    /// `hooks/install.py` refuses to invent one, writes nothing, and exits 0 —
    /// which is why this is a different fixture and not a flag.
    pub fn bare(tag: &str) -> Guarded {
        let root = scratch(tag);
        std::fs::create_dir_all(root.join("home")).expect("the scratch home");
        // Named rather than defaulted: with `HOME` moved, the stock `security`
        // would be refused anyway, but a binary that is not there cannot even
        // be reached — which is one fewer thing this case depends on.
        std::fs::write(
            root.join("config.json"),
            format!(
                r#"{{"stores": {{"keychain": {{"binary": "{}", "timeout_ms": 60000}}}}}}"#,
                root.join("no-security-here").display()
            ),
        )
        .expect("write the config");
        Guarded { root }
    }

    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// Where BOTH `init` and the installer resolve the settings file to.
    ///
    /// `init` builds it from `HOME`; `hooks/install.py` expands `~`. They agree
    /// only because nothing here sets `KEYLESS_CLAUDE_DIR`, and that agreement
    /// is what makes the second run's `proven` mean anything.
    pub fn settings(&self) -> PathBuf {
        self.home().join(".claude").join("settings.json")
    }

    pub fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .arg("--config")
            .arg(self.root.join("config.json"))
            .arg("--audit")
            .arg(self.root.join("audit.jsonl"))
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.root.join("xdg-config"))
            .env("XDG_STATE_HOME", self.root.join("xdg-state"))
            // The pack is found from the source tree rather than from wherever
            // this binary happens to sit, so the case does not depend on the
            // target directory's shape.
            .env("KEYLESS_PACK_DIR", env!("CARGO_MANIFEST_DIR"))
            .env("NO_COLOR", "1")
            .env("KEYLESS_ASCII", "1")
            .output()
            .expect("the binary must run")
    }
}

pub fn stdout_of(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf-8")
}
