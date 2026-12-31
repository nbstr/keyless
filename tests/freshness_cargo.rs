//! `doctor`'s staleness check against a program cargo really built.
//!
//! The check leans on what cargo writes beside a binary and on when it writes
//! it. Neither is a promise this crate makes, so both are asked of cargo here,
//! on a program with no dependencies.

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use keyless::freshness::{Freshness, check_at};
use support::scratch;

struct Program {
    dir: PathBuf,
}

impl Program {
    fn write(&self, name: &str, text: &str) {
        let path = self.dir.join(name);
        std::fs::create_dir_all(path.parent().expect("a file has a directory")).expect("mkdir");
        std::fs::write(path, text).expect("write the program");
    }

    fn cargo(&self, args: &[&str]) {
        let output = Command::new(env!("CARGO"))
            .args(args)
            .arg("--offline")
            .current_dir(&self.dir)
            .env("CARGO_TARGET_DIR", self.dir.join("target"))
            // What this repository's own `.cargo/config.toml` pins, and why.
            .env("CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER", "/usr/bin/cc")
            .env("CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER", "/usr/bin/cc")
            .output()
            .expect("cargo must run");
        assert!(
            output.status.success(),
            "cargo {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn binary(&self) -> PathBuf {
        self.dir.join("target/debug/app")
    }

    fn linked_at(&self) -> SystemTime {
        modified(&self.binary())
    }

    /// The verdict with `name` alone changed since the binary was linked.
    fn after_a_change_to(&self, name: &str) -> Freshness {
        let path = self.dir.join(name);
        let was = modified(&path);
        stamp(&path, self.linked_at() + Duration::from_secs(100));
        let verdict = check_at(&self.dir, &self.binary());
        stamp(&path, was);
        verdict
    }

    fn is_stale_for(&self, name: &str) {
        let newest = self.dir.join(name);
        assert_eq!(self.after_a_change_to(name), Freshness::Stale { newest });
    }
}

fn modified(path: &Path) -> SystemTime {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .unwrap_or_else(|error| panic!("no mtime for {}: {error}", path.display()))
}

fn stamp(path: &Path, at: SystemTime) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(at))
        .unwrap_or_else(|error| panic!("cannot stamp {}: {error}", path.display()));
}

#[test]
fn a_binary_is_stale_for_what_cargo_built_it_from_and_not_for_its_tests() {
    // Canonical, because cargo records canonical paths and the temp directory is
    // behind a link on macOS.
    let program = Program {
        dir: scratch("freshness-cargo")
            .canonicalize()
            .expect("a real path"),
    };
    program.write(
        "Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    program.write(
        "src/lib.rs",
        "pub mod part;\n#[cfg(test)]\nmod part_tests;\npub const TEXT: &str = include_str!(\"text.md\");\n",
    );
    program.write(
        "src/main.rs",
        "fn main() {\n    println!(\"{}\", app::TEXT);\n}\n",
    );
    program.write("src/part.rs", "");
    program.write("src/part_tests.rs", "");
    program.write("src/text.md", "text");
    program.write(
        "tests/uses.rs",
        "#[test]\nfn uses() {\n    let _ = env!(\"CARGO_BIN_EXE_app\");\n}\n",
    );
    program.cargo(&["build"]);

    // Cargo's side of it first: it does not link again for the test module.
    let linked = program.linked_at();
    stamp(
        &program.dir.join("src/part_tests.rs"),
        linked + Duration::from_secs(1),
    );
    program.cargo(&["build"]);
    assert_eq!(
        program.linked_at(),
        linked,
        "cargo linked for a test module"
    );
    assert_eq!(
        check_at(&program.dir, &program.binary()),
        Freshness::Current
    );
    for name in ["src/main.rs", "src/lib.rs", "src/part.rs", "src/text.md"] {
        program.is_stale_for(name);
    }
    for name in ["Cargo.toml", "Cargo.lock"] {
        let newest = program.dir.join(name);
        assert_eq!(
            program.after_a_change_to(name),
            Freshness::ManifestChanged { newest }
        );
    }

    // #188: cargo does not link again for a manifest that was only touched,
    // so a `stale` there would be one the build it recommends never clears.
    stamp(
        &program.dir.join("Cargo.toml"),
        linked + Duration::from_secs(1),
    );
    program.cargo(&["build"]);
    assert_eq!(
        program.linked_at(),
        linked,
        "cargo linked for a touched manifest"
    );
    assert_eq!(
        check_at(&program.dir, &program.binary()),
        Freshness::ManifestChanged {
            newest: program.dir.join("Cargo.toml")
        }
    );

    // `cargo test` links a new module in and leaves the record as it was.
    program.write("src/part.rs", "pub mod joined;\n");
    stamp(
        &program.dir.join("src/part.rs"),
        linked + Duration::from_secs(2),
    );
    program.write("src/part/joined.rs", "");
    program.cargo(&["test", "--no-run", "--test", "uses"]);
    assert_ne!(program.linked_at(), linked, "the control: it linked again");
    let record = std::fs::read_to_string(program.binary().with_extension("d")).expect("a record");
    assert!(
        !record.contains("joined.rs"),
        "the control: the record is out of step with the binary: {record}"
    );
    program.is_stale_for("src/part/joined.rs");

    let _ = std::fs::remove_dir_all(&program.dir);
}
