//! Which files a command line runs, and what is read out of them. Expected
//! answers are Python's `scripts.py` and `manifests.py` on the same input.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::admit::runs_as_shell;
use super::operands::{ShellOperand, shell_operand, stdin_file, write_redirect};
use super::{Reading, blank_comments, scripts_in};
use crate::hook::pyos::Host;

/// A scratch directory of this test's own, removed when dropped.
pub(super) struct Dir(pub(super) PathBuf);

impl Dir {
    pub(super) fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("kl-scripts-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p.canonicalize().unwrap())
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }

    pub(super) fn write(&self, name: &str, body: &str, mode: u32) -> String {
        let p = self.0.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p.to_str().unwrap().to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn host() -> Host {
    Host {
        home_var: Some("/h".into()),
        cwd: Some("/".into()),
    }
}

/// `(text, origin)` for each file `cmd` hands the shell, from `cwd`.
pub(super) fn found(cmd: &str, cwd: &Path) -> (Vec<(String, String)>, Reading) {
    let mut reading = Reading::default();
    let out = scripts_in(
        cmd,
        &[cwd.to_str().unwrap().to_owned()],
        &mut reading,
        true,
        None,
        &host(),
    )
    .unwrap();
    (
        out.into_iter().map(|f| (f.text, f.origin)).collect(),
        reading,
    )
}

// ── comments ────────────────────────────────────────────────────────────────

#[test]
fn a_comment_is_blanked_and_a_hash_inside_a_word_or_quote_is_not() {
    assert_eq!(blank_comments("a # op read x\nb"), "a            \nb");
    assert_eq!(blank_comments("echo $# ${#A} a#b"), "echo $# ${#A} a#b");
    assert_eq!(
        blank_comments("echo '# not' \"# not\""),
        "echo '# not' \"# not\""
    );
    assert_eq!(blank_comments("x;# c"), "x;   ");
    // ANSI-C quoting: the backslash escapes the quote, so the string goes on.
    assert_eq!(blank_comments(r"echo $'a\' # b'"), r"echo $'a\' # b'");
    // A heredoc body is data.
    assert_eq!(
        blank_comments("cat <<EOF\n# body\nEOF\n# c"),
        "cat <<EOF\n# body\nEOF\n   "
    );
}

// ── operands ────────────────────────────────────────────────────────────────

#[test]
fn a_shell_statement_names_its_script_its_stdin_or_nothing() {
    assert_eq!(shell_operand("bash x.sh a"), ShellOperand::File("x.sh"));
    assert_eq!(shell_operand("bash -e -- x.sh"), ShellOperand::File("x.sh"));
    assert_eq!(shell_operand("bash -s -- x.sh"), ShellOperand::Stdin);
    assert_eq!(
        shell_operand("bash --rcfile r x.sh"),
        ShellOperand::File("x.sh")
    );
    assert_eq!(
        shell_operand("bash -o pipefail x.sh"),
        ShellOperand::File("x.sh")
    );
    assert_eq!(
        shell_operand("bash 2> err x.sh"),
        ShellOperand::File("x.sh")
    );
    assert_eq!(
        shell_operand("bash -c ./x.sh"),
        ShellOperand::Inline("./x.sh")
    );
    assert_eq!(shell_operand("bash -c 'op read x'"), ShellOperand::None);
    assert_eq!(shell_operand("bash -n x.sh"), ShellOperand::None);
    assert_eq!(shell_operand("bash"), ShellOperand::Stdin);
    assert_eq!(stdin_file("bash < x.sh"), Some("x.sh"));
    assert_eq!(stdin_file("bash <x.sh"), Some("x.sh"));
    assert_eq!(stdin_file("bash 0<x.sh"), Some("x.sh"));
    assert_eq!(stdin_file("bash <<EOF"), None);
    assert_eq!(stdin_file("bash <(x)"), None);
}

#[test]
fn a_write_redirect_names_its_target() {
    assert_eq!(write_redirect(">x.sh"), Some("x.sh"));
    assert_eq!(write_redirect(">>x.sh"), Some("x.sh"));
    assert_eq!(write_redirect(">|x.sh"), Some("x.sh"));
    assert_eq!(write_redirect("2>x.sh"), Some("x.sh"));
    assert_eq!(write_redirect("&>x.sh"), Some("x.sh"));
    assert_eq!(write_redirect(">"), Some(""));
    assert_eq!(write_redirect("a>x"), None);
    assert_eq!(write_redirect("<x"), None);
    assert_eq!(write_redirect("&&>x"), None);
    // Python's `$`: one trailing newline is allowed, any other is not.
    assert_eq!(write_redirect(">x\n"), Some("x"));
    assert_eq!(write_redirect(">x\ny"), None);
}

#[test]
fn a_file_run_by_path_is_a_shell_script_by_its_shebang_or_by_being_text() {
    assert!(runs_as_shell(b"#!/bin/bash\n"));
    assert!(runs_as_shell(b"#!/usr/bin/env -S bash -e\n"));
    assert!(!runs_as_shell(b"#!/usr/bin/env python3\n"));
    assert!(!runs_as_shell(b"#!\n"));
    assert!(runs_as_shell(b"echo hi\n"));
    assert!(!runs_as_shell(b"\x7fELF\0\0"));
}

// ── make ────────────────────────────────────────────────────────────────────

#[test]
fn a_script_handed_to_a_shell_is_read_with_its_comments_blanked() {
    let d = Dir::new("shell");
    let x = d.write("x.sh", "op read y # op read z\n", 0o644);
    let (out, reading) = found("bash x.sh", &d.0);
    assert_eq!(out, [("op read y            \n".to_owned(), x.clone())]);
    assert_eq!((reading.seen.len(), reading.unread.len()), (1, 0));
    // A path run directly needs the execute bit.
    assert!(found("./x.sh", &d.0).0.is_empty());
    d.write("x.sh", "op read y\n", 0o755);
    assert_eq!(found("./x.sh", &d.0).0.len(), 1);
    // `cd` moves the base, and a script sourced twice is one text.
    let sub = d.write("s/y.sh", "doppler run\n", 0o644);
    let (out, _) = found("cd s && source y.sh; . y.sh", &d.0);
    assert_eq!(out, [("doppler run\n".to_owned(), sub)]);
    // A missing file is silence.
    assert!(found("bash nope.sh", &d.0).0.is_empty());
}

#[test]
fn a_script_the_call_writes_and_runs_is_unread_and_a_reader_does_not_write() {
    let d = Dir::new("written");
    let x = d.write("x.sh", "true\n", 0o644);
    let (out, reading) = found("cat > x.sh <<'EOF'\nop run\nEOF\nbash x.sh", &d.0);
    assert!(out.is_empty());
    assert_eq!(reading.unread, [(x.clone(), "written")]);
    let (out, reading) = found("cp a x.sh; bash x.sh", &d.0);
    assert!(
        out.is_empty(),
        "an unlisted program naming the path is a writer"
    );
    assert_eq!(reading.unread.len(), 1);
    let (out, reading) = found("chmod +x x.sh; cat x.sh | bash", &d.0);
    assert_eq!(out.len(), 1, "chmod and cat only read: {out:?}");
    assert!(reading.unread.is_empty());
    // Inside a script, its own writes are its business.
    let mut inner = Reading::default();
    let read = scripts_in(
        "echo > x.sh; bash x.sh",
        &[d.path().to_owned()],
        &mut inner,
        false,
        None,
        &host(),
    )
    .unwrap();
    assert_eq!((read.len(), inner.unread.len()), (1, 0));
}

#[test]
fn a_script_reads_its_own_directory_as_a_literal() {
    let d = Dir::new("scriptdir");
    let lib = d.write("lib/l.sh", "op read q\n", 0o644);
    let mut reading = Reading::default();
    let origin = format!("{}/run.sh", d.path());
    let out = scripts_in(
        "source \"$(dirname \"$0\")/lib/l.sh\"",
        &["/".to_owned()],
        &mut reading,
        false,
        Some(&origin),
        &host(),
    )
    .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].origin, lib);
}

#[test]
fn every_compiled_pattern_compiles() {
    for (name, p) in super::script_dir::all() {
        assert!(p.is_some(), "{name} does not compile");
    }
}

#[path = "new_tests.rs"]
mod new_tests;

#[path = "manifest_tests.rs"]
mod manifest_tests;
