//! `keyless init` — the GUARDS row and `--hooks`, driven against the built binary.

mod init_support;
mod support;

use std::process::Command;

use init_support::{BIN, Guarded, flat, state_of, stdout_of};

#[test]
fn the_guards_row_is_absent_until_the_pack_is_registered_and_proven_after() {
    // Three runs, because the row has three answers and each was reachable
    // without any of them being checked: `settings_file` could return `None`,
    // `hooks_are_registered` could return `false`, and the `&&` that separates
    // "already there" from "install it now" could be inverted — after which
    // `--hooks` reports success and installs nothing at all.
    let machine = Guarded::fresh("guards");

    // 1. Nothing registered: the row says so, and names the flag that fixes it.
    let first = stdout_of(&machine.run(&["init", "--store", "keychain"]));
    assert!(first.contains("GUARDS"), "{first}");
    assert_eq!(state_of(&first, "hooks"), "absent", "{first}");
    assert!(
        flat(&first).contains("keyless init --hooks"),
        "the absent row did not name the flag that merges the pack in:\n{first}"
    );
    assert!(
        !machine.settings().exists(),
        "a run without `--hooks` wrote the settings file anyway"
    );

    // 2. `--hooks` runs the installer, and the FILE is the proof — not the row.
    let second = stdout_of(&machine.run(&["init", "--force", "--store", "keychain", "--hooks"]));
    assert_eq!(state_of(&second, "hooks"), "proven", "{second}");
    let settings = std::fs::read_to_string(machine.settings())
        .expect("`--hooks` reported success and wrote no settings file");
    assert!(
        settings.contains("keyless_hook.py"),
        "the installer wrote a settings file with no pack in it:\n{settings}"
    );
    assert!(
        flat(&second).contains("installed by"),
        "the row did not say which installer ran:\n{second}"
    );

    // 3. Registered already: recognised, and the installer is not run again.
    let third = stdout_of(&machine.run(&["init", "--force", "--store", "keychain"]));
    assert_eq!(state_of(&third, "hooks"), "proven", "{third}");
    assert!(
        flat(&third).contains("the pack is registered in your Claude Code settings"),
        "a registered pack was not recognised from the settings file:\n{third}"
    );
    assert!(
        !flat(&third).contains("installed by"),
        "a plain run re-ran the installer:\n{third}"
    );
}

#[test]
fn an_installer_that_fails_is_a_broken_row_and_not_a_proven_one() {
    // The row is built from the installer's exit status, and both failing arms
    // could be replaced by the succeeding one: a pack that refused to install
    // would report `proven` beside a settings file it never touched. That is
    // the false green these suites exist for, so it is asserted on the WORD.
    let machine = Guarded::fresh("guards-refused");
    let pack = machine.root.join("failing-pack");
    std::fs::create_dir_all(&pack).expect("mkdir");
    std::fs::write(
        pack.join("install.py"),
        "import sys\nsys.stderr.write('REFUSING: the settings file will not parse\\n')\nsys.exit(3)\n",
    )
    .expect("write the failing installer");

    let output = Command::new(BIN)
        .args(["init", "--store", "keychain", "--hooks"])
        .arg("--config")
        .arg(machine.root.join("config.json"))
        .arg("--audit")
        .arg(machine.root.join("audit.jsonl"))
        .env("HOME", machine.home())
        .env("XDG_CONFIG_HOME", machine.root.join("xdg-config"))
        .env("XDG_STATE_HOME", machine.root.join("xdg-state"))
        .env("KEYLESS_HOOKS_DIR", &pack)
        .env("NO_COLOR", "1")
        .env("KEYLESS_ASCII", "1")
        .output()
        .expect("the binary must run");

    let out = stdout_of(&output);
    assert_eq!(
        state_of(&out, "hooks"),
        "broken",
        "an installer that exited non-zero was not reported as broken:\n{out}"
    );
    assert!(
        flat(&out).contains("exited exit status: 3"),
        "the row did not carry the installer's own status:\n{out}"
    );
    // The installer's words, on the stream errors already go to.
    let err = String::from_utf8(output.stderr.clone()).expect("utf-8");
    assert!(
        err.contains("REFUSING: the settings file will not parse"),
        "the installer's own refusal never reached stderr:\n{err}"
    );
    assert!(
        !machine.settings().exists(),
        "a refused install still produced a settings file"
    );
}

#[test]
fn an_installer_that_registered_nothing_is_never_reported_as_proven() {
    // 🔴 THE FALSE GREEN THIS FILE WAS WRITTEN TO CATCH. `hooks/install.py`
    // refuses to invent an agent harness that is not there: with no `~/.claude`
    // it writes nothing, says so on stdout, and exits 0 — correctly, because
    // that is not a failure. Judged on the exit status alone, `init --hooks`
    // printed a green `proven` directly above the installer's own "Nothing was
    // written", so the state word denied the sentence beneath it and the one
    // flag that closes the guards hole reported having closed it.
    //
    // Asserted on the WORD, because every other signal here agrees with the
    // wrong answer: the installer really did run, and it really did succeed.
    let machine = Guarded::bare("guards-no-harness");
    assert!(
        !machine.home().join(".claude").exists(),
        "the fixture has an agent directory, so this proves nothing"
    );

    let out = stdout_of(&machine.run(&["init", "--store", "keychain", "--hooks"]));

    assert_eq!(
        state_of(&out, "hooks"),
        "absent",
        "an install that registered nothing was reported as proven:\n{out}"
    );
    assert!(
        flat(&out).contains("Nothing was written."),
        "the installer's own account of doing nothing never reached the report:\n{out}"
    );
    assert!(
        !machine.settings().exists(),
        "the installer wrote a settings file after all, so the row was right"
    );
}

// ---------------------------------------------------------------------------
// the guards are reported before the never-clobber return
// ---------------------------------------------------------------------------

#[test]
fn an_existing_config_still_reports_and_installs_the_guards() {
    // The bug this ordering exists to prevent: the early return fires on every
    // machine that has run `init` once, so with the guards reported after it,
    // `init --hooks` printed "already exists; nothing was written" and
    // installed nothing. The one flag that closes the guards hole was reachable
    // only on a machine that had never run the verb.
    let machine = Guarded::fresh("guards-existing-config");

    let out = stdout_of(&machine.run(&["init", "--hooks"]));

    assert!(
        out.contains("already exists"),
        "the fixture did not take the never-clobber path, so this proves nothing:\n{out}"
    );
    assert_eq!(state_of(&out, "hooks"), "proven", "{out}");
    let settings = std::fs::read_to_string(machine.settings())
        .expect("`--hooks` installed nothing on a machine that already had a config");
    assert!(settings.contains("keyless_hook.py"), "{settings}");
}
