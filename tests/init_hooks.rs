//! `keyless init` — the GUARDS row and `--hooks`, driven against the built binary.

mod init_support;
mod support;

use init_support::{Guarded, flat, state_of, stdout_of};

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

    // 2. `--hooks` registers, and the FILE is the proof — not the row.
    let second = stdout_of(&machine.run(&["init", "--force", "--store", "keychain", "--hooks"]));
    assert_eq!(state_of(&second, "hooks"), "proven", "{second}");
    let settings = std::fs::read_to_string(machine.settings())
        .expect("`--hooks` reported success and wrote no settings file");
    assert!(
        settings.contains("hook pre-tool-use --agent claude-code"),
        "`--hooks` wrote a settings file with no pointer in it:\n{settings}"
    );
    assert!(
        !settings.contains("keyless_hook.py"),
        "`--hooks` registered the Python pack:\n{settings}"
    );
    assert!(
        flat(&second).contains("registered in"),
        "the row did not say where it registered:\n{second}"
    );

    // 3. Registered already: recognised, and nothing is registered again.
    let third = stdout_of(&machine.run(&["init", "--force", "--store", "keychain"]));
    assert_eq!(state_of(&third, "hooks"), "proven", "{third}");
    assert!(
        flat(&third).contains("keyless is registered in"),
        "a registration was not recognised from the settings file:\n{third}"
    );
    assert!(
        !flat(&third).contains(", naming "),
        "a plain run registered again:\n{third}"
    );
}

#[test]
fn a_settings_file_that_cannot_be_merged_into_is_a_broken_row_and_not_a_proven_one() {
    // A registration that was refused must not report `proven` beside a
    // settings file it never touched. That is the false green these suites
    // exist for, so it is asserted on the WORD.
    let machine = Guarded::fresh("guards-refused");
    std::fs::write(machine.settings(), "{ \"hooks\": ").expect("write settings");

    let output = machine.run(&["init", "--store", "keychain", "--hooks"]);
    let out = stdout_of(&output);
    assert_eq!(
        state_of(&out, "hooks"),
        "broken",
        "a refused registration was not reported as broken:\n{out}"
    );
    assert!(flat(&out).contains("is not valid JSON"), "{out}");
    assert_eq!(
        std::fs::read_to_string(machine.settings()).expect("read"),
        "{ \"hooks\": ",
        "a refused registration still edited the settings file"
    );
}

#[test]
fn an_installer_that_registered_nothing_is_never_reported_as_proven() {
    // 🔴 THE FALSE GREEN THIS FILE WAS WRITTEN TO CATCH. With no agent
    // directory there is nothing to register in, and that is not a failure —
    // but a row that said `proven` over "Nothing was written" would claim the
    // one flag that closes the guards hole had closed it.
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
        "the account of doing nothing never reached the report:\n{out}"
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
    assert!(
        settings.contains("hook pre-tool-use --agent claude-code"),
        "{settings}"
    );
}
