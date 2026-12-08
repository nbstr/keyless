//! `keyless init` — the NEXT section and the closing note on what still waits on a login.

mod init_support;
mod support;

use init_support::{Backing, Machine, drive, flat, request};

// ---------------------------------------------------------------------------
// NEXT: the path from a written config to a name that resolves
// ---------------------------------------------------------------------------

/// Write a config with `store` as the default and hand back the report.
fn next_section_for(tag: &str, store: &str) -> String {
    let machine = Machine::fresh(tag);
    machine.write_config(
        Backing::Answers,
        Backing::Answers,
        Backing::Missing,
        Backing::Answers,
    );
    let paths = machine.paths();
    let mut asked = request(&paths, false);
    asked.only = Some(store);
    let (code, out, err) = drive(&asked, "");
    assert_eq!(code, 0, "{err}");
    out
}

#[test]
fn the_keychain_next_step_is_the_verb_that_needs_no_coordinate() {
    // The whole NEXT section could be deleted, and each of its two `==` tests
    // inverted, with nothing failing — so a keychain user was as likely to be
    // sent to `items infisical --env` as to `new`.
    let out = flat(&next_section_for("next-keychain", "keychain"));
    assert!(out.contains("NEXT"), "{out}");
    assert!(
        out.contains("keyless new FIRST_SECRET"),
        "the keychain path does not start where the README starts:\n{out}"
    );
    assert!(
        !out.contains("keyless items --store infisical"),
        "a keychain config was sent to an Infisical listing:\n{out}"
    );
    assert!(
        !out.contains("keyless fields ITEM"),
        "a keychain config was sent to a vault's field list:\n{out}"
    );
}

#[test]
fn the_infisical_next_step_names_an_environment_because_nothing_defaults_it() {
    let out = flat(&next_section_for("next-infisical", "infisical"));
    assert!(
        out.contains("keyless items --store infisical --env <SLUG>"),
        "the Infisical path does not name the environment it cannot default:\n{out}"
    );
    assert!(
        !out.contains("keyless new FIRST_SECRET"),
        "an Infisical config was sent to the keychain's first step:\n{out}"
    );
    assert!(
        !out.contains("keyless fields ITEM"),
        "an Infisical secret is one value, so a field list has no answer:\n{out}"
    );
}

#[test]
fn a_vault_next_step_lists_items_and_then_fields() {
    let out = flat(&next_section_for("next-proton", "proton"));
    assert!(
        out.contains("keyless items") && out.contains("keyless fields ITEM"),
        "the vault path does not walk items then fields:\n{out}"
    );
    assert!(
        !out.contains("keyless items --store infisical"),
        "a vault config was sent to an Infisical listing:\n{out}"
    );
    assert!(
        !out.contains("keyless new FIRST_SECRET"),
        "a vault config was sent to the keychain's first step:\n{out}"
    );
}

#[test]
fn every_next_section_ends_at_the_only_way_a_value_leaves_a_store() {
    // The two lines that are the same whatever was chosen. Both were deletable.
    for (tag, store) in [
        ("next-tail-keychain", "keychain"),
        ("next-tail-infisical", "infisical"),
        ("next-tail-proton", "proton"),
    ] {
        let out = flat(&next_section_for(tag, store));
        assert!(
            out.contains("keyless run -s NAME -- <cmd>")
                || out.contains("keyless run -s VAR=ITEM__FIELD -- <cmd>"),
            "`{store}`: NEXT never names the verb that resolves a name:\n{out}"
        );
        assert!(
            out.contains("keyless doctor"),
            "`{store}`: NEXT never names the verb that re-checks it:\n{out}"
        );
    }
}

#[test]
fn the_closing_note_names_only_the_backends_still_waiting_on_a_login() {
    // Four separate mutations of this one filter survived, and each produces a
    // note that reads perfectly: the backends that ALREADY work, every backend
    // at once, or no note at all. Only `infisical` failed here, so only
    // `infisical` may be named — and the singular verb is part of the claim,
    // because the plural branch is a different arm.
    let machine = Machine::fresh("waiting-one");
    machine.write_config(
        Backing::Answers,
        Backing::Missing,
        Backing::Answers,
        Backing::Answers,
    );
    let paths = machine.paths();
    let mut asked = request(&paths, false);
    asked.assume_yes = true;

    let (code, out, err) = drive(&asked, "");
    assert_eq!(code, 0, "{err}");

    let flattened = flat(&out);
    assert!(
        flattened.contains(
            "`infisical` is still waiting on a login only you can perform. Run `keyless setup` \
             again afterwards."
        ),
        "the closing note did not name the one backend still waiting:\n{out}"
    );
    assert!(
        !flattened.contains("`keychain` and"),
        "a backend that proved was reported as still waiting:\n{out}"
    );
    assert!(
        !flattened.contains("`proton` is still waiting"),
        "a backend that proved was reported as still waiting:\n{out}"
    );
    assert!(
        !flattened.contains("`onepassword` is still waiting"),
        "a backend that proved was reported as still waiting:\n{out}"
    );
}

#[test]
fn the_closing_note_joins_several_backends_rather_than_naming_one() {
    // The other arm of the same match. With every backend unreachable and one
    // named explicitly, all four are waiting — and the sentence has to read as
    // a list rather than as a singular.
    let machine = Machine::fresh("waiting-several");
    machine.write_config(
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
    );
    let paths = machine.paths();
    let mut asked = request(&paths, false);
    asked.only = Some("keychain");

    let (code, out, err) = drive(&asked, "");
    assert_eq!(code, 0, "{err}");

    assert!(
        flat(&out).contains(
            "`keychain` and `infisical` and `onepassword` and `proton` are still waiting on a \
             login only you can perform."
        ),
        "the closing note did not list every backend still waiting:\n{out}"
    );
}

#[test]
fn a_report_with_nothing_waiting_says_nothing_about_waiting() {
    // The control. Without it, every assertion above passes on an `init` that
    // prints the note unconditionally — which would tell somebody whose whole
    // machine works that it does not.
    let machine = Machine::fresh("waiting-none");
    machine.write_config(
        Backing::Answers,
        Backing::Answers,
        Backing::Answers,
        Backing::Answers,
    );
    let paths = machine.paths();
    let mut asked = request(&paths, false);
    asked.assume_yes = true;

    let (code, out, err) = drive(&asked, "");
    assert_eq!(code, 0, "{err}");
    assert!(
        !out.contains("still waiting"),
        "every backend proved and the report still asked for a login:\n{out}"
    );
}
